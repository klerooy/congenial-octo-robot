"""IL2CPP metadata harvester for ROB RUN (Unity 6000.3 / metadata v39).

Independent of the runtime overlay: reads global-metadata.dat + GameAssembly.dll
and resolves type field layouts, method tables and native code addresses.

Usage:
  python harvest_il2cpp.py find <substr> [...]        # list matching type names
  python harvest_il2cpp.py dump <exact.type.Name>    # fields + methods with RVA
  python harvest_il2cpp.py strings <substr> [...]    # string literals
  python harvest_il2cpp.py methods <substr> [...]    # method names across types
  python harvest_il2cpp.py bulk <out.json> <regex> [...]
  python harvest_il2cpp.py verify                    # codegen-module / token map check
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

GAME = Path(r'C:\Program Files (x86)\Steam\steamapps\common\Rob Run')
META = GAME / 'ROB RUN_Data/il2cpp_data/Metadata/global-metadata.dat'
DLL = GAME / 'GameAssembly.dll'

KIND = {1: 'void', 2: 'bool', 3: 'char', 4: 'sbyte', 5: 'byte', 6: 'short', 7: 'ushort',
        8: 'int', 9: 'uint', 10: 'long', 11: 'ulong', 12: 'float', 13: 'double',
        14: 'string', 15: 'ptr', 16: 'byref', 17: 'valuetype', 18: 'class',
        19: 'var', 20: 'array', 21: 'generic', 22: 'typedbyref', 24: 'intptr',
        25: 'uintptr', 27: 'fnptr', 28: 'object', 29: 'szarray'}


class Meta:
    def __init__(self):
        self.m = META.read_bytes()
        self.dll = DLL.read_bytes()
        magic, ver = struct.unpack_from('<II', self.m)
        assert (magic, ver) == (0xFAB11BAF, 39), (hex(magic), ver)
        self.so, self.ss = struct.unpack_from('<II', self.m, 0x20)
        self.to, _, self.tn = struct.unpack_from('<III', self.m, 0xEC)
        self.fo, _, self.fn = struct.unpack_from('<III', self.m, 0x8C)
        self.mo, _, self.mn = struct.unpack_from('<III', self.m, 0x44)
        self.strs = self.m[self.so:self.so + self.ss]
        self._pe = struct.unpack_from('<I', self.dll, 0x3C)[0]
        self._op = self._pe + 24
        self.imagebase = struct.unpack_from('<Q', self.dll, self._op + 24)[0]
        self.imagesize = struct.unpack_from('<I', self.dll, self._op + 56)[0]
        self.sections = []
        self.nsec = struct.unpack_from('<H', self.dll, self._pe + 6)[0]
        base = self._op + struct.unpack_from('<H', self.dll, self._pe + 20)[0]
        for i in range(self.nsec):
            p = base + i * 40
            vsize, va, rsize, roff = struct.unpack_from('<IIII', self.dll, p + 8)
            chars = struct.unpack_from('<I', self.dll, p + 36)[0]
            self.sections.append((va, max(vsize, rsize), roff, chars))
        # The metadata registration layout moves between Unity/il2cpp builds
        # (a pair was inserted before the type tables in v39), so both the
        # `types` and `fieldOffsets` arrays are located by validating their
        # contents against the metadata instead of a fixed struct offset.
        self._types_array = self._find_types_array()
        self._reg, self._fields_array, self._sizes_array = self._find_registration()
        self._images = self._find_images()
        self._image_methods = {}
        self._mods = self._find_codegen_modules()

    # ---- address helpers -------------------------------------------------
    def fileoff(self, va):
        off = va - self.imagebase
        for va0, size, roff, _chars in self.sections:
            if va0 <= off < va0 + size:
                return roff + off - va0
        raise ValueError(hex(va))

    def is_code(self, va):
        """True when `va` lands in an executable section (native method body)."""
        if not (self.imagebase <= va < self.imagebase + self.imagesize):
            return False
        off = va - self.imagebase
        for va0, size, _roff, chars in self.sections:
            if chars & 0x20000000 and va0 <= off < va0 + size:
                return True
        return False

    def q(self, va):
        return struct.unpack_from('<Q', self.dll, self.fileoff(va))[0]

    def i32(self, va):
        return struct.unpack_from('<i', self.dll, self.fileoff(va))[0]

    def _find_types_array(self):
        """Locate the Il2CppType* table by validating what its entries point at.

        The types array is the only large pointer array whose entries decode as
        `Il2CppType` records across its whole length (several registration
        tables have a pointer-shaped prefix). Candidates are seeded from the
        type-count value that the registration stores next to the table.
        """
        d, ib, isz = self.dll, self.imagebase, self.imagebase + self.imagesize
        needle = struct.pack('<Q', self.tn)
        best, best_hits = 0, 0
        pos = d.find(needle)
        while pos >= 0:
            for delta in range(-0x80, 0x88, 8):
                at = pos + delta
                if at < 0 or at + 8 > len(d):
                    continue
                arr = struct.unpack_from('<Q', d, at)[0]
                if not (ib <= arr < isz):
                    continue
                hits = self._types_hits(arr)
                if hits > best_hits:
                    best, best_hits = arr, hits
            pos = d.find(needle, pos + 1)
        if best_hits < 56:
            raise RuntimeError(f'types array not found (best hits {best_hits})')
        return best

    def _types_hits(self, arr):
        d, ib, isz = self.dll, self.imagebase, self.imagebase + self.imagesize
        best = 0
        for base in (0, 4096, 32768, 65536):
            hits = 0
            for i in range(64):
                try:
                    p = struct.unpack_from('<Q', d, self.fileoff(arr + (base + i) * 8))[0]
                    if not (ib <= p < isz):
                        continue
                    data, bits = struct.unpack_from('<QI', d, self.fileoff(p))
                except (ValueError, struct.error):
                    continue
                kind = (bits >> 16) & 0xFF
                if not (1 <= kind <= 31) or (bits & 0xFFFF) > 0x8000:
                    continue
                if kind in (17, 18) and data >= self.tn:
                    continue
                hits += 1
            if base and hits < 56:
                return 0
            best = hits
        return best

    def _find_registration(self):
        """Locate Il2CppMetadataRegistration's field-offset and size tables.

        The struct is a run of (count, pointer) pairs. In the v39 build both the
        field-offset table and the type-size table are preceded by a count equal
        to the metadata type count, so the pair

            [typeCount][fieldOffsets*][typeCount][typeDefinitionSizes*]

        identifies the registration unambiguously; the size table contents are
        then validated against the type definitions. This avoids confusing the
        size table for the offset table (both are pointer arrays).
        """
        d, ib, isz = self.dll, self.imagebase, self.imagebase + self.imagesize
        needle = struct.pack('<Q', self.tn)
        pos = d.find(needle)
        while pos >= 0:
            if pos + 32 <= len(d):
                arr = struct.unpack_from('<Q', d, pos + 8)[0]
                count2 = struct.unpack_from('<Q', d, pos + 16)[0]
                sizes = struct.unpack_from('<Q', d, pos + 24)[0]
                if (count2 == self.tn and ib <= arr < isz and ib <= sizes < isz
                        and self._is_sizes_table(sizes)):
                    return pos, arr, sizes
            pos = d.find(needle, pos + 1)
        raise RuntimeError('registration not found')

    def _is_sizes_table(self, arr):
        """`Il2CppTypeDefinitionSizes` = {instance_size, native_size, static_fields_size, ...}."""
        checked = 0
        for k in range(16):
            t = (self.tn * (2 * k + 1)) // 32
            try:
                p = self.q(arr + t * 8)
                size, native = struct.unpack_from('<ii', self.dll, self.fileoff(p))
            except (ValueError, struct.error):
                continue
            if 0 <= size <= 0x100000 and -1 <= native <= 0x100000:
                checked += 1
        return checked == 16

    def _field_type_attrs(self, ty):
        va = self.q(self._types_array + ty * 8)
        bits = struct.unpack_from('<I', self.dll, self.fileoff(va) + 8)[0]
        return bits & 0xFFFF

    def _find_images(self):
        """Image/assembly table -> [(typeStart, typeEnd, moduleName)].

        The v39 image record packs `typeStart` and `typeCount` as two `u16` at
        +8 (the high half of the dword is the count, so a plain `u32` read
        looks like a hash). Ranges are taken from the consecutive starts, which
        must cover the type table exactly; that also identifies the table in
        the header without hard-coding its offset.
        """
        for off in range(0, 0x140, 4):
            o, sz, cnt = struct.unpack_from('<III', self.m, off)
            if not (1 < cnt < 4096) or sz % cnt:
                continue
            stride = sz // cnt
            if stride < 16 or stride > 128 or o + sz > len(self.m):
                continue
            recs = []
            for k in range(cnt):
                p = o + k * stride
                ni = struct.unpack_from('<I', self.m, p)[0]
                start = struct.unpack_from('<H', self.m, p + 8)[0]
                if ni >= self.ss or start > self.tn:
                    break
                name = self.text(ni)
                if not name or not all(32 <= ord(c) < 127 for c in name):
                    break
                recs.append((start, name))
            else:
                starts = [r[0] for r in recs]
                if starts[0] != 0 or any(b <= a for a, b in zip(starts, starts[1:])):
                    continue
                if not (0 < self.tn - starts[-1] < 0x10000):
                    continue
                out = []
                for i, (start, name) in enumerate(recs):
                    end = recs[i + 1][0] if i + 1 < len(recs) else self.tn
                    out.append((start, end, name))
                return out
        raise RuntimeError('image table not found')

    def type_image(self, idx):
        """Owning assembly name for a type index (binary search over images)."""
        lo, hi = 0, len(self._images) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            start, end, name = self._images[mid]
            if idx < start:
                hi = mid - 1
            elif idx >= end:
                lo = mid + 1
            else:
                return name
        return None

    def image_method_count(self, name):
        """Number of MethodDef rows the image contributes (its token range)."""
        if name in self._image_methods:
            return self._image_methods[name]
        total = 0
        for start, end, image in self._images:
            if image != name:
                continue
            for t in range(start, end):
                rec = self.type_record(t)
                total += struct.unpack_from('<H', rec, 0x3A)[0]
            break
        self._image_methods[name] = total
        return total

    def _find_codegen_modules(self):
        """moduleName -> [(methodPointerCount, methodPointers VA)].

        Each managed assembly becomes one `Il2CppCodeGenModule`:

            const char*                  moduleName;         +0x00
            uint32_t                     methodPointerCount; +0x08
            const Il2CppMethodPointer*   methodPointers;     +0x10

        CodeRegistration itself is not reachable from a named export, so the
        records are located by shape: a qword pointing at a printable `.dll`
        string, a plausible count, and a pointer array whose non-null entries
        are all native code. The count is cross-checked against the metadata
        in `image_method_count()`, so a wrong candidate cannot win by accident.
        """
        d, ib, isz = self.dll, self.imagebase, self.imagebase + self.imagesize
        images = {name for _, _, name in self._images}
        out = {}
        # A qword VA in this image always has the bytes `01 00 00 00` in its
        # high dword. Finding those keeps the scan in C instead of walking
        # 18M qwords in Python.
        needle = b'\x01\x00\x00\x00'
        pos = d.find(needle)
        while pos >= 0:
            p = pos - 4
            if p >= 0 and p % 8 == 0:
                cnt = struct.unpack_from('<I', d, p + 8)[0]
                arr = struct.unpack_from('<Q', d, p + 16)[0]
                if 1 <= cnt < 400000 and ib <= arr < isz:
                    name = self.text_va(struct.unpack_from('<Q', d, p)[0])
                    if name in images:
                        try:
                            fo = self.fileoff(arr)
                        except ValueError:
                            fo = -1
                        if 0 <= fo and fo + 8 * min(cnt, 160) <= len(d):
                            sample = [struct.unpack_from('<Q', d, fo + 8 * k)[0]
                                      for k in range(min(cnt, 160))]
                            code = [q for q in sample if q]
                            if code and all(self.is_code(q) for q in code):
                                out.setdefault(name, []).append((cnt, arr))
            pos = d.find(needle, pos + 1)
        return out

    def text_va(self, va, cap=160):
        """Printable NUL-terminated C string at a VA, or None."""
        if not (self.imagebase <= va < self.imagebase + self.imagesize):
            return None
        try:
            off = self.fileoff(va)
        except ValueError:
            return None
        end = self.dll.find(b'\x00', off, off + cap)
        if end < 0 or end - off < 2:
            return None
        raw = self.dll[off:end]
        if not all(32 <= c < 127 for c in raw):
            return None
        return raw.decode('ascii')

    def codegen_module(self, name, method_count=None):
        """Pick the module record whose count matches the image, if possible."""
        for cnt, arr in self._mods.get(name, ()):
            if method_count is None or cnt == method_count:
                return cnt, arr
        return None

    # ---- metadata helpers ------------------------------------------------
    def text(self, i):
        if i < 0 or i >= len(self.strs):
            return ''
        return self.strs[i:self.strs.index(b'\x00', i)].decode('utf-8', 'replace')

    def type_name(self, idx):
        p = self.to + idx * 82
        ni, ns = struct.unpack_from('<II', self.m, p)
        ns, ni = self.text(ns), self.text(ni)
        return f'{ns}.{ni}' if ns else ni

    def type_record(self, idx):
        p = self.to + idx * 82
        return self.m[p:p + 82]

    def type_index_by_name(self):
        if not hasattr(self, '_byname'):
            self._byname = {}
            for i in range(self.tn):
                self._byname.setdefault(self.type_name(i), i)
        return self._byname

    def fields(self, idx):
        rec = self.type_record(idx)
        start = struct.unpack_from('<I', rec, 0x1A)[0]
        count = struct.unpack_from('<H', rec, 0x3E)[0]
        offs = self.q(self._fields_array + idx * 8)
        rows = []
        for j in range(count):
            ni, ty, tok = struct.unpack_from('<III', self.m, self.fo + (start + j) * 12)
            desc = self.typedesc(self.q(self._types_array + ty * 8))
            rows.append({'name': self.text(ni), 'offset': self.i32(offs + j * 4),
                         'static': bool(self._field_type_attrs(ty) & 0x50),
                         'type': desc})
        return rows

    def methods(self, idx):
        rec = self.type_record(idx)
        start = struct.unpack_from('<I', rec, 0x1E)[0]
        count = struct.unpack_from('<H', rec, 0x3A)[0]
        rows = []
        for j in range(count):
            p = self.mo + (start + j) * 32
            ni, tok = struct.unpack_from('<I', self.m, p)[0], struct.unpack_from('<I', self.m, p + 0x14)[0]
            flags, iflags, slot, pcount = struct.unpack_from('<HHHH', self.m, p + 0x18)
            rows.append({'name': self.text(ni), 'token': tok, 'flags': flags,
                         'params': pcount, 'rva': self.method_rva(idx, tok)})
        return rows

    def method_rva(self, type_idx, token):
        """Native address of a MethodDef, via its assembly's codegen module.

        MethodDef tokens are RIDs local to the owning assembly, so the row is
        `(token & 0xFFFFFF) - 1` into that image's `methodPointers` array. The
        module is selected by the image that owns the declaring type, and its
        pointer count must equal the image's MethodDef count - that is what
        tells the real record apart from look-alike tables.
        """
        if (token >> 24) != 6:
            return None
        name = self.type_image(type_idx)
        if name is None:
            return None
        mod = self.codegen_module(name, self.image_method_count(name))
        if mod is None:
            return None
        cnt, arr = mod
        row = (token & 0xFFFFFF) - 1
        if row < 0 or row >= cnt:
            return None
        try:
            va = self.q(arr + row * 8)
        except ValueError:
            return None
        return va - self.imagebase if self.is_code(va) else None

    def typedesc(self, va, depth=0):
        try:
            data, bits = struct.unpack_from('<QI', self.dll, self.fileoff(va))
        except (ValueError, struct.error):
            return {'kind': '?'}
        kind = (bits >> 16) & 0xFF
        out = {'kind': KIND.get(kind, hex(kind))}
        if kind in (17, 18) and data < self.tn:
            out['name'] = self.type_name(data)
        if kind == 21 and depth < 3:
            try:
                core, inst = struct.unpack_from('<QQ', self.dll, self.fileoff(data))
                out['definition'] = self.typedesc(core, depth + 1)
                argc = struct.unpack_from('<I', self.dll, self.fileoff(inst))[0]
                args = self.q(inst + 8)
                if argc < 16:
                    out['arguments'] = [self.typedesc(self.q(args + 8 * i), depth + 1) for i in range(argc)]
            except (ValueError, struct.error):
                out['generic'] = True
        return out

    def string_literals(self):
        """Printable runs of the UTF-8 literal blob.

        The literal offset table is a 4-byte-per-entry index into a blob with
        NUL separators; entry alignment differs between builds, so runs are
        recovered by scanning for printable sequences instead.
        """
        _, _, lc = struct.unpack_from('<III', self.m, 0x08)
        do, dsz, dc = struct.unpack_from('<III', self.m, 0x14)
        if lc == 0 or dc == 0:
            return []
        blob = self.m[do:do + dsz]
        out = []
        for run in re.findall(rb'[\x20-\x7e]{3,}', blob):
            out.append(run.decode('utf-8', 'replace'))
        return out


def fmt_type(t):
    if 'name' in t:
        return t['name']
    if 'definition' in t:
        d = fmt_type(t['definition'])
        a = ', '.join(fmt_type(x) for x in t.get('arguments', []))
        return f'{d}<{a}>'
    return t['kind']


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'find'
    args = sys.argv[2:]
    meta = Meta()
    if cmd == 'find':
        for pat in args:
            rx = re.compile(pat, re.I)
            hits = [meta.type_name(i) for i in range(meta.tn) if rx.search(meta.type_name(i))]
            print(f'=== {pat}: {len(hits)} types')
            for h in hits:
                print(' ', h)
    elif cmd == 'dump':
        byname = meta.type_index_by_name()
        for name in args:
            idx = byname.get(name)
            if idx is None:
                print('missing', name)
                continue
            print(f'=== {name} (type {idx})')
            for f in meta.fields(idx):
                print(f'  +0x{f["offset"]:03X}  {fmt_type(f["type"]):42s} {f["name"]}')
            for m in meta.methods(idx):
                rva = f'0x{m["rva"]:X}' if m['rva'] else '-'
                print(f'  {rva:10s} params={m["params"]} flags=0x{m["flags"]:04X}  {m["name"]}')
    elif cmd == 'methods':
        for pat in args:
            rx = re.compile(pat, re.I)
            print(f'=== method names /{pat}/')
            for i in range(meta.tn):
                ms = [m for m in meta.methods(i) if rx.search(m['name'])]
                if ms:
                    print(' ', meta.type_name(i))
                    for m in ms:
                        rva = f'0x{m["rva"]:X}' if m['rva'] else '-'
                        print(f'    {rva:10s} {m["name"]}')
    elif cmd == 'bulk':
        out_path = Path(args[0])
        pats = args[1:]
        rxs = [re.compile(p) for p in pats]
        report = {'game_assembly_sha256': hashlib.sha256(meta.dll).hexdigest(),
                  'metadata_version': 39, 'patterns': pats, 'types': {}}
        for i in range(meta.tn):
            name = meta.type_name(i)
            if not any(r.search(name) for r in rxs):
                continue
            report['types'][name] = {
                'type_index': i,
                'fields': [{'name': f['name'], 'offset': f['offset'], 'type': fmt_type(f['type'])}
                           for f in meta.fields(i)],
                'methods': [{'name': m['name'], 'token': m['token'], 'params': m['params'],
                             'flags': m['flags'],
                             'va': f"0x{m['rva']:X}" if m['rva'] else None}
                            for m in meta.methods(i)],
            }
        out_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(f'{len(report["types"])} types -> {out_path}')
    elif cmd == 'verify':
        checked = 0
        missing = []
        bad_images = 0
        nulls = 0
        for start, end, name in meta._images:
            mc = meta.image_method_count(name)
            if not mc:
                continue
            checked += 1
            mod = meta.codegen_module(name, mc)
            if mod is None:
                missing.append((name, mc))
                continue
            cnt, arr = mod
            bad = 0
            for t in range(start, end):
                if bad:
                    break
                for m in meta.methods(t):
                    tok = m['token']
                    if (tok >> 24) != 6:
                        continue
                    row = (tok & 0xFFFFFF) - 1
                    if row >= cnt:
                        bad += 1
                        break
                    q = meta.q(arr + row * 8)
                    if q == 0:
                        nulls += 1
                    elif not meta.is_code(q):
                        bad += 1
                        break
            if bad:
                bad_images += 1
                print(f'{name}: bad method pointer')
        print(f'{checked} images, {bad_images} with bad pointers, '
              f'{len(missing)} without a codegen module, {nulls} null entries')
        for name, mc in missing:
            print(f'  missing module: {name} ({mc} methods)')
    elif cmd == 'strings':
        lits = meta.string_literals()
        blob = '\n'.join(lits)
        print(f'# {len(lits)} literal runs')
        for pat in args:
            rx = re.compile(pat, re.I)
            seen = set()
            print(f'=== /{pat}/')
            for s in lits:
                for m in rx.finditer(s):
                    a = max(0, m.start() - 60)
                    frag = s[a:m.end() + 60].replace('\n', ' ')
                    if frag in seen:
                        continue
                    seen.add(frag)
                    print(' ', frag)
                    if len(seen) >= 40:
                        break
                if len(seen) >= 40:
                    break
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
