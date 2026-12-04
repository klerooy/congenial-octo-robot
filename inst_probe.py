import struct, sys
sys.path.insert(0, r"C:\Users\adm\Downloads\RobRunCheat-main\tools")
import harvest_il2cpp as H
meta = H.Meta()
print("reg", hex(meta._reg), "fields_array", hex(meta._fields_array), "tn", meta.tn, "fn", meta.fn if hasattr(meta,'fn') else '?')
for idx in (3638, 4905, 4321):
    rec = meta.type_record(idx)
    start = struct.unpack_from("<I", rec, 0x1A)[0]
    count = struct.unpack_from("<H", rec, 0x3E)[0]
    print("type", idx, meta.type_name(idx), "start", start, "count", count)
    print("   rec hex:", rec.hex())
    print("   fields:", [(f["name"], hex(f["offset"])) for f in meta.fields(idx)][:8])
