# Silent aim - task brief

Goal: a shot lands on the target's head **regardless of where the crosshair is
pointing**, and the view never moves. Visible aim (what exists) steers the mouse;
silent aim rewrites the shot itself.

Nothing below is speculation about a game I cannot run. Each section names the
file, the address walk or the offset that makes it checkable. Anything that needs
a live process says so.

---

## 1. What the payload already has

| capability | where |
|---|---|
| per-frame worker with the camera and the roster | `rr_aim.c` -> `rr_aim_update(players, count, camera, w, h)`, called from `rr_int.cpp` (frame thread, after the snapshot) |
| target and joint selection | `rr_aim_pick()`, `rr_trigger_pick()`, `rr_aim_point(player, group, camera, w, h, &world)` |
| camera basis and projection | `rr_game.h` -> `RR_CAMERA { pos, rot, fwd, right, up, fov }`, `game_w2s()` |
| raw memory | `rr_mem.h` -> `rr_read`, `rr_write`, `rr_read_batch`, `rr_read_pid`, `rr_write_pid` (64 KiB per request) |
| managed-object traversal | `rr_unity.h` -> `u_klass`, `u_class_name`, `u_is`, `u_static_fields`, `u_string`, list/dict helpers |
| class and object scans | `rr_classscan.c`, `rr_nodescan.c`, `rr_chain.c`, `rr_find.c` |
| resolved IL2CPP exports | `il2cpp_class_from_name`, `il2cpp_image_get_class`, `il2cpp_domain_get`, `il2cpp_domain_get_assemblies`, `il2cpp_runtime_invoke`, `il2cpp_object_new`, `il2cpp_thread_attach/detach` |
| managed field offsets | `robrun_offsets.h`, `robrun_sdk_offsets.h` |
| settings plumbing | `menu_bridge.h` (`BR_SETTINGS` macro), `rr_int.cpp` (`INT_CFG`, `cfg_apply`, ini, menu rows) |

The camera used by every projection is the same one the game renders with
(`camera=model`, resolved in `rr_game.c`), so a direction computed from
`camera->pos` and a joint point is in the same space as the game's own shot.

## 2. The address walk that has to be used first

`docs/il2cpp_signatures.md`, section **Method addresses**, has the layout for this
exact build:

```
Il2CppClass.methods   -> MethodInfo* [method_count]
MethodInfo +0x00        native code pointer (inside GameAssembly.dll)
MethodInfo +0x10        method name (C string)
MethodInfo +0x18        klass back-pointer (null on a generic stub)
```

and a working finder: `--methoda <Class> [name-filter]` walks `Il2CppClass` from
`+0x80` to `+0x1A0`, validates every pointer as landing inside the loaded
`GameAssembly.dll` image, and prints each method name with `GameAssembly+0xRVA`.
`--sigscan <pattern>` goes the other way (byte pattern with `??` wildcards).

That is the whole entry point for this task: **find the method that turns a
crosshair position / camera ray into a shot, and get its address.**

## 3. Where the shot is likely to be decided

Ordered by how cheaply they can be checked, not by how likely they are:

1. **A "shoot" method on the weapon or character model.** Class names that already
   appear in the tree: `BattleCharacterPrivateModel`, `PlayerClientModel`,
   `BattleCharacterModel`, `PlayerEntityModel`, `WeaponModel`, `BattleModel`.
   Method names to filter on: `Shoot`, `Fire`, `Shot`, `Attack`, `Hit`, `Damage`,
   `Projectile`, `Raycast`, `Trace`, `Ray`, `Aim`, `Target`, `Direction`.
   ```bat
   rr_probe.exe --methoda BattleCharacterPrivateModel Shoot
   rr_probe.exe --methoda PlayerClientModel Fire
   ```
2. **A direction getter** the shoot method calls, e.g. something like
   `GetShootDirection`, `GetAimPoint`, `Camera.ScreenPointToRay`. Hooking the
   *getter* is easier than hooking the shot: the return value is the thing to
   rewrite, and every caller inherits it.
3. **A field the shot reads.** If the fire path reads a world point or a direction
   out of the client model, writing that field each frame is silent aim with no
   code patch at all - the same trick nospread uses on the cone. Look for float
   triples near the fields already mapped in `robrun_offsets.h`, and check them by
   freezing the value and watching where bullets land.
4. **The camera transform itself.** Last resort and not silent: it moves the view.

## 4. How to hook, given this payload

- The payload has **no unload path**: the mapped image stays until the process
  exits. So the relay must live in memory that survives (`VirtualAlloc`), never in
  a code cave that could be reused, and the hook must be **idempotent** - patched
  once, disarmed by a flag, never re-patched.
- A 12-byte absolute `jmp [rip+0]` + 8-byte target is the simplest patch at an
  x64 method entry; `GameAssembly`'s code pages are mapped RX, so flip with
  `VirtualProtect` for the 12 bytes, write, restore protection. Save the
  overwritten prologue bytes and execute them from the relay before jumping to
  `entry+12`.
- Anything that takes a by-value `Vector3`/`Ray` argument has its argument in
  registers (`xmm0-2`, or `rcx/rdx` for a reference). Rewriting a by-value struct
  in a hook means saving and rebuilding the register file - doable but brittle.
  A getter that *returns* a `Vector3` (xmm0) or fills an `sret` pointer (`rcx`) is
  the cheaper target, and it is the same address walk.
- `MethodInfo +0x00` is the address to patch only when the method is not shared
  generic code. For a shared/generic entry (name present, klass back-pointer
  null) patch the concrete caller instead.
- Keep every write bounded: one patch, size 12, target validated to be inside the
  `GameAssembly` image (`rr_mem` can read the module range through the PEB walk in
  `rr_mem.c`).

## 5. The selection side is already solved

`rr_aim_point(player, RR_AIM_HEAD, camera, w, h, &point)` returns the head in world
space for any player in the snapshot, and `snapshot_read` already filters dead
bodies, hidden bodies, vehicles and loot. Silent aim therefore needs no new
targeting code: pick with `rr_aim_pick` as RAGE does today, take the
`RR_AIM_PICK` it returns (`.player`, `.point`), and hand `.point` to the shot
redirect.

For a shot that leaves from a muzzle rather than the camera, the direction is
`normalize(point - origin)`; the origin comes from the weapon transform, which the
payload can read but does not map yet.

## 6. Switch and plumbing

Follow the nospread pattern, which is the newest switch in the tree:

1. `menu_bridge.h`: `X(silent_aim, 0, 0, 1) \` and bump `BR_VERSION`.
2. `rr_int.cpp`: field in `INT_CFG`, one line in the positional initialiser, a line
   in `cfg_apply`, a line in `cfg_save`/`cfg_load`, an enum row next to `M_NOSPREAD`,
   one entry in `row_tab`, one case in `menu_text` and one in `menu_set`.
3. `rr_aim.c`: call the redirect from `rr_aim_update` after the pick, before the
   trigger, and gate it on `config->silent_aim`.
4. RAGE preset: `rage.silent_aim = 1;` if the mode should imply it.

## 7. Tests (offline, no game)

`tests/aim_checks.c` and `tests/aim_full_checks.c` compile the real `rr_aim.c`
against mocks and already cover the picker, the snap loop and the trigger. Add:

- **direction math**: for a known camera and a known head point, the produced
  direction normalises to the expected values, is `NaN`-safe, and is invariant
  under resolution (it must not depend on `w`/`h`);
- **relay bytes**: the trampoline builder emits the exact 12-byte patch + 8-byte
  target for a known entry address, and refuses an address outside the module
  range;
- **fail closed**: a null or unreadable entry address, a dead player, or a point
  behind the camera leaves the hook disarmed and the shot untouched;
- **arm/disarm**: disarming restores the original bytes and a second arm does not
  stack a second patch.

`tests/run_checks.bat` must stay green: `SELFTEST OK (0 failures)` and
`ALL OFFLINE CHECKS PASSED`.

## 8. Constraints

- MSVC x64, `/MT`, C11 and C++17 as the existing files use them. No new
  dependencies.
- Memory access only through `rr_mem.h`; no `ReadProcessMemory` on the game.
- Bounded everything: fixed patch size, validated module range, no unbounded scan
  per frame.
- The reader layer stays read-only where tests assert it:
  `tests/verify_changes.py` asserts zero writes inside `snapshot_read_spread`; keep
  new writes out of readers.
- Comments say why, not what; no debug prints per frame except a throttled
  `ilog("silent: ...")` line like the existing `aim:` and `nospread:` lines.

## 9. What is unknown and must be measured

- Which method actually builds the shot direction (see section 3).
- Whether the shot origin is the camera or the muzzle.
- Whether the client computes the direction or the server does. If the server
  derives the shot from the replicated view direction, no client hook is silent -
  the view has to move, and that is the answer, not a workaround.
- Whether `VirtualProtect` on the `GameAssembly` code section succeeds under the
  anti-cheat's page protection (try it; if it fails, the field-write route in
  section 3.3 is the fallback).

---

## 10. What is implemented (2026-12-02)

The redirect target turned out to be a call site, not a method entry:

| item | value |
|---|---|
| shot builder | `PlayerShotsUpdater.Update`, `GameAssembly+0xC5A3B0` |
| `ShotArgsModel` | `[rbx+0x20]` inside that method |
| `get_Position` | `+0x490F6C0`, called at `+0xC5A56D` (sret: `rcx` out, `rdx` this) |
| `get_Direction` | `+0x490F5F0`, called at `+0xC5A58F` (sret: `rcx` out, `rdx` this) |
| call bytes in the installed client | `E8 5C 50 CB 03 4C 8B 43` (target resolves to `0x490F5F0`) |
| image check | `SizeOfImage 0x09085000`, PE stamp `0x6B0EC449` (same constants as the camera hook) |

The hook rewrites only the 32-bit displacement at `0xC5A58F+1` with an aligned
`InterlockedCompareExchange` (site+1 is 4-byte aligned), pointing the call at a
`jmp [rip+0]` relay in `VirtualAlloc` memory. The opcode and the next instruction
are untouched and a shot already in flight executes either the original getter or
the relay, never a torn instruction. The relay calls the original getter, calls
`get_Position` for the shot origin, asks `rr_silent_direction` for the replacement,
writes it into the caller's 12-byte buffer and returns that buffer in `rax`, which
is what the caller reads at `0xC5A5A3`.

There is deliberately no unpatch: the mapped image never unloads, and restoring
the call while another thread is inside it would be a race. Arming is a flag
(`silent_aim`); with it off the relay still runs, sees the switch off, and returns
the original direction untouched. A second arm cannot stack a second patch
because the installer is idempotent and the image/call bytes are validated first.

Frame side (`rr_aim.c`): `aim_silent_update` runs on every frame where the switch
is on, independently of visible aim. It locks one player with `rr_aim_pick`
(head acquisition, the Aimbot tab's `aim_fov` ring and `aim_dist` range), resolves
`RR_AIM_HEAD` and `RR_AIM_CHEST` with the same LOS rule, and publishes the pair
plus the camera origin under a seqlock. `rr_silent_patch_snapshot` draws the
head/body choice once per shot from `silent_head` percent, falls back to the other
point when one is blocked, refuses targets older than 300 ms, and leaves the
caller's record untouched on any failure. `rr_silent_direction` keeps the local
predicted shot consistent with the same pair.

### The authoritative record (v32, settings v33)

Local prediction was only half the path: the server resolves damage from the
input snapshot, not from the predicted shot. `BattleInputModel.TryGetInputData`
(`+0x4582100`, `bool (long ts, out BattleInputData)`) is called by
`BattleInputUpdater.Update` at `+0xE811A8` and
`ForceSendInputUpdater.Update` at `+0xE857CE`; both pass the model in `rcx`, the
tick in `rdx`, and an `rsp+0x20` output record in `r8`. A relay replaces each
call, calls the original, and on a record with `IsShotInput` set writes
`Lx`/`Ly` = target yaw/pitch, sets `IsLookDirectionInput`, and zeroes
`ShotLookOffset`. Every other input tick is left byte-identical.

Both call sites are unaligned for a 4-byte displacement exchange
(`site+1 = 1` and `3` mod 4), so `silent_patch_call_suspended` collects the
process thread ids, suspends every thread except the installer, copies the five
call bytes, flushes the instruction cache, and resumes. Thread ids are collected
before the first suspension because the snapshot API may allocate and a
suspended thread can hold the process heap lock. Installation is idempotent:
each site is checked for the relay target before patching, so a partial failure
can be retried without stacking a second patch.

Settings: `silent_aim` (0/1), `silent_head` (0-100, default 90), and
`silent_fire_ms` (0-1000 ms, default 120) in `menu_bridge.h` with `BR_VERSION
33`, `INT_CFG`, and INI keys `silent`, `silent_head`, `silent_fire_ms`, plus a
`Silent Aim` panel on the AIM page. The redirect shares the Aimbot tab's
`aim_key`, `aim_fov`, and `aim_dist`; changing them retunes both paths at once.
`aim_key` is clamped to a real key, so the redirect is active only while that
key is held, and the same hold drives a synthetic left click every
`silent_fire_ms` (0 disables auto fire). A shot fired without the key keeps the
real view. The frame gate in `rr_int.cpp` runs for `aim || trigger || silent`,
and the log carries a throttled `silent: armed id=... fov=... key=... held=...
in_fov=... pred=... snap=... auto=...` line plus hook state changes.

Offline coverage added to `tests/aim_checks.c`: independent arming with the
shared aim key, 90/10 per-shot distribution over 1000 draws, chest-only at 0%,
blocked-head fallback with the fallback counter, stale-target refusal, disarm,
zero-length refusal, shot-record rewrite with movement and key-release refusal,
and the hold-key fire loop honoring its interval. `run_checks.bat` is green,
`build_int.bat` produces `rr_int.dll`, and `rr_game.c` / `rr_aim.c` also compile
with the external `/O2` flag set (the full overlay build only stops on the
missing WebView2 SDK in this environment, before any source is compiled).

### Still needs one live raid

1. Menu -> AIM -> Silent Aim: on, Headshot chance 90, auto fire 120 ms; set the
   Aimbot tab's hold key, FOV, and range (visible aim and trigger can stay off).
2. Join a raid and hold that key while firing at a wall with a player off-screen
   to the side. The view must not move; the impact/tracer must point at that
   player.
3. Read the log: `silent: hook=2 (shot redirect applied)` and an `armed` line
   with `snap` increasing (`pred` alone only proves local prediction). `snap`
   with a stable `hs`/`bs` split is the server-record path executing; `auto`
   proves the hold-key click loop.
4. Hit registration is the authority test. If `snap` rises while damage still
   follows the real view, the server is ignoring `Lx`/`Ly` for that shot class
   and the remaining route is the field/aim-point path, not a bigger patch.
