# ESP camera source

Goal: every box, skeleton and label lands on the body the frame actually
renders.

## What went wrong

The overlay projected with `BattleCameraModel` and a fixed **60 degree** FOV.
`BattleCameraModel` has no lens field, and the game changes the rendered vertical
FOV while playing: the aim log shows 55, 59, 60 and 76 degrees in the same
session. A smaller FOV than the render spreads every marker radially away from
the screen centre (boxes left of the leftmost model, right of the rightmost
model), which is exactly the "floating" in the reports. The pose itself was
fine: the offset is a pure scale about the screen centre, not a translation.

The reference build in `pasting/` projects with the model pose and a fixed 60,
which only works while the rendered lens really is 60.

## What the frame uses

Cinemachine writes the final camera into `CinemachineBrain.CurrentCameraState`
during `LateUpdate`, and `CinemachineBrain.PushStateToUnityCamera` hands that
state to the Unity `Camera`:

- `Lens.FieldOfView` (state +0x00) — the vertical FOV actually rendered
- `FinalPosition = RawPosition + PositionCorrection` (state +0x4C, +0x78)
- `FinalOrientation = RawOrientation * OrientationCorrection` (state +0x58,
  +0x84), with `Lens.Dutch` applied as a local roll
- `Lens.LensShift`, `Lens.GateFit`, `Lens.SensorSize` (state +0x18, +0x20, +0x28)

`CurrentCameraState` starts at `brain + 0xB0`. `read_brain_camera()` in
`rr_game.c` needs only the FOV and pose bounds; a zero sensor size or a stale
gate-fit is normal for a non-physical lens and is clamped instead of rejecting
the state.

## Selection

`read_camera()` projects with the `BattleCameraModel` pose (the third-person rig
the game keeps on the player) and takes **the lens from the brain**. The brain
pose is used only when the model is unavailable, and then only if the pose
fields are valid. The brain lens is trusted only while the brain is within 30 m
of the model, so a dormant menu brain cannot drag the FOV.

`game_refresh_render_camera()` re-reads the brain immediately before painting so
the marker uses the lens of the frame being presented, while the aim worker
keeps its coherent snapshot.

The model fields remain in `RR_CAMERA` for the fallback and for the diagnostic
(`model_pos`, `model_fwd`, `model_right`, `model_up`, `model_fov`).

## Brain discovery

The payload runs with `rr_set_no_threads(1)`, so the threaded battle scan is
off. The only route to `CinemachineBrain` is the `BattleAimTargetUpdater`, and
the resumable scene job used to search for it only when aim or trigger was on.
With ESP-only settings the brain was never found (`pose=model`, `fov=60` in the
log). `scene_job_needed()` now also requests that stage when any ESP feature is
on.

## Lens shift

`LensShift` is a physical-camera gate offset and this rig leaves it at zero. The
projection ignores it, matching the reference build:

```
ndc_x = (cx / cz) / (tan(fov/2) * aspect)
ndc_y = (cy / cz) / tan(fov/2)
```

## Diagnostic

`camdiag` in `C:\Users\Public\rr_int.log`, every 2 s:

```
camdiag: valid=1 pose=model lens=brain berr=0 fov=.. model_fov=..
         shift=../.. dutch=.. gate=.. sensor=..x.. dpos=.. dang=..
         pos=.. fwd=.. proj=../.. pid=..
```

- `pose`: `model` while the third-person rig is valid, `brain` only as fallback.
- `lens`: `brain` when the rendered FOV was read, `fallback` otherwise.
- `berr`: last brain-read failure code (`0` ok, `1` no aim updater, `2` updater
  class/battle mismatch, `3` no brain, `4` state read failed, `5` bad FOV).
- `fov` / `model_fov`: the lens used and the fixed 60 the old path used.
- `proj`: pixel offset for the nearest body's head between the brain lens (new)
  and the fixed-60 lens (old). This is the number that explains a visible float;
  near zero means the lens is not the remaining offset.
- `dpos` / `dang`: metres and degrees between the brain and model poses.

## Checks

Offline: `tests\run_checks.bat` (projection and aim math, no process).
Live: enter a battle, let the log write two `camdiag` lines, and compare `fov`
and `proj` with the on-screen gap. If `lens=brain` and `proj` matches the gap,
the fix is working. If `proj` is near zero and markers still float, the offset
is in the mesh/rig anchor, not in the camera.
