/* rr_cam_offsets.h - Camera-lock fields and method RVAs.
 *
 * Source: Rob Run GameAssembly.dll size 0x09085000, PE timestamp 0x6B0EC449
 * (the 2026-12-01 client update, IL2CPP metadata 39). Field layouts are read
 * from the new metadata; `tools/harvest_il2cpp.py` maps the method RVAs through
 * the codegen modules, and `RR_CAM_STATE_*` matches `Cinemachine.CameraState`
 * (struct offsets are the metadata field offsets minus the 0x10 boxed header).
 *
 * install_camera_push() verifies the GameAssembly image size and PE timestamp
 * before patching, so a different game build falls back to mouse aim instead
 * of writing into the wrong layout.
 */
#ifndef RR_CAM_OFFSETS_H
#define RR_CAM_OFFSETS_H

/* Managed fields (supplemental SDK). */
#define RR_OFF_AIM_ROT_INPUT       0x38u /* BattleAimTargetUpdater._playerRotationInput */
#define RR_OFF_ROTIN_YAW           0x10u /* PlayerRotationInputModel._yaw */
#define RR_OFF_ROTIN_PITCH         0x14u /* PlayerRotationInputModel._pitch */
#define RR_OFF_BATTLE_ROTATION     0x40u /* BattleModel.<PlayerRotationInput>k__BackingField */
#define RR_OFF_BATTLE_INPUT        0x50u /* BattleModel.<BattleInputModel>k__BackingField */

/* Managed method RVAs. */
#define RR_RVA_SET_PLAYER_ROTATION      0xC3B9C0u  /* PlayerRotationInputModel.SetRotation(float yaw, float pitch, float roll) */
#define RR_RVA_BATTLE_INPUT_SET_LOOK    0x45826A0u /* BattleInputModel.set_LookDirection(Vector2) */
#define RR_RVA_BRAIN_PUSH_CALL          0xDD8678u  /* ProcessActiveCamera: `call PushStateToUnityCamera` site */
#define RR_RVA_BRAIN_PUSH_STATE         0xDD8700u  /* CinemachineBrain.PushStateToUnityCamera */

/* The call site carries a fixed 0x83-byte forward displacement and is followed
 * by `48 8D 8F` (lea rcx, [rdi+..]); install_camera_push() verifies both
 * before replacing the five displacement bytes. Keep the two RVAs consistent:
 * PUSH_CALL + 5 + 0x83 == PUSH_STATE. */

/* Native Cinemachine CameraState layout used by the push hook. */
#define RR_CAM_STATE_SIZE               0xE8u
#define RR_CAM_STATE_DUTCH              0x10u
#define RR_CAM_STATE_POS                0x4Cu
#define RR_CAM_STATE_ROT                0x58u
#define RR_CAM_STATE_CORRECTION         0x78u
#define RR_CAM_STATE_ROT_CORRECTION     0x84u
#define RR_CAM_STATE_BLEND_HINT         0x94u

/* Managed CinemachineBrain.CurrentCameraState starts at brain+0xB0; the
 * lens is the first member of that state. These are state-relative, matching
 * the offsets above (CameraState.Lens.FieldOfView == state+0). */
#define RR_BRAIN_STATE                  0xB0u
#define RR_BRAIN_STATE_SIZE             0x98u
#define RR_CAM_STATE_LENS_FOV           0x00u
#define RR_CAM_STATE_LENS_SHIFT         0x18u
#define RR_CAM_STATE_LENS_GATE          0x20u
#define RR_CAM_STATE_LENS_SENSOR        0x28u

/* Verified GameAssembly image for the build above. */
#define RR_CAM_BUILD_SIZE               0x09085000u
#define RR_CAM_BUILD_TIMESTAMP          0x6B0EC449u

#endif /* RR_CAM_OFFSETS_H */
