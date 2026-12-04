/* rr_shot_offsets.h - Shot-construction RVAs for the silent-aim redirect.
 *
 * Source: Rob Run GameAssembly.dll size 0x09085000, PE timestamp 0x6B0EC449
 * (the 2026-12-01 client update, IL2CPP metadata 39), the same image the
 * camera hook already validates.
 *
 * PlayerShotsUpdater.Update calls ShotArgsModel.get_Position (0x490F6C0) and
 * get_Direction (0x490F5F0) immediately before it builds the shot packet.
 * install_silent_shot() replaces the four displacement bytes of that one
 * get_Direction call with a relay, leaving the opcode and the following
 * instruction untouched.
 *
 * get_Direction is a normal sret method: rcx is the 12-byte output Vector3,
 * rdx is the model, and the return value points at rcx. That keeps the hook
 * ABI trivial and means no prologue is relocated.
 *
 * The displacement write is a 4-byte InterlockedCompareExchange at
 * RR_RVA_SHOT_DIR_CALL + 1, so a shot already in flight executes either the
 * old target or the relay, never a half-written instruction. The call site is
 * deliberately not patched as a 5-byte jump: 0xC5A58F is not 8-byte aligned,
 * and no aligned atomic write covers the opcode and all four displacement
 * bytes at once.
 */
#ifndef RR_SHOT_OFFSETS_H
#define RR_SHOT_OFFSETS_H

#define RR_RVA_SHOT_GET_POSITION 0x490F6C0u /* ShotArgsModel.get_Position */
#define RR_RVA_SHOT_GET_DIRECTION 0x490F5F0u /* ShotArgsModel.get_Direction */
#define RR_RVA_SHOT_DIR_CALL      0xC5A58Fu /* call inside PlayerShotsUpdater.Update */

/* Authoritative input snapshots. BattleInputModel.TryGetInputData(long ts,
 * out BattleInputData) is called by BattleInputUpdater.Update (0xE811A8) and
 * ForceSendInputUpdater.Update (0xE857CE). The record those calls fill carries
 * Lx/Ly and ShotLookOffset and is what the server receives, so redirecting the
 * local predicted shot alone left damage at the real view. The call sites are
 * not 4-byte aligned (site+1 = 1/3 mod 4), so the 5-byte call is replaced under
 * a full thread suspension rather than with an atomic displacement write. */
#define RR_RVA_INPUT_TRY_GET      0x4582100u /* BattleInputModel.TryGetInputData */
#define RR_RVA_INPUT_CALL_SNAPSHOT 0xE811A8u /* BattleInputUpdater.Update */
#define RR_RVA_INPUT_CALL_FORCE    0xE857CEu /* ForceSendInputUpdater.Update */

#endif /* RR_SHOT_OFFSETS_H */
