/* Wire protocol revision shared by the user-mode tool and the kernel image.
 *
 * This is the ONLY place the value is defined.  The driver is a standalone
 * translation unit (no user-mode headers), so it includes this file directly
 * as "../spoof_proto.h".  Bumping the value here forces both sides to be
 * rebuilt together: a mapped image that reports anything else is refused with
 * a reboot message instead of being driven with a mismatched layout.
 *
 * History:
 *   0x00010005  reply dump, stat counters, completion routine for async
 *               property replies
 *   0x00010006  property replies are rewritten only in the caller's output
 *               buffer after the dispatch returns; the kernel no longer
 *               touches IO_STACK_LOCATION (that caused bugcheck 0x44)
 *   0x00010007  the reply is rewritten from a completion routine planted only
 *               in the topmost stack location of the IRP; lower partmgr hops
 *               (volume, partition, disk) pass through untouched
 *   0x00010008  OP_UNLOAD: the resident image retires the borrowed vehicle
 *               (needed for signeddrv, whose IoCreateDriver wrapper leaves the
 *               service driver object without a DriverUnload)
 *   0x00010009  OP_DISK_RAM: patch the cached disk identity in kernel memory
 *               (classpnp/storport/miniport inquiry buffers, NVMe identify
 *               data) so it survives the park unload instead of only living
 *               in the IRP hook
 */
#ifndef SPOOF_PROTO_H
#define SPOOF_PROTO_H

#define SPOOF_WIRE_PROTO 0x00010009u

#endif /* SPOOF_PROTO_H */
