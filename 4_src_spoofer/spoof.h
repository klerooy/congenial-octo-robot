/* spoof.h - shared definitions for the RR hardware-identity spoofer.
 *
 * Driverless build.  Every vector writes registry keys, files or the NTFS boot
 * sector; no kernel driver is loaded, mapped or referenced.
 *
 * Identity vectors:
 *   disk      - PnP cache model strings (IOCTL serial needs a driver)
 *   firmware  - SMBIOS strings written to the mssmbios registry cache
 *   biosreg   - HKLM\HARDWARE\DESCRIPTION\System\BIOS mirror
 *   nic       - MAC, through the adapter's NetworkAddress value + restart
 *   gpu       - class-key strings and PnP properties (opt-in)
 *   monitor   - EDID override blocks + display restart
 *   winid     - MachineGuid, ProductId, SQM id, install timestamps
 *   volume    - NTFS volume serial in the boot sector
 *   tpm       - cached firmware version and endorsement public key
 *   extra     - HwProfileGuid, BuildGUID, SusClientId, InstallationID
 *   traces    - game analytics/crash files that cache old device ids
 *   hostname  - Windows computer name
 */
#ifndef RR_SPOOF_H
#define RR_SPOOF_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#define SPOOF_VERSION "2.0-driverless"

/* Vector bits.  The GUI and CLI use the same masks. */
#define VEC_DISK        0x0001u
#define VEC_FIRMWARE    0x0002u
#define VEC_BIOSREG     0x0004u
#define VEC_NIC         0x0008u
#define VEC_GPU         0x0010u
#define VEC_MONITOR     0x0020u
#define VEC_WINID       0x0040u
#define VEC_VOLUME      0x0080u
#define VEC_MACHINE_SID 0x0100u
#define VEC_TPM         0x0200u
#define VEC_EXTRA       0x0400u
#define VEC_TRACES      0x0800u
#define VEC_HOSTNAME    0x1000u
#define VEC_ALL         0x1FFFu

/* Journal vectors are numbered, one journal per vector. */
#define JV_DISK    1u
#define JV_SMBIOS  2u
#define JV_BIOSREG 3u
#define JV_NIC     4u
#define JV_GPU     5u
#define JV_MONITOR 6u
#define JV_WINID   7u
#define JV_VOLUME  8u
#define JV_MSID    9u
#define JV_TPM     10u
#define JV_EXTRA   11u
#define JV_TRACES  12u
#define JV_HOSTNAME 13u

#define SP_MAX_DISKS       16
#define SP_MAX_PATCHES     192
#define SP_PATCH_OLD       64
#define SP_PATCH_NEW       64
#define SP_RULE_STR        96

/* Channel.  The name is encoded so it does not appear as a plain string in
 * either image; the driver decodes the same bytes with XOR 0xA7. */
#define SP_CHANNEL_BYTES   0x40000u
#define SP_OFF_REQ         0x0000u
#define SP_OFF_REP         0x0040u
#define SP_OFF_GEN         0x0080u
#define SP_OFF_DATA        0x1000u
#define SP_DUMP_OFF        0x800u    /* last disk reply blob, inside DATA */
#define SP_DATA_MAX        (SP_CHANNEL_BYTES - SP_OFF_DATA)

#define SP_OP_PING         0x00u
#define SP_OP_SMBIOS       0x01u
#define SP_OP_DISK         0x02u
#define SP_OP_TPM          0x03u
#define SP_OP_STAT         0x04u
#define SP_OP_STOP         0xFEu

#define SP_WIRE_KEY        0x5A5A5A6Bu
/* Driver/user protocol revision, carried back in SP_REP.reserved on PING.  An
 * instance that answers but reports anything else predates this build and must
 * be replaced by a reboot (a second mapped image is not attempted).  The value
 * lives in spoof_proto.h, which the driver includes too, so the two sides can
 * never drift. */
#include "spoof_proto.h"
#define SP_PROTO           SPOOF_WIRE_PROTO
/* The driver compares the decoded constants; the magic is an ID, not a
 * secret.  Keep these equal to req_magic()/rep_magic() in spoof_drv.c. */
#define SP_REQ_MAGIC       0x32505253u   /* 'SRP2' */
#define SP_REP_MAGIC       0x32505252u   /* 'RRP2' */

/* Stage markers returned in SP_REP.stage. */
#define SP_ST_PING         0x50u
#define SP_ST_SMBIOS_OK    0x60u
#define SP_ST_SMBIOS_NOPAT 0x61u   /* ntoskrnl pattern not found          */
#define SP_ST_SMBIOS_NOMAP 0x62u   /* MmMapIoSpace failed                 */
#define SP_ST_SMBIOS_DRIFT 0x63u   /* guard bytes changed since scan      */
#define SP_ST_DISK_OK      0x70u
#define SP_ST_DISK_NODRV   0x71u   /* \\Device\\Harddisk0\\DR0 missing    */
#define SP_ST_DISK_NOADM   0x72u   /* caller token is not elevated        */
#define SP_ST_TPM_OK       0x80u
#define SP_ST_TPM_NODRV    0x81u   /* \\??\\TPM device not found          */
#define SP_ST_TPM_NOADM    0x82u   /* caller token is not elevated        */
#define SP_ST_BAD         0x52u

#pragma pack(push, 1)
typedef struct {
    uint32_t magic, seq, op;
    uint32_t pid;
    uint32_t a0, a1;
    uint64_t a, b;
} SP_REQ;

typedef struct {
    uint32_t magic, seq;
    int32_t  status;
    uint32_t stage;
    uint64_t hits;       /* patches applied / IRPs rewritten               */
    uint64_t blocks;     /* guard mismatches, skipped patches              */
    uint64_t physical;   /* SMBIOS table physical address, when known      */
    uint32_t length;     /* table length, when known                       */
    uint32_t reserved;
    uint32_t done;       /* disk: completion routine invocations           */
} SP_REP;

/* One same-length in-place SMBIOS edit.  old[] is the guard: the driver only
 * writes when the target still carries those bytes. */
typedef struct {
    uint32_t offset;
    uint32_t len;
    uint8_t  old[SP_PATCH_OLD];
    uint8_t  newb[SP_PATCH_NEW];
} SP_PATCH;

typedef struct {
    uint32_t count;
    uint32_t table_len;
    uint64_t expect0;        /* first 8 bytes of the table, for fallback   */
    uint32_t reserved[4];
} SP_SMBIOS_HDR;

/* Disk replacement rule.  Lengths are the exact byte lengths in the original
 * descriptor; the driver only overwrites same-length runs. */
typedef struct {
    uint32_t serial_len, model_len, rev_len;
    uint8_t  old_serial[64], new_serial[64];
    uint8_t  old_model[96],  new_model[96];
    uint8_t  old_rev[32],    new_rev[32];
} SP_RULE;

typedef struct {
    uint32_t count;
    uint32_t enabled;
    uint32_t reserved[6];
} SP_DISK_HDR;

/* TPM parameters.  Property values are the numeric TPM_PT_* values the wire
 * format carries big-endian; ek_type is a mask (1 = RSA-2048, 2 = ECC-P256). */
typedef struct {
    uint32_t enabled;
    uint32_t flags;          /* bit0 GetCapability, bit1 ReadPublic       */
    uint32_t manufacturer;   /* TPM_PT_MANUFACTURER, e.g. 'AMD\0'          */
    uint32_t vendor1, vendor2, vendor3, vendor4;
    uint32_t fw1, fw2;       /* TPM_PT_FIRMWARE_VERSION_1/2               */
    uint32_t ek_type;        /* mask of EK key types to rewrite           */
    uint32_t reserved0;
    uint8_t  ek_modulus[256];
    uint8_t  ek_ecc_x[32];
    uint8_t  ek_ecc_y[32];
    uint32_t reserved[4];
} SP_TPM_HDR;
#pragma pack(pop)

/* Disk identity captured from IOCTL_STORAGE_QUERY_PROPERTY. */
typedef struct {
    char serial[64];
    char model[96];
    char rev[32];
    char path[64];
} SP_DISK_ID;

typedef struct {
    unsigned count;
    struct {
        SP_DISK_ID oldid, newid;
    } rule[SP_MAX_DISKS];
} SP_DISK_SET;

/* Engine context.  All vector functions read the selection from here. */
typedef struct {
    unsigned vectors;
    int      force;
    int      dry_run;
    int      verbose;
    int      no_driver;   /* retained for CLI compatibility; always 1 */
    int      machine_sid;
    int      tpm_quote_key;
    char     volume[8];
    char     old_hostname[256];
    char     new_hostname[256];
    int      traces_cleaned;
    int      keep_hostname;   /* cycle: leave an already-applied hostname alone */

    SP_DISK_SET disk;
    int      disk_scan_ok;

    unsigned char* smbios_old;      /* raw SMBIOS table, strings included  */
    unsigned    smbios_old_len;
    unsigned char* smbios_new;
    unsigned    smbios_new_len;
    SP_PATCH*   smbios_patch;
    unsigned    smbios_patch_count;
    int         smbios_scan_ok;

    int      errors;
} SP_CTX;

/* ---- logging ----------------------------------------------------------- */
enum { SP_LOG_INFO = 0, SP_LOG_OK, SP_LOG_WARN, SP_LOG_ERR, SP_LOG_DEBUG };
typedef void (*sp_log_fn)(void* ctx, int level, const char* text);
void sp_set_log(sp_log_fn fn, void* ctx);
void sp_log_quiet(int on);
void sp_log(int level, const char* fmt, ...);
const char* sp_vec_name(unsigned bit);

/* ---- primitives -------------------------------------------------------- */
int  sp_is_admin(void);
void sp_random(void* buf, size_t n);
uint32_t sp_rand32(void);
void sp_guid(char out[40]);
void sp_mac(char out[13]);
void sp_hex(const unsigned char* in, size_t n, char* out);
int  sp_parse_hex(const char* in, unsigned char* out, size_t cap);
int  sp_mkdir(const char* path);
int  sp_exists(const char* path);
char* sp_progdata_path(const char* name);
void sp_sleep_ms(unsigned ms);
int  sp_file_write(const char* path, const void* data, size_t n);
int  sp_file_read(const char* path, void** out, size_t* n);
void sp_rand_alnum(char* out, size_t cap, size_t n);
void sp_mutate_serial(const char* src, char* out, size_t cap);
void sp_mutate_model(const char* src, char* out, size_t cap);
void sp_mutate_date(const char* src, char* out, size_t cap);
void sp_fit_model(const char* src, int gpu, char* out, size_t cap);

/* ---- registry ---------------------------------------------------------- */
int  sp_reg_get(const char* path, const char* name, DWORD* type,
                unsigned char** data, DWORD* len);
int  sp_reg_get_str(const char* path, const char* name, char* out, DWORD cap);
int  sp_reg_get_dword(const char* path, const char* name, DWORD* out);
int  sp_reg_get_qword(const char* path, const char* name, uint64_t* out);
int  sp_reg_set(const char* path, const char* name, DWORD type,
                const void* data, DWORD len);
int  sp_reg_set_str(const char* path, const char* name, const char* value);
int  sp_reg_set_dword(const char* path, const char* name, DWORD value);
int  sp_reg_set_qword(const char* path, const char* name, uint64_t value);
int  sp_reg_del(const char* path, const char* name);
int  sp_reg_key_exists(const char* path);
int  sp_reg_enum_subkeys(const char* path, char*** names, unsigned* count);
void sp_reg_free_list(char** names, unsigned count);

/* ---- journal ----------------------------------------------------------- */
#define SP_JK_REG  1u
#define SP_JK_BLOB 2u

typedef struct sp_journal sp_journal;
sp_journal* sp_journal_begin(unsigned vector);
int  sp_journal_reg(sp_journal* j, const char* path, const char* name,
                    DWORD type, const void* oldv, DWORD oldlen, int old_absent,
                    const void* newv, DWORD newlen);
int  sp_journal_blob(sp_journal* j, const char* tag,
                     const void* oldv, DWORD oldlen,
                     const void* newv, DWORD newlen);
int  sp_journal_commit(sp_journal* j);
void sp_journal_abort(sp_journal* j);
sp_journal* sp_journal_open(unsigned vector);
int  sp_journal_count(sp_journal* j);
int  sp_journal_next(sp_journal* j, unsigned* kind, char** name, DWORD* type,
                     unsigned char** oldv, DWORD* oldlen, int* old_absent,
                     unsigned char** newv, DWORD* newlen);
void sp_journal_close(sp_journal* j);
int  sp_journal_remove(unsigned vector);
int  sp_journal_exists(unsigned vector);
/* Returns -1 when there is no journal, -2 when at least one restore write
 * failed (journal kept), otherwise the number of settled records. */
int  sp_journal_revert(unsigned vector, int force, unsigned* drift);
int  sp_journal_verify(unsigned vector, unsigned* spoofed, unsigned* original,
                       unsigned* changed);
void sp_journal_dump(unsigned vector);
/* Split a journal record name ("path\x01value") in place. */
int  sp_journal_parts(char* full, char** path, char** value);

/* ---- vector modules ---------------------------------------------------- */
int sp_disk_scan(SP_CTX* c, int verbose);
int sp_disk_apply(SP_CTX* c, int restore);
int sp_disk_verify(SP_CTX* c);

int sp_smbios_scan(SP_CTX* c, int verbose);
int sp_smbios_apply(SP_CTX* c, int restore);
int sp_smbios_verify(SP_CTX* c);
int sp_smbios_selftest(void);

/* The identity strings the firmware currently exposes (already patched when
 * the physical vector ran).  The BIOS registry vector mirrors these so both
 * paths report the same machine. */
typedef struct {
    char bios_vendor[160];
    char bios_version[160];
    char bios_date[160];
    char sys_manufacturer[160];
    char sys_product[160];
    char sys_version[160];
    char sys_sku[160];
    char sys_family[160];
    char board_manufacturer[160];
    char board_product[160];
    char board_version[160];
} SP_FW_ID;
int sp_smbios_read_id(SP_FW_ID* out);
int sp_biosreg_apply(SP_CTX* c, int restore);
int sp_biosreg_verify(SP_CTX* c);

int sp_nic_apply(SP_CTX* c, int restore);
int sp_nic_verify(SP_CTX* c);

int sp_gpu_apply(SP_CTX* c, int restore);
int sp_gpu_verify(SP_CTX* c);
int sp_gpu_repair(SP_CTX* c);

int sp_monitor_apply(SP_CTX* c, int restore);
int sp_monitor_verify(SP_CTX* c);

int sp_winid_apply(SP_CTX* c, int restore);
int sp_winid_verify(SP_CTX* c);

int sp_volume_apply(SP_CTX* c, int restore);
int sp_volume_verify(SP_CTX* c);

int sp_tpm_scan(SP_CTX* c, int verbose);
int sp_tpm_apply(SP_CTX* c, int restore);
int sp_tpm_verify(SP_CTX* c);
int sp_tpm_present(void);

int sp_extra_apply(SP_CTX* c, int restore);
int sp_extra_verify(SP_CTX* c);

int sp_traces_apply(SP_CTX* c, int restore);
int sp_traces_verify(SP_CTX* c);

int sp_hostname_apply(SP_CTX* c, int restore);
int sp_hostname_verify(SP_CTX* c);

/* ---- channel client ---------------------------------------------------- */
int  sp_chan_ping(int timeout_ms, SP_REP* out);
int  sp_chan_probe(int timeout_ms, SP_REP* out);
int  sp_chan_smbios(const SP_SMBIOS_HDR* hdr, const SP_PATCH* patches,
                    uint32_t count, uint32_t table_len, SP_REP* rep,
                    int timeout_ms);
int  sp_chan_disk(const SP_DISK_HDR* hdr, const SP_RULE* rules,
                  uint32_t count, int enabled, SP_REP* rep, int timeout_ms);
int  sp_chan_tpm(const SP_TPM_HDR* hdr, SP_REP* rep, int timeout_ms);
int  sp_chan_stat(SP_REP* rep, int timeout_ms);
unsigned sp_chan_dump(unsigned char* out, unsigned cap);
int  sp_chan_stop(void);

/* ---- driver loader ----------------------------------------------------- */
int  sp_driver_load(const char* exe_dir, int verbose);
int  sp_driver_ready(void);
void sp_driver_unload_hint(void);

/* ---- engine ------------------------------------------------------------ */
int  sp_engine_scan(SP_CTX* c);
int  sp_engine_apply(SP_CTX* c);
int  sp_engine_verify(SP_CTX* c);
int  sp_engine_restore(SP_CTX* c);
int  sp_engine_cycle(SP_CTX* c);
int  sp_engine_preflight(SP_CTX* c);
int  sp_engine_repair(SP_CTX* c);
int  sp_engine_selftest(void);
void sp_engine_defaults(SP_CTX* c);

/* ---- autostart --------------------------------------------------------- */
int  sp_autostart_set(int remove, const char* exe_path);

/* ---- helpers shared by vectors ---------------------------------------- */
int  sp_restart_device(const GUID* classGuid, const char* instanceId, int wait_ms);
int  sp_restart_device_by_key(const GUID* classGuid, const char* matchName,
                              const char* matchValue, int wait_ms);
int  sp_get_device_instance(const GUID* classGuid, const char* matchName,
                            const char* matchValue, char* out, DWORD cap);
int  sp_set_device_string(const GUID* classGuid, const char* instanceId,
                          const GUID* propGuid, DWORD propId,
                          const wchar_t* value);
int  sp_admin_gate(const char* what);
int  sp_refresh_wmi(void);

/* CLI/GUI entry points */
int sp_cli_main(int argc, char** argv);
int sp_gui_run(void);

#endif /* RR_SPOOF_H */
