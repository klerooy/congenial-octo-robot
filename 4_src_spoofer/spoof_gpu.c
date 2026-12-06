/* spoof_gpu.c - GPU identity vector.
 *
 * DXGI's IDXGIAdapter::GetDesc().Description is filled from the PnP device
 * description, so the same string is written everywhere the display stack
 * caches it: the class key (DriverDesc, AdapterString, ChipType, BiosString),
 * the Control\Video mirror, and the DEVPKEY_Device_DeviceDesc/FriendlyName
 * properties.  The adapter is restarted so the video port re-reads the key.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setupapi.h>
#include <devguid.h>
#include <devpkey.h>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "uuid.lib")

#define GPU_CLASS_KEY \
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}"
#define VIDEO_KEY "SYSTEM\\CurrentControlSet\\Control\\Video"

typedef struct {
    char key[512];
    char old_name[256];
    char new_name[256];
    unsigned bytes;
} GPU;

static void pick_gpu(char* out, size_t cap, const char* src) {
    /* The installed card is a 4070 SUPER.  A candidate that is the real model
     * is never offered: after a restore the live name can be an older spoof
     * (e.g. 4060 Ti), so excluding only the live string is not enough. */
    static const char* nvidia[] = {
        "NVIDIA GeForce RTX 5070",
        "NVIDIA GeForce RTX 5080",
        "NVIDIA GeForce RTX 4080 SUPER",
        "NVIDIA GeForce RTX 3080 Ti",
        "NVIDIA GeForce RTX 4060 Ti"
    };
    static const char* amd[] = {
        "AMD Radeon RX 7800 XT",
        "AMD Radeon RX 6700 XT",
        "AMD Radeon RX 7600",
        "AMD Radeon RX 9070 XT"
    };
    static const char* intel[] = {
        "Intel Arc A770 Graphics",
        "Intel Arc B580 Graphics"
    };
    const char** list = nvidia;
    unsigned n = sizeof nvidia / sizeof nvidia[0];
    unsigned pick = 0, tries;
    if (src && (strstr(src, "AMD") || strstr(src, "Radeon"))) {
        list = amd; n = sizeof amd / sizeof amd[0];
    } else if (src && strstr(src, "Intel")) {
        list = intel; n = sizeof intel / sizeof intel[0];
    }
    sp_id_reset(src && src[0] ? src : "gpu");
    /* Never keep the model that is already installed: a same-name "spoof" is
     * worse than no spoof, because it looks applied in the journal while DXGI,
     * SetupAPI and WMI still report the real card (this happened with the
     * random pick landing on the original 4070 SUPER). */
    for (tries = 0; tries < 64; ++tries) {
        pick = sp_id32() % n;
        if (!src || _stricmp(list[pick], src) != 0) break;
    }
    if (src && _stricmp(list[pick], src) == 0)
        pick = (pick + 1) % n;
    strcpy_s(out, cap, list[pick]);
}

int sp_gpu_apply(SP_CTX* c, int restore) {
    char** subs = NULL;
    unsigned count = 0, i;
    sp_journal* j;
    unsigned done = 0;

    if (restore) {
        unsigned drift = 0;
        sp_journal* rj = sp_journal_open(JV_GPU);
        char** subs = NULL;
        unsigned count = 0;
        if (rj) {
            unsigned kind;
            char* name;
            DWORD type, oldlen, newlen;
            unsigned char *oldv, *newv;
            int absent;
            while (sp_journal_next(rj, &kind, &name, &type, &oldv, &oldlen,
                                  &absent, &newv, &newlen)) {
                wchar_t wold[256];
                if (kind != SP_JK_BLOB || oldlen == 0 || oldlen > 255) continue;
                MultiByteToWideChar(CP_ACP, 0, (const char*)oldv, -1, wold, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, name,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wold);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, name,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wold);
            }
            sp_journal_close(rj);
        }
        {
            int n = sp_journal_revert(JV_GPU, c->force, &drift);
            if (n == -1) {
                sp_log(SP_LOG_WARN, "gpu: no journal to restore");
                return 0;
            }
            if (n == -2) {
                sp_log(SP_LOG_ERR,
                       "gpu: one or more restore writes failed; journal kept");
                return 0;
            }
            if (drift && !c->force) {
                sp_log(SP_LOG_WARN,
                       "gpu: %u value(s) drifted; journal kept (use --force)",
                       drift);
                return 0;
            }
        }
        sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 3000);
        sp_journal_remove(JV_GPU);
        sp_log(SP_LOG_OK, "gpu: restored, drift=%u", drift);
        return 1;
    }

    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_log(SP_LOG_ERR, "gpu: no display class entries");
        return 0;
    }

    j = sp_journal_begin(JV_GPU);
    if (!j) { sp_reg_free_list(subs, count); return 0; }

    for (i = 0; i < count; ++i) {
        char path[512];
        char desc[256] = "";
        char adap[256] = "";
        char chip[256] = "";
        char bios[256] = "";
        char newdesc[256], newchip[256];

        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc)) continue;
        sp_reg_get_str(path, "HardwareInformation.AdapterString", adap, sizeof adap);
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_reg_get_str(path, "HardwareInformation.BiosString", bios, sizeof bios);

        pick_gpu(newdesc, sizeof newdesc, desc);
        strcpy_s(newchip, sizeof newchip, newdesc);
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "gpu: \"%s\" -> \"%s\"", desc, newdesc);
            continue;
        }

        /* PnP description properties are what SetupAPI and DXGI expose.  Write
         * them and restart first: the display driver repopulates its
         * HardwareInformation strings during adapter start, so the class-key
         * copies are written afterwards and stay in place until the next
         * start. */
        {
            char inst[512];
            if (sp_get_device_instance(&GUID_DEVCLASS_DISPLAY, SPDRP_DEVICEDESC,
                                       desc, inst, sizeof inst)) {
                wchar_t wnew[256];
                MultiByteToWideChar(CP_ACP, 0, newdesc, -1, wnew, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wnew);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wnew);
                sp_journal_blob(j, inst, desc, (DWORD)strlen(desc) + 1,
                                newdesc, (DWORD)strlen(newdesc) + 1);
                sp_restart_device(&GUID_DEVCLASS_DISPLAY, inst, 4000);
            } else {
                sp_restart_device_by_key(&GUID_DEVCLASS_DISPLAY, desc, NULL, 4000);
            }
        }

#define JSTR(name, value) do { \
            unsigned char* ov = NULL; DWORD ol = 0, ot = 0; \
            int had = sp_reg_get(path, (name), &ot, &ov, &ol); \
            if (sp_reg_set_str(path, (name), (value))) \
                sp_journal_reg(j, path, (name), REG_SZ, ov, ol, !had, \
                               (value), (DWORD)strlen(value) + 1); \
            free(ov); \
        } while (0)

        JSTR("DriverDesc", newdesc);
        JSTR("HardwareInformation.AdapterString", newdesc);
        JSTR("HardwareInformation.ChipType", newchip);
        /* Win32_VideoController.VideoProcessor is read from this value, and the
         * adapter start rewrites it from the miniport, so it has to be stored
         * after the restart like the HardwareInformation block. */
        JSTR("VideoProcessor", newchip);
        if (bios[0]) {
            char nb[256];
            sp_mutate_serial(bios, nb, sizeof nb);
            JSTR("HardwareInformation.BiosString", nb);
        }
        {
            /* HardwareInformation.qwMemorySize is left alone: it is the VRAM
             * size DXGI reports, and contradicting the physical framebuffer is
             * what makes games misbehave. */
        }
#undef JSTR

        /* Mirror under Control\Video\{adapter}\0000.., which the video port
         * reads when it builds the adapter description.  Match the old or the
         * new name: the restart may already have refreshed it. */
        {
            char** vids = NULL;
            unsigned vc = 0, vi;
            if (sp_reg_enum_subkeys(VIDEO_KEY, &vids, &vc)) {
                for (vi = 0; vi < vc; ++vi) {
                    unsigned port;
                    for (port = 0; port < 4; ++port) {
                        char vpath[512], vdesc[256] = "";
                        _snprintf_s(vpath, sizeof vpath, _TRUNCATE,
                                    "%s\\%s\\%04u", VIDEO_KEY, vids[vi], port);
                        if (!sp_reg_get_str(vpath, "DriverDesc", vdesc, sizeof vdesc))
                            continue;
                        if (_stricmp(vdesc, desc) != 0 &&
                            _stricmp(vdesc, newdesc) != 0) continue;
                        {
                            unsigned char* ov = NULL; DWORD ol = 0, ot = 0;
                            int had = sp_reg_get(vpath, "DriverDesc", &ot, &ov, &ol);
                            if (sp_reg_set_str(vpath, "DriverDesc", newdesc))
                                sp_journal_reg(j, vpath, "DriverDesc", REG_SZ,
                                               ov, ol, !had, newdesc,
                                               (DWORD)strlen(newdesc) + 1);
                            free(ov);
                        }
                    }
                }
                sp_reg_free_list(vids, vc);
            }
        }
        sp_log(SP_LOG_OK, "gpu: \"%s\" -> \"%s\"", desc, newdesc);
        ++done;
    }
    sp_reg_free_list(subs, count);

    if (!done) {
        sp_journal_abort(j);
        if (!c->dry_run) sp_log(SP_LOG_ERR, "gpu: nothing applied");
        return c->dry_run ? 1 : 0;
    }
    if (!c->dry_run && !sp_journal_commit(j)) {
        sp_journal_abort(j);
        return 0;
    }
    return 1;
}

/* Rebuild the display name from the string the miniport publishes after an
 * adapter start, not from the journal.  A journal that recorded an already
 * spoofed name as its "original" leaves restore with nothing truthful to put
 * back; the adapter's own HardwareInformation.AdapterString is written by the
 * driver from the chip, so it survives that corruption. */
int sp_gpu_repair(SP_CTX* c) {
    char** subs = NULL;
    unsigned count = 0, i;
    int fixed_any = 0;

    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "gpu: repair needs an elevated prompt");
        return 0;
    }
    if (!c->dry_run) {
        /* The display driver repopulates HardwareInformation.* during adapter
         * start, so restart first and only then trust AdapterString. */
        sp_log(SP_LOG_INFO, "gpu: restarting the adapter to refresh the real strings");
        sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 5000);
    }
    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_log(SP_LOG_ERR, "gpu: no display class entries");
        return 0;
    }

    for (i = 0; i < count; ++i) {
        char path[512];
        char real[256] = "", desc[256] = "", chip[256] = "", proc[256] = "";

        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc) || !desc[0])
            continue;   /* Configuration / Properties, not an adapter key */
        if (!sp_reg_get_str(path, "HardwareInformation.AdapterString",
                            real, sizeof real) || !real[0]) {
            sp_log(SP_LOG_WARN, "gpu %s: adapter string is empty, skipped", subs[i]);
            continue;
        }
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_reg_get_str(path, "VideoProcessor", proc, sizeof proc);

        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "gpu %s: \"%s\" -> \"%s\" (real adapter string)",
                   subs[i], desc, real);
            ++fixed_any;
            continue;
        }

        /* PnP description first: DXGI and SetupAPI read this, not the class
         * key.  Match the instance by its current (possibly spoofed) name. */
        {
            char inst[512];
            char match[256];
            strcpy_s(match, sizeof match, desc[0] ? desc : real);
            if (sp_get_device_instance(&GUID_DEVCLASS_DISPLAY, SPDRP_DEVICEDESC,
                                       match, inst, sizeof inst)) {
                wchar_t wreal[256];
                MultiByteToWideChar(CP_ACP, 0, real, -1, wreal, 256);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_DeviceDesc.fmtid,
                                     DEVPKEY_Device_DeviceDesc.pid, wreal);
                sp_set_device_string(&GUID_DEVCLASS_DISPLAY, inst,
                                     &DEVPKEY_Device_FriendlyName.fmtid,
                                     DEVPKEY_Device_FriendlyName.pid, wreal);
                sp_restart_device(&GUID_DEVCLASS_DISPLAY, inst, 4000);
            } else {
                sp_log(SP_LOG_WARN, "gpu %s: device instance for \"%s\" not found",
                       subs[i], match);
            }
        }

        sp_reg_set_str(path, "DriverDesc", real);
        sp_reg_set_str(path, "HardwareInformation.AdapterString", real);
        sp_reg_set_str(path, "HardwareInformation.ChipType", real);
        sp_reg_set_str(path, "VideoProcessor", real);

        /* Keep the video port mirror in step; it caches the same description. */
        {
            char** vids = NULL;
            unsigned vc = 0, vi;
            if (sp_reg_enum_subkeys(VIDEO_KEY, &vids, &vc)) {
                for (vi = 0; vi < vc; ++vi) {
                    unsigned port;
                    for (port = 0; port < 4; ++port) {
                        char vpath[512], vdesc[256] = "";
                        _snprintf_s(vpath, sizeof vpath, _TRUNCATE,
                                    "%s\\%s\\%04u", VIDEO_KEY, vids[vi], port);
                        if (!sp_reg_get_str(vpath, "DriverDesc", vdesc, sizeof vdesc))
                            continue;
                        if (_stricmp(vdesc, desc) != 0 &&
                            _stricmp(vdesc, real) != 0) continue;
                        sp_reg_set_str(vpath, "DriverDesc", real);
                    }
                }
                sp_reg_free_list(vids, vc);
            }
        }
        sp_log(SP_LOG_OK, "gpu %s: \"%s\" -> \"%s\"", subs[i], desc, real);
        ++fixed_any;
    }
    sp_reg_free_list(subs, count);

    if (!fixed_any) {
        sp_log(SP_LOG_WARN, "gpu: nothing repaired");
        return 0;
    }
    if (!c->dry_run) sp_restart_device(&GUID_DEVCLASS_DISPLAY, NULL, 4000);
    return 1;
}

int sp_gpu_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_GPU);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "gpu: no journal to verify"); return 0; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livelen == newlen && memcmp(live, newv, newlen) == 0) ++spoofed;
        else if (livelen == oldlen && oldlen && memcmp(live, oldv, oldlen) == 0) ++original;
        else ++changed;
        free(live);
    }
    sp_journal_close(j);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "gpu: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}

/* Read-only preflight report.  The display name is spoofed but the adapter's
 * PCI VendorId/DeviceId is read straight from the device and cannot be changed
 * without a kernel hook.  MatchingDeviceId still carries the real IDs. */
int sp_gpu_residual_report(void) {
    char** subs = NULL;
    unsigned count = 0, i, found = 0;

    if (!sp_reg_enum_subkeys(GPU_CLASS_KEY, &subs, &count) || !count) {
        sp_reg_free_list(subs, count);
        sp_log(SP_LOG_INFO, "residual: no display class entries");
        return 0;
    }
    for (i = 0; i < count; ++i) {
        char path[512], desc[256] = "", match[256] = "", chip[256] = "";
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", GPU_CLASS_KEY, subs[i]);
        if (!sp_reg_get_str(path, "DriverDesc", desc, sizeof desc) || !desc[0])
            continue;
        sp_reg_get_str(path, "MatchingDeviceId", match, sizeof match);
        sp_reg_get_str(path, "HardwareInformation.ChipType", chip, sizeof chip);
        sp_log(SP_LOG_WARN,
               "residual: display %s desc=\"%s\" pci=\"%s\" chip=\"%s\" "
               "(PCI ids are read from the device)",
               subs[i], desc, match, chip);
        ++found;
    }
    sp_reg_free_list(subs, count);
    if (!found) sp_log(SP_LOG_INFO, "residual: no display adapter found");
    return (int)found;
}
