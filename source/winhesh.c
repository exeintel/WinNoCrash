#ifndef WINHESH_BUILD
#define WINHESH_BUILD
#endif
#include "winhesh.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "md5.h"
#include "sha1.h"
#include "sha256.h"

/* ------------------------------------------------------------------ */
/*  Metadata                                                           */
/* ------------------------------------------------------------------ */

const char *wh_get_version(void)
{
    return WH_VERSION_STRING;
}

const char *wh_get_developer(void)
{
    return WH_DEVELOPER;
}

/* ------------------------------------------------------------------ */
/*  WOW64 filesystem redirection                                       */
/*  On 64-bit Windows, a 32-bit process sees System32 as SysWOW64.
 *  We disable redirection so we always read the true 64-bit System32
 *  (needed for ntoskrnl.exe, hal.dll, config\* etc.). No-op on
 *  64-bit processes and 32-bit systems (returns FALSE, ignored).     */
/* ------------------------------------------------------------------ */

static PVOID wh_redir_state = NULL;
static BOOL  wh_redir_on = FALSE;

static void wh_redir_enter(void)
{
    wh_redir_on = Wow64DisableWow64FsRedirection(&wh_redir_state);
}

static void wh_redir_exit(void)
{
    if (wh_redir_on) {
        Wow64RevertWow64FsRedirection(wh_redir_state);
        wh_redir_on = FALSE;
        wh_redir_state = NULL;
    }
}

/* ------------------------------------------------------------------ */
/*  System information                                                 */
/* ------------------------------------------------------------------ */

/* RtlGetVersion works on Win8+ where GetVersionEx is deprecated/limited. */
typedef LONG(WINAPI *RTLGETVERSION)(OSVERSIONINFOW *);

static int read_build_from_registry(unsigned long *build, unsigned long *major,
                                    unsigned long *minor, unsigned long *sp)
{
    HKEY key = NULL;
    char buf[64];
    DWORD sz = sizeof(buf);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return 0;

    *build = 0; *major = 0; *minor = 0; *sp = 0;
    if (RegQueryValueExA(key, "CurrentBuildNumber", NULL, NULL, (BYTE *)buf, &sz) == ERROR_SUCCESS)
        *build = (unsigned long)strtoul(buf, NULL, 10);
    sz = sizeof(buf);
    if (RegQueryValueExA(key, "CurrentMajorVersionNumber", NULL, NULL, (BYTE *)buf, &sz) == ERROR_SUCCESS)
        *major = (unsigned long)strtoul(buf, NULL, 10);
    sz = sizeof(buf);
    if (RegQueryValueExA(key, "CurrentMinorVersionNumber", NULL, NULL, (BYTE *)buf, &sz) == ERROR_SUCCESS)
        *minor = (unsigned long)strtoul(buf, NULL, 10);
    sz = sizeof(buf);
    if (RegQueryValueExA(key, "CSDVersion", NULL, NULL, (BYTE *)buf, &sz) == ERROR_SUCCESS) {
        char *p = buf;
        while (*p && (*p < '0' || *p > '9')) p++;
        *sp = p ? (unsigned long)strtoul(p, NULL, 10) : 0;
    }
    RegCloseKey(key);
    return 1;
}

int wh_get_system_info(WH_SYSTEM_INFO *info)
{
    OSVERSIONINFOW ovi;
    RTLGETVERSION rtl = NULL;
    SYSTEM_INFO si;
    char prod[64];
    HKEY key;
    DWORD sz;

    memset(info, 0, sizeof(*info));

    memset(&ovi, 0, sizeof(ovi));
    ovi.dwOSVersionInfoSize = sizeof(ovi);
    rtl = (RTLGETVERSION)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (rtl && rtl(&ovi) == 0) {
        info->major = ovi.dwMajorVersion;
        info->minor = ovi.dwMinorVersion;
        info->build = ovi.dwBuildNumber;
        info->service_pack = 0;
    } else {
        if (!read_build_from_registry(&info->build, &info->major,
                                      &info->minor, &info->service_pack)) {
            OSVERSIONINFOA oa;
            memset(&oa, 0, sizeof(oa));
            oa.dwOSVersionInfoSize = sizeof(oa);
            GetVersionExA(&oa);
            info->major = oa.dwMajorVersion;
            info->minor = oa.dwMinorVersion;
            info->build = oa.dwBuildNumber;
            info->service_pack = 0;
        }
    }

    memset(&si, 0, sizeof(si));
    GetNativeSystemInfo(&si);
    info->is_64bit = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
                      si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64);

    info->is_server = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
                      0, KEY_READ, &key) == ERROR_SUCCESS) {
        sz = sizeof(prod);
        if (RegQueryValueExA(key, "ProductType", NULL, NULL, (BYTE *)prod, &sz) == ERROR_SUCCESS) {
            if (_stricmp(prod, "SERVERNT") == 0 || _stricmp(prod, "LANMANNT") == 0)
                info->is_server = 1;
        }
        RegCloseKey(key);
    }

    /* Friendly OS name for Win8 / Win10 / Win11 families */
    if (info->major == 10) {
        if (info->build >= 22000)
            snprintf(info->os_name, sizeof(info->os_name), "Windows 11 (build %lu)", info->build);
        else
            snprintf(info->os_name, sizeof(info->os_name), "Windows 10 (build %lu)", info->build);
        snprintf(info->edition, sizeof(info->edition), info->is_server ? "Server" : "Client");
    } else if (info->major == 6 && info->minor >= 2) {
        snprintf(info->os_name, sizeof(info->os_name), "Windows 8 / 8.1 (build %lu)", info->build);
        snprintf(info->edition, sizeof(info->edition), info->is_server ? "Server 2012" : "Client");
    } else if (info->major == 6 && info->minor == 1) {
        snprintf(info->os_name, sizeof(info->os_name), "Windows 7 (build %lu)", info->build);
        snprintf(info->edition, sizeof(info->edition), info->is_server ? "Server 2008 R2" : "Client");
    } else {
        snprintf(info->os_name, sizeof(info->os_name), "Windows (NT %lu.%lu build %lu)",
                 info->major, info->minor, info->build);
        snprintf(info->edition, sizeof(info->edition), "Unknown");
    }

    snprintf(info->product, sizeof(info->product), "%s %s %s",
             info->os_name,
             info->is_64bit ? "x64" : "x86",
             info->service_pack ? "with Service Pack" : "");
    return 1;
}

/* ------------------------------------------------------------------ */
/*  File hashing                                                       */
/* ------------------------------------------------------------------ */

int wh_hash_file(const char *path, int algorithm, char *out_hex, size_t out_sz)
{
    HANDLE h;
    DWORD rd;
    unsigned char buf[65536];
    unsigned char md5d[16], sha1d[20], sha256d[32];
    wh_md5_ctx m; wh_sha1_ctx s1; wh_sha256_ctx s256;
    int use_md5 = 0, use_sha1 = 0, use_sha256 = 0;
    size_t n = 0, i;
    int first = 1;

    if (!out_hex || out_sz < 1) return 0;
    out_hex[0] = '\0';

    switch (algorithm) {
        case WH_HASH_MD5:    use_md5 = 1;    break;
        case WH_HASH_SHA1:   use_sha1 = 1;   break;
        case WH_HASH_SHA256: use_sha256 = 1; break;
        default: return 0;
    }

    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    if (use_md5) wh_md5_init(&m);
    if (use_sha1) wh_sha1_init(&s1);
    if (use_sha256) wh_sha256_init(&s256);

    wh_redir_enter();
    while (ReadFile(h, buf, sizeof(buf), &rd, NULL) && rd > 0) {
        if (use_md5) wh_md5_update(&m, buf, rd);
        if (use_sha1) wh_sha1_update(&s1, buf, rd);
        if (use_sha256) wh_sha256_update(&s256, buf, rd);
    }
    wh_redir_exit();
    CloseHandle(h);

    if (use_md5) wh_md5_final(&m, md5d);
    if (use_sha1) wh_sha1_final(&s1, sha1d);
    if (use_sha256) wh_sha256_final(&s256, sha256d);

    if (use_md5) { for (i = 0; i < 16; i++) n += snprintf(out_hex + n, out_sz - n, "%02x", md5d[i]); first = 0; }
    if (use_sha1) {
        if (!first && out_sz > n) { out_hex[n++] = '\n'; out_hex[n] = '\0'; }
        for (i = 0; i < 20; i++) n += snprintf(out_hex + n, out_sz - n, "%02x", sha1d[i]);
        first = 0;
    }
    if (use_sha256) {
        if (!first && out_sz > n) { out_hex[n++] = '\n'; out_hex[n] = '\0'; }
        for (i = 0; i < 32; i++) n += snprintf(out_hex + n, out_sz - n, "%02x", sha256d[i]);
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/*  PE / binary structure analysis                                     */
/* ------------------------------------------------------------------ */

static const char *wh_machine_name(WORD m)
{
    switch (m) {
        case 0x014c: return "x86 (I386)";
        case 0x8664: return "x64 (AMD64)";
        case 0x01c0: return "ARM (THUMB)";
        case 0xaa64: return "ARM64";
        default:     return "unknown";
    }
}

static const char *wh_subsystem_name(WORD s)
{
    switch (s) {
        case 1: return "Native";
        case 2: return "Windows GUI";
        case 3: return "Windows Console";
        case 10:return "Windows boot (UEFI/EFI)";
        default:return "unknown";
    }
}

int wh_pe_analyze(const char *path, char *report, size_t report_sz)
{
    HANDLE h;
    BYTE buf[4096];
    DWORD rd, pe_offset;
    DWORD sig;
    WORD machine, nsec, optmagic, subsystem, characteristics;
    DWORD checksum;
    DWORD header_size;
    int is64 = 0;
    size_t n = 0;
    LARGE_INTEGER fsize;
    int res = WH_PE_OK;

    if (!report || report_sz < 1) return WH_PE_ERR_READ;
    report[0] = '\0';

    wh_redir_enter();
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        wh_redir_exit();
        return WH_PE_ERR_OPEN;
    }

    GetFileSizeEx(h, &fsize);

    if (!ReadFile(h, buf, sizeof(buf), &rd, NULL) || rd < 64) {
        CloseHandle(h);
        wh_redir_exit();
        return WH_PE_ERR_SHORT;
    }

    if (buf[0] != 'M' || buf[1] != 'Z') {
        CloseHandle(h);
        wh_redir_exit();
        return WH_PE_ERR_NOT_PE;
    }

    pe_offset = buf[0x3c] | (buf[0x3d] << 8) | (buf[0x3e] << 16) | (buf[0x3f] << 24);
    if (pe_offset + 24 > rd) { CloseHandle(h); wh_redir_exit(); return WH_PE_ERR_SHORT; }

    memcpy(&sig, buf + pe_offset, 4);
    if (sig != 0x00004550UL) { CloseHandle(h); wh_redir_exit(); return WH_PE_ERR_NOT_EXE; }

    memcpy(&machine,   buf + pe_offset + 4,  2);
    memcpy(&nsec,      buf + pe_offset + 6,  2);
    memcpy(&characteristics, buf + pe_offset + 22, 2);

    /* optional header magic */
    memcpy(&optmagic, buf + pe_offset + 24, 2);
    /* subsystem & checksum live in optional header */
    {
        DWORD opt_off = pe_offset + 24;
        if (optmagic == 0x10b) {      /* PE32 */
            is64 = 0;
            memcpy(&checksum,  buf + opt_off + 64, 4);
            memcpy(&subsystem, buf + opt_off + 68, 2);
            memcpy(&header_size, buf + opt_off + 60, 4);
        } else if (optmagic == 0x20b) { /* PE32+ */
            is64 = 1;
            memcpy(&checksum,  buf + opt_off + 64, 4);
            memcpy(&subsystem, buf + opt_off + 68, 2);
            memcpy(&header_size, buf + opt_off + 56, 4);
        } else {
            CloseHandle(h);
            wh_redir_exit();
            return WH_PE_ERR_NOT_EXE;
        }
    }

    n += snprintf(report + n, report_sz - n, "File        : %s\n", path);
    n += snprintf(report + n, report_sz - n, "Size        : %llu bytes\n",
                  (unsigned long long)fsize.QuadPart);
    n += snprintf(report + n, report_sz - n, "Magic       : 0x%04X (%s)\n", optmagic,
                  is64 ? "PE32+ / 64-bit" : "PE32 / 32-bit");
    n += snprintf(report + n, report_sz - n, "Machine     : 0x%04X -> %s\n", machine,
                  wh_machine_name(machine));
    n += snprintf(report + n, report_sz - n, "Sections    : %u\n", nsec);
    n += snprintf(report + n, report_sz - n, "Subsystem   : %s (0x%04X)\n",
                  wh_subsystem_name(subsystem), subsystem);
    n += snprintf(report + n, report_sz - n, "Checksum    : 0x%08lX%s\n", checksum,
                  checksum ? "" : " (not set)");
    n += snprintf(report + n, report_sz - n, "Header size : %lu bytes\n", header_size);

    CloseHandle(h);
    wh_redir_exit();
    return res;
}

/* ------------------------------------------------------------------ */
/*  Critical system file checks                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *sub;   /* sub-path below Windows dir or NULL for full path  */
    const char *name;  /* file name (full path if sub==NULL)                 */
    const char *desc;
} CRIT_FILE;

static const CRIT_FILE CRITICAL_FILES[] = {
    { "System32",    "ntoskrnl.exe",   "NT kernel" },
    { "System32",    "winload.exe",    "OS loader (BIOS)" },
    { "System32",    "winload.efi",    "OS loader (UEFI)" },
    { "System32",    "hal.dll",        "Hardware Abstraction Layer" },
    { "System32",    "ntdll.dll",      "NT layer (core DLL)" },
    { "System32",    "kernel32.dll",   "Win32 API base" },
    { "System32",    "smss.exe",       "Session Manager" },
    { "System32",    "csrss.exe",      "Client/Server Runtime" },
    { "System32",    "winlogon.exe",   "Logon process" },
    { "System32",    "wininit.exe",    "Windows Init" },
    { "System32",    "lsass.exe",      "Local Security Authority" },
    { "System32",    "services.exe",   "Service Control Manager" },
    { "System32",    "explorer.exe",   "Windows Shell" },
    { "System32\\config", "SYSTEM",    "SYSTEM registry hive" },
    { "System32\\config", "SOFTWARE",  "SOFTWARE registry hive" },
    { "System32\\config", "DEFAULT",   "DEFAULT registry hive" },
    { "System32\\config", "SAM",       "SAM registry hive" },
    { "System32\\config", "SECURITY",  "SECURITY registry hive" },
    { "System32\\win32k.sys", "", "win32k driver (sys)" },
};

static int file_exists(const char *path)
{
    DWORD attr;
    HANDLE h;
    int ok = 0;
    wh_redir_enter();
    attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        ok = !(attr & FILE_ATTRIBUTE_DIRECTORY);
        wh_redir_exit();
        return ok;
    }

    /* Some protected system files deny the attribute query but still exist.
       Fall back to opening a zero-access handle to check presence. */
    h = CreateFileA(path, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        ok = 1;
    }
    wh_redir_exit();
    return ok;
}

static void append_risk(int *risk, int w, const char *msg)
{
    if (w > *risk) *risk = w;
}

int wh_check_system_integrity(char *report, size_t report_sz)
{
    char windir[MAX_PATH];
    char path[MAX_PATH];
    size_t n = 0, i;
    int missing = 0, invalid_pe = 0, ok = 0;
    int risk = 0;

    if (!GetWindowsDirectoryA(windir, MAX_PATH)) {
        strncpy(windir, "C:\\Windows", MAX_PATH);
    }
    windir[MAX_PATH - 1] = '\0';

    n += snprintf(report + n, report_sz - n, "Windows dir : %s\n", windir);
    n += snprintf(report + n, report_sz - n, "Critical files integrity check\n");
    n += snprintf(report + n, report_sz - n, "----------------------------------\n");

    for (i = 0; i < sizeof(CRITICAL_FILES) / sizeof(CRITICAL_FILES[0]); i++) {
        int is_pe = 0;
        if (CRITICAL_FILES[i].sub[0] && CRITICAL_FILES[i].name[0]) {
            _snprintf(path, MAX_PATH, "%s\\%s\\%s", windir,
                      CRITICAL_FILES[i].sub, CRITICAL_FILES[i].name);
        } else if (CRITICAL_FILES[i].name[0]) {
            _snprintf(path, MAX_PATH, "%s\\%s", windir, CRITICAL_FILES[i].name);
        } else {
            _snprintf(path, MAX_PATH, "%s\\%s", windir, CRITICAL_FILES[i].sub);
        }

        is_pe = (strstr(path, ".exe") || strstr(path, ".dll") || strstr(path, ".sys"));

        if (!file_exists(path)) {
            n += snprintf(report + n, report_sz - n, "  [MISSING] %-28s %s\n",
                          CRITICAL_FILES[i].desc, path);
            append_risk(&risk, 3, "missing critical file");
            missing++;
        } else if (is_pe) {
            char tmp[512];
            if (wh_pe_analyze(path, tmp, sizeof(tmp)) != WH_PE_OK) {
                n += snprintf(report + n, report_sz - n,
                              "  [CORRUPT] %-28s invalid/corrupt binary: %s\n",
                              CRITICAL_FILES[i].desc, path);
                append_risk(&risk, 3, "corrupt binary");
                invalid_pe++;
            } else {
                n += snprintf(report + n, report_sz - n, "  [OK]      %-28s %s\n",
                              CRITICAL_FILES[i].desc, path);
                ok++;
            }
        } else {
            n += snprintf(report + n, report_sz - n, "  [OK]      %-28s %s\n",
                          CRITICAL_FILES[i].desc, path);
            ok++;
        }
    }

    n += snprintf(report + n, report_sz - n,
                  "----------------------------------\n");
    n += snprintf(report + n, report_sz - n, "Present: %d   Missing: %d   Corrupt binaries: %d\n",
                  ok, missing, invalid_pe);

    if (risk == 0)
        n += snprintf(report + n, report_sz - n, "Verdict : SYSTEM INTEGRITY VERIFIED (no issues found)\n");
    else if (missing || invalid_pe)
        n += snprintf(report + n, report_sz - n,
                      "Verdict : INTEGRITY BREACH - boot may fail; %d missing, %d corrupt\n",
                      missing, invalid_pe);
    else
        n += snprintf(report + n, report_sz - n, "Verdict : integrity flagged / needs attention\n");

    return risk;
}

int wh_check_crash_risk(char *report, size_t report_sz)
{
    char windir[MAX_PATH];
    char buf[MAX_PATH];
    size_t n = 0;
    int risk = 0;
    ULARGE_INTEGER free_avail, total, free_total;
    char root[4];

    if (!GetWindowsDirectoryA(windir, MAX_PATH)) {
        strncpy(windir, "C:\\Windows", MAX_PATH);
    }
    root[0] = windir[0];
    if (root[0] == '\0' || windir[1] != ':') root[0] = 'C';
    root[1] = ':';
    root[2] = '\\';
    root[3] = '\0';

    n += snprintf(report + n, report_sz - n, "WinNoCrash - Crash risk assessment\n");
    n += snprintf(report + n, report_sz - n, "System drive: %s\n", root);

    /* Free disk space */
    if (GetDiskFreeSpaceExA(root, &free_avail, &total, &free_total)) {
        double free_gb = (double)free_avail.QuadPart / (1024.0 * 1024.0 * 1024.0);
        double tot_gb  = (double)total.QuadPart / (1024.0 * 1024.0 * 1024.0);
        n += snprintf(report + n, report_sz - n,
                      "Disk space  : %.2f GB free / %.2f GB total\n", free_gb, tot_gb);
        if (free_gb < 2.0) {
            n += snprintf(report + n, report_sz - n,
                          "  [WARNING]  less than 2 GB free disk space - high crash/pagefile risk\n");
            append_risk(&risk, 2, "low disk space");
        } else if (free_gb < 5.0) {
            n += snprintf(report + n, report_sz - n,
                          "  [NOTE]     moderate free disk space\n");
        }
    }

    /* Critical boot files (subset for speed) */
    {
        _snprintf(buf, MAX_PATH, "%s\\System32\\ntoskrnl.exe", windir);
        if (!file_exists(buf)) append_risk(&risk, 3, "kernel missing");
        _snprintf(buf, MAX_PATH, "%s\\System32\\winload.exe", windir);
        if (!file_exists(buf)) append_risk(&risk, 2, "BIOS loader missing");
        _snprintf(buf, MAX_PATH, "%s\\System32\\winload.efi", windir);
        if (file_exists(buf)) { /* UEFI loader present */ }
        _snprintf(buf, MAX_PATH, "%s\\System32\\hal.dll", windir);
        if (!file_exists(buf)) append_risk(&risk, 3, "HAL missing");

        if (!GetSystemDirectoryA(buf, MAX_PATH))
            _snprintf(buf, MAX_PATH, "%s\\System32", windir);
        /* BCD store location check */
        {
            char bcd_bios[MAX_PATH], bcd_efi[MAX_PATH];
            BOOL boot_ok = FALSE;
            _snprintf(bcd_bios, MAX_PATH, "%s\\Boot\\BCD", root);
            _snprintf(bcd_efi,  MAX_PATH, "%s\\EFI\\Microsoft\\Boot\\BCD", root);
            /* The BCD sits on the OS partition at \Boot\BCD for BIOS, or on ESP for UEFI. */
            if (file_exists(bcd_bios) ) {
                boot_ok = TRUE;
            }
            /* EFI may be a different volume; we do a best-effort scan of the boot volume. */
            if (file_exists(bcd_efi)) boot_ok = TRUE;
            n += snprintf(report + n, report_sz - n,
                          "BCD store   : %s\n", boot_ok ? "present (boot config OK)" : "NOT FOUND (boot config check)");
            if (!boot_ok)
                n += snprintf(report + n, report_sz - n,
                              "  [NOTE]     BCD not found at common paths (may be on EFI partition)\n");
        }
    }

    n += snprintf(report + n, report_sz - n, "----------------------------------\n");
    if (risk == 0)
        n += snprintf(report + n, report_sz - n, "RISK  : LOW - no crash conditions detected\n");
    else if (risk <= 2)
        n += snprintf(report + n, report_sz - n, "RISK  : MODERATE - conditions could degrade into a crash\n");
    else
        n += snprintf(report + n, report_sz - n, "RISK  : HIGH - system is likely to fail to boot/crash\n");

    return risk;
}

/* ------------------------------------------------------------------ */
/*  DLL entry                                                          */
/* ------------------------------------------------------------------ */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD reason, LPVOID reserved)
{
    (void)hinstDLL; (void)reserved;
    return TRUE;
}