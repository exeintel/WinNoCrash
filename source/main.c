#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define WH_NAME      "WinNoCrash"
#define WH_DEVELOPER "ExEintel"
#define WH_VERSION   "0.1"

typedef struct {
    char os_name[96];
    char product[96];
    unsigned long major, minor, build, service_pack;
    int is_64bit;
    int is_server;
    char edition[32];
} WH_SYSTEM_INFO;

typedef const char *(*FN_VERSION)(void);
typedef int (*FN_SYSINFO)(WH_SYSTEM_INFO *);
typedef int (*FN_HASHFILE)(const char *, int, char *, size_t);
typedef int (*FN_PEANALYZE)(const char *, char *, size_t);
typedef int (*FN_INTEGRITY)(char *, size_t);
typedef int (*FN_CRASHRISK)(char *, size_t);

typedef struct {
    HMODULE h;
    FN_SYSINFO   sysinfo;
    FN_HASHFILE  hashfile;
    FN_PEANALYZE peanalyze;
    FN_INTEGRITY integrity;
    FN_CRASHRISK crashrisk;
} WINHESH;

/* exit codes matching winhesh.dll WH_PE_* values */
enum { WH_PE_OK = 0, WH_PE_ERR_OPEN = -1, WH_PE_ERR_READ = -2,
       WH_PE_ERR_NOT_PE = -3, WH_PE_ERR_NOT_EXE = -4, WH_PE_ERR_SHORT = -5 };

static void print_banner(void)
{
    printf("------------------------------------------------\n");
    printf(" %s  v%s\n", WH_NAME, WH_VERSION);
    printf(" Developer : %s\n", WH_DEVELOPER);
    printf(" System 0.1 - boot & integrity verifier\n");
    printf("------------------------------------------------\n");
}

static void cmd_help(void)
{
    print_banner();
    printf("\nAvailable commands:\n");
    printf("  help         Show this help screen\n");
    printf("  version      Show program and library version\n");
    printf("  checkWin     Verify the running OS (version, arch, edition)\n");
    printf("  crash?       Assess if the OS is likely to crash / fail to boot\n");
    printf("  whole?       Verify overall system integrity (critical files)\n");
    printf("  binwhole     Verify binary structure (PE) of system files\n");
    printf("               Usage: binwhole [file1 [file2 ...]]\n");
    printf("\nExit codes: 0 = OK, 1 = issues found, 2 = error\n");
}

static void cmd_version(WINHESH *w)
{
    print_banner();
    if (w->h) {
        FN_VERSION v = (FN_VERSION)GetProcAddress(w->h, "wh_get_version");
        if (v)
            printf("winhesh.dll library version : %s\n", v());
    }
    printf("Windows supported           : Win11 / Win10 / Win8 (x86 & x64)\n");
}

static void cmd_checkwin(WINHESH *w)
{
    WH_SYSTEM_INFO info;
    if (!w->sysinfo(&info)) {
        printf("ERROR: failed to read OS information.\n");
        return;
    }
    print_banner();
    printf("\nOS name   : %s\n", info.os_name);
    printf("Platform  : NT %lu.%lu (build %lu)\n", info.major, info.minor, info.build);
    printf("Arch      : %s\n", info.is_64bit ? "64-bit (x64/ARM64)" : "32-bit (x86)");
    printf("Edition   : %s\n", info.edition);
    printf("Role      : %s\n", info.is_server ? "Server" : "Client");
    printf("SP        : %lu\n", info.service_pack);
    printf("\ncheckWin completed.\n");
}

static void cmd_crash(WINHESH *w)
{
    char report[8192];
    int risk;
    if (!w->crashrisk) { printf("ERROR: crash check unavailable.\n"); return; }
    memset(report, 0, sizeof(report));
    risk = w->crashrisk(report, sizeof(report));
    print_banner();
    printf("\n%s", report);
    printf("Exit summary: risk level = %d (%s)\n", risk,
           risk == 0 ? "LOW" : (risk <= 2 ? "MODERATE" : "HIGH"));
}

static void cmd_whole(WINHESH *w)
{
    char report[16384];
    int risk;
    if (!w->integrity) { printf("ERROR: integrity check unavailable.\n"); return; }
    memset(report, 0, sizeof(report));
    risk = w->integrity(report, sizeof(report));
    print_banner();
    printf("\n%s", report);
    printf("Exit summary: risk level = %d (%s)\n", risk,
           risk == 0 ? "OK" : (risk <= 2 ? "MODERATE" : "HIGH"));
}

static void cmd_binwhole(WINHESH *w, int argc, char **argv)
{
    char windir[MAX_PATH];
    char line[512];
    int i;
    int bad = 0;

    print_banner();
    if (argc == 0) {
        const char *candidates[] = {
            "\\System32\\ntoskrnl.exe",
            "\\System32\\winload.exe",
            "\\System32\\winload.efi",
            "\\System32\\hal.dll",
            "\\System32\\kernel32.dll",
            "\\System32\\ntdll.dll",
            "\\System32\\smss.exe",
            "\\System32\\winlogon.exe",
            "\\System32\\wininit.exe",
            "\\System32\\services.exe",
            "\\System32\\lsass.exe",
        };
        if (!GetWindowsDirectoryA(windir, MAX_PATH))
            strncpy(windir, "C:\\Windows", MAX_PATH);

        printf("\nScanning critical system binaries at %s\n", windir);
        for (i = 0; i < (int)(sizeof(candidates) / sizeof(candidates[0])); i++) {
            char path[MAX_PATH];
            int rc;
            _snprintf(path, MAX_PATH, "%s%s", windir, candidates[i]);
            rc = w->peanalyze(path, line, sizeof(line));
            if (rc == WH_PE_ERR_OPEN)
                continue;
            printf("\n%s\n", line);
            if (rc != WH_PE_OK) bad++;
        }
    } else {
        for (i = 0; i < argc; i++) {
            int rc = w->peanalyze(argv[i], line, sizeof(line));
            printf("\n%s\n", line);
            if (rc != WH_PE_OK) bad++;
        }
    }
    printf("binwhole result: %d invalid binary structure(s)\n", bad);
}

static WINHESH load_winhesh(void)
{
    WINHESH w;
    memset(&w, 0, sizeof(w));
    w.h = LoadLibraryA("winhesh.dll");
    if (!w.h) {
        printf("ERROR: could not load winhesh.dll: %lu\n", GetLastError());
        printf("Place winhesh.dll next to %s.exe and re-run.\n", WH_NAME);
        return w;
    }
#define GET(name, field, type) \
    do { void *p = (void *)GetProcAddress(w.h, name); if (p) w.field = (type)p; } while (0)
    GET("wh_get_system_info", sysinfo, FN_SYSINFO);
    GET("wh_hash_file", hashfile, FN_HASHFILE);
    GET("wh_pe_analyze", peanalyze, FN_PEANALYZE);
    GET("wh_check_system_integrity", integrity, FN_INTEGRITY);
    GET("wh_check_crash_risk", crashrisk, FN_CRASHRISK);
#undef GET
    return w;
}

int main(int argc, char **argv)
{
    WINHESH w;
    int result = 0;

    if (argc < 2) {
        cmd_help();
        return 0;
    }

    w = load_winhesh();
    if (!w.h) return 2;

    if (strcmp(argv[1], "help") == 0) {
        cmd_help();
    } else if (strcmp(argv[1], "version") == 0) {
        cmd_version(&w);
    } else if (strcmp(argv[1], "checkWin") == 0) {
        cmd_checkwin(&w);
    } else if (strcmp(argv[1], "crash?") == 0 || strcmp(argv[1], "crash") == 0) {
        cmd_crash(&w);
    } else if (strcmp(argv[1], "whole?") == 0 || strcmp(argv[1], "whole") == 0) {
        cmd_whole(&w);
    } else if (strcmp(argv[1], "binwhole") == 0) {
        cmd_binwhole(&w, argc - 2, argv + 2);
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        cmd_help();
    } else {
        printf("Unknown command: '%s'\n", argv[1]);
        cmd_help();
        result = 2;
    }

    FreeLibrary(w.h);
    return result;
}