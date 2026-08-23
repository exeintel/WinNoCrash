#ifndef WINNOCRASH_WINHESH_H
#define WINNOCRASH_WINHESH_H

#include <stddef.h>

#define WH_VERSION_MAJOR 0
#define WH_VERSION_MINOR 1
#define WH_VERSION_STRING "0.1"
#define WH_DEVELOPER      "ExEintel"
#define WH_NAME           "WinNoCrash"

#ifdef _WIN32
#  ifdef WINHESH_BUILD
#    define WH_API __declspec(dllexport)
#  else
#    define WH_API __declspec(dllimport)
#  endif
#else
#  define WH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define WH_HASH_MD5    0
#define WH_HASH_SHA1   1
#define WH_HASH_SHA256 2

#define WH_PE_OK              0
#define WH_PE_ERR_OPEN       -1
#define WH_PE_ERR_READ       -2
#define WH_PE_ERR_NOT_PE     -3
#define WH_PE_ERR_NOT_EXE    -4
#define WH_PE_ERR_SHORT      -5
#define WH_PE_ERR_ARCH       -6

typedef struct {
    char os_name[96];            /* "Windows 10/11 Genuine", "Windows 8/8.1" etc. */
    char product[96];            /* MSDN "Ansi" product name from registry */
    unsigned long major;
    unsigned long minor;
    unsigned long build;
    unsigned long service_pack;
    int is_64bit;
    int is_server;
    char edition[32];
} WH_SYSTEM_INFO;

WH_API const char *wh_get_version(void);
WH_API const char *wh_get_developer(void);

WH_API int  wh_get_system_info(WH_SYSTEM_INFO *info);

WH_API int  wh_hash_file(const char *path, int algorithm, char *out_hex, size_t out_sz);

WH_API int  wh_pe_analyze(const char *path, char *report, size_t report_sz);

WH_API int  wh_check_system_integrity(char *report, size_t report_sz);
WH_API int  wh_check_crash_risk(char *report, size_t report_sz);

#ifdef __cplusplus
}
#endif

#endif