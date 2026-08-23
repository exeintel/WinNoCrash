#include <windows.h>
#include <stdio.h>

int main(void)
{
    const char *files[] = {
        "C:\\WINDOWS\\System32\\ntoskrnl.exe",
        "C:\\WINDOWS\\System32\\hal.dll",
        "C:\\WINDOWS\\System32\\ntdll.dll",
        "C:\\WINDOWS\\System32\\kernel32.dll",
        "C:\\WINDOWS\\System32\\smss.exe",
        "C:\\WINDOWS\\System32\\explorer.exe",
        "C:\\WINDOWS\\System32\\config\\SYSTEM",
    };
    int i;
    for (i = 0; i < 7; i++) {
        DWORD attr = GetFileAttributesA(files[i]);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            printf("%-40s GetFileAttributes FAIL err=%lu\n", files[i], GetLastError());
        } else {
            printf("%-40s GetFileAttributes OK  attr=0x%08lx\n", files[i], attr);
        }
        {
            HANDLE h = CreateFileA(files[i], GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE)
                printf("%-40s   CreateFile(GENERIC_READ) FAIL err=%lu\n", files[i], GetLastError());
            else { printf("%-40s   CreateFile(GENERIC_READ) OK\n", files[i]); CloseHandle(h); }
        }
    }
    return 0;
}
