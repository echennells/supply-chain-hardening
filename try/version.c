#include <windows.h>
#include <stdio.h>
/* Writes one line that says who loaded it, and nothing else. */
__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR a, LPDWORD b) { return 0; }
__declspec(dllexport) BOOL WINAPI GetFileVersionInfoW(LPCWSTR a, DWORD b, DWORD c, LPVOID d) { return FALSE; }
__declspec(dllexport) BOOL WINAPI VerQueryValueW(LPCVOID a, LPCWSTR b, LPVOID *c, PUINT d) { return FALSE; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID x) {
    if (why == DLL_PROCESS_ATTACH) {
        char user[256] = "", exe[512] = "", name[600];
        DWORD n = sizeof user;
        GetUserNameA(user, &n);
        GetModuleFileNameA(NULL, exe, sizeof exe);
        snprintf(name, sizeof name, "C:\\marks\\dll-%lu.txt", GetCurrentProcessId());
        FILE *f = fopen(name, "w");
        if (f) { fprintf(f, "%s %s loaded a library that another account put there\n", user, exe); fclose(f); }
    }
    return TRUE;
}
