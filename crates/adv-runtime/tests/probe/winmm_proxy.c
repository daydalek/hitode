/* WinMM API-set forwarding through an application-local proxy.
 * Build: i686-w64-mingw32-gcc -O2 -Wall -shared -Wl,--kill-at -DWINMM_PROXY_DLL winmm_proxy.c -o winmm_proxy.dll
 * Build: i686-w64-mingw32-gcc -O2 -Wall winmm_proxy.c -o winmm_proxy_probe.exe */
#ifdef WINMM_PROXY_DLL
#define _WINMM_
#endif
#include <windows.h>
#include <stdio.h>

#ifdef WINMM_PROXY_DLL
/* The loader resolves a static import's contract against the modules already
 * loaded by name, so only static imports can bind the proxy to itself;
 * LoadLibrary takes a contract straight to the system directory. MinGW has no
 * import libraries for these contracts. Each import here is a descriptor of
 * its own whose address slot is the C variable `imported_NAME`. */
#define IMPORT(dll, result, name, parameters) \
    extern result (WINAPI *const imported_##name) parameters; \
    __asm__(".section .idata$2,\"w\"\n" \
            ".rva lookup_" #name "\n.long 0, 0\n" \
            ".rva module_" #name "\n.rva _imported_" #name "\n" \
            ".section .idata$4,\"w\"\n" \
            "lookup_" #name ": .rva hint_" #name "\n.long 0\n" \
            ".section .idata$5,\"w\"\n.globl _imported_" #name "\n" \
            "_imported_" #name ": .rva hint_" #name "\n.long 0\n" \
            ".section .idata$6,\"w\"\n.balign 2\n" \
            "hint_" #name ": .short 0\n.asciz \"" #name "\"\n" \
            ".section .idata$7,\"w\"\n" \
            "module_" #name ": .asciz \"" dll "\"\n" \
            ".text\n")

IMPORT("api-ms-win-mm-time-l1-1-0.dll", DWORD, timeGetTime, (void));
IMPORT("api-ms-win-mm-mme-l1-1-0.dll", UINT, waveOutGetNumDevs, (void));
IMPORT("api-ms-win-mm-mme-l1-1-0.dll", MMRESULT, waveOutOpen,
       (LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD));
IMPORT("api-ms-win-mm-mme-l1-1-0.dll", MMRESULT, waveOutClose, (HWAVEOUT));
IMPORT("api-ms-win-mm-misc-l1-1-0.dll", FOURCC, mmioStringToFOURCCA, (LPCSTR, UINT));
IMPORT("winmmbase.dll", MMRESULT, timeSetEvent,
       (UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT));
IMPORT("winmmbase.dll", MMRESULT, timeKillEvent, (UINT));

__declspec(dllexport) DWORD WINAPI timeGetTime(void)
{
    return imported_timeGetTime();
}

__declspec(dllexport) UINT WINAPI waveOutGetNumDevs(void)
{
    return imported_waveOutGetNumDevs();
}

__declspec(dllexport) MMRESULT WINAPI waveOutOpen(LPHWAVEOUT out, UINT device,
                                                   LPCWAVEFORMATEX format,
                                                   DWORD_PTR callback, DWORD_PTR instance,
                                                   DWORD flags)
{
    return imported_waveOutOpen(out, device, format, callback, instance, flags);
}

__declspec(dllexport) MMRESULT WINAPI waveOutClose(HWAVEOUT output)
{
    return imported_waveOutClose(output);
}

__declspec(dllexport) FOURCC WINAPI mmioStringToFOURCCA(LPCSTR text, UINT flags)
{
    return imported_mmioStringToFOURCCA(text, flags);
}

__declspec(dllexport) MMRESULT WINAPI timeSetEvent(UINT delay, UINT resolution,
                                                    LPTIMECALLBACK callback,
                                                    DWORD_PTR user, UINT flags)
{
    return imported_timeSetEvent(delay, resolution, callback, user, flags);
}

__declspec(dllexport) MMRESULT WINAPI timeKillEvent(UINT timer)
{
    return imported_timeKillEvent(timer);
}
#else
#include <mmsystem.h>

static HANDLE callback_event;
static volatile LONG callback_opened;
static volatile LONG callback_closed;

static void CALLBACK wave_callback(HWAVEOUT output, UINT message, DWORD_PTR instance,
                                   DWORD_PTR first, DWORD_PTR second)
{
    (void)output;
    (void)instance;
    (void)first;
    (void)second;
    if (message == WOM_OPEN) {
        InterlockedIncrement(&callback_opened);
        SetEvent(callback_event);
    } else if (message == WOM_CLOSE) {
        InterlockedIncrement(&callback_closed);
        SetEvent(callback_event);
    }
}

/* spec: WINE-AUD-11 */
int main(void)
{
    HMODULE proxy = LoadLibraryW(L"winmm.dll");
    HMODULE base;
    UINT (WINAPI *get_num_devs)(void);
    MMRESULT (WINAPI *open_wave)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX,
                                 DWORD_PTR, DWORD_PTR, DWORD);
    MMRESULT (WINAPI *close_wave)(HWAVEOUT);
    MMRESULT (WINAPI *set_timer)(UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT);
    MMRESULT (WINAPI *kill_timer)(UINT);
    FOURCC (WINAPI *string_to_fourcc)(LPCSTR, UINT);
    DWORD (WINAPI *get_time)(void);
    DWORD started;
    WAVEFORMATEX format = {WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0};
    HWAVEOUT output = NULL;
    HANDLE timer_event;
    MMRESULT timer;

    if (!proxy) return 1;
    get_num_devs = (void *)GetProcAddress(proxy, "waveOutGetNumDevs");
    open_wave = (void *)GetProcAddress(proxy, "waveOutOpen");
    close_wave = (void *)GetProcAddress(proxy, "waveOutClose");
    set_timer = (void *)GetProcAddress(proxy, "timeSetEvent");
    kill_timer = (void *)GetProcAddress(proxy, "timeKillEvent");
    string_to_fourcc = (void *)GetProcAddress(proxy, "mmioStringToFOURCCA");
    get_time = (void *)GetProcAddress(proxy, "timeGetTime");
    if (!get_num_devs) {
        puts("proxy missing waveOutGetNumDevs");
        fflush(stdout);
        return 2;
    }
    if (get_num_devs() != 1) {
        printf("proxy count=%u\n", get_num_devs());
        fflush(stdout);
        return 12;
    }
    if (!open_wave || !close_wave || !set_timer || !kill_timer ||
        !string_to_fourcc || !get_time) {
        puts("proxy missing a WinMM export");
        fflush(stdout);
        return 13;
    }
    if (string_to_fourcc("RIFF", 0) != mmioFOURCC('R', 'I', 'F', 'F')) return 14;
    started = get_time();
    Sleep(30);
    if (get_time() - started < 15) return 15;

    callback_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!callback_event) return 3;
    if (open_wave(&output, WAVE_MAPPER, &format, (DWORD_PTR)wave_callback, 0,
                  CALLBACK_FUNCTION)) return 4;
    if (WaitForSingleObject(callback_event, 3000) != WAIT_OBJECT_0 ||
        callback_opened != 1) return 5;
    if (close_wave(output)) return 6;
    if (WaitForSingleObject(callback_event, 3000) != WAIT_OBJECT_0 ||
        callback_closed != 1) return 7;

    timer_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!timer_event) return 8;
    timer = set_timer(1000, 0, (LPTIMECALLBACK)timer_event, 0,
                      TIME_CALLBACK_EVENT_SET);
    if (!timer || kill_timer(timer)) return 9;

    base = LoadLibraryW(L"winmmbase.dll");
    if (!base) return 10;
    {
        typedef HDRVR (WINAPI *open_driver_fn)(LPCWSTR, LPCWSTR, LPARAM);
        open_driver_fn open_driver = (open_driver_fn)GetProcAddress(base, "OpenDriver");
        if (!open_driver) return 11;
        (void)open_driver(L"hitode-missing-driver", L"", 0);
    }
    puts("winmm proxy api sets ok");
    return 0;
}
#endif
