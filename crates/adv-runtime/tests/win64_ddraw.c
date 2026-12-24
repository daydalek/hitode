/* Win64 Wine DirectDraw probe. Build:
 *   win64_ddraw.exe
 * Locks a DirectDraw surface and writes wine64-ddraw.txt. The PE is hashed;
 * its Windows exit is not frozen until those exact bytes run once on native
 * Windows x64.
 */
#define COBJMACROS
#include <windows.h>
#include <ddraw.h>

int main(void) {
    IDirectDraw *dd = 0;
    IDirectDrawSurface *surface = 0;
    DDSURFACEDESC desc;
    HANDLE file;
    DWORD written = 0;
    if (DirectDrawCreate(0, &dd, 0) || !dd) {
        return 2;
    }
    ZeroMemory(&desc, sizeof(desc));
    desc.dwSize = sizeof(desc);
    desc.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    desc.dwWidth = 64;
    desc.dwHeight = 64;
    desc.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    if (IDirectDraw_CreateSurface(dd, &desc, &surface, 0) || !surface) {
        return 3;
    }
    ZeroMemory(&desc, sizeof(desc));
    desc.dwSize = sizeof(desc);
    if (IDirectDrawSurface_Lock(surface, 0, &desc, DDLOCK_WAIT, 0) || !desc.lpSurface) {
        return 4;
    }
    ((DWORD *)desc.lpSurface)[0] = 0xff112233;
    IDirectDrawSurface_Unlock(surface, desc.lpSurface);
    file = CreateFileA("wine64-ddraw.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file != INVALID_HANDLE_VALUE) {
        WriteFile(file, "dd", 2, &written, 0);
        CloseHandle(file);
    }
    return written == 2 ? 0 : 1;
}
