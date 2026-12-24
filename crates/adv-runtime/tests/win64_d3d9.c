/* Win64 Wine Direct3D 9 probe. Build:
 *   win64_d3d9.exe
 * Clears and presents a device, then writes wine64-d3d9.txt. The PE is hashed;
 * its Windows exit is not frozen until those exact bytes run once on native
 * Windows x64.
 */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>

int main(void) {
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    IDirect3DDevice9 *device = 0;
    D3DPRESENT_PARAMETERS pp;
    HANDLE file;
    DWORD written = 0;
    if (!d3d) {
        return 2;
    }
    ZeroMemory(&pp, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    if (IDirect3D9_CreateDevice(d3d, 0, D3DDEVTYPE_HAL, GetDesktopWindow(),
                                D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &device) ||
        !device) {
        return 3;
    }
    if (IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET, 0xff0000aa, 1.0f, 0)) {
        return 4;
    }
    if (IDirect3DDevice9_Present(device, 0, 0, 0, 0)) {
        return 5;
    }
    file = CreateFileA("wine64-d3d9.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file != INVALID_HANDLE_VALUE) {
        WriteFile(file, "d3", 2, &written, 0);
        CloseHandle(file);
    }
    return written == 2 ? 0 : 1;
}
