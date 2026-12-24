/* Win64 Wine Direct3D 9 probe. Build:
 *   win64_d3d9.exe
 * Clears, uploads, reads back and presents non-square software frames.
 * Success writes wine64-d3d9.txt. The PE is hashed;
 * its Windows exit is not frozen until those exact bytes run once on native
 * Windows x64.
 */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>

static int upload_and_read_pixels(IDirect3DDevice9 *dev) {
    IDirect3DSurface9 *back = NULL, *src = NULL, *readback = NULL, *scene = NULL;
    D3DSURFACE_DESC desc;
    D3DLOCKED_RECT lr;
    RECT from = {1, 0, 3, 1};
    POINT at = {4, 2};
    RECT scaled = {2, 3, 6, 5};
    int ok = 0;
    if (FAILED(IDirect3DDevice9_GetBackBuffer(dev, 0, 0, D3DBACKBUFFER_TYPE_MONO, &back)) ||
        FAILED(IDirect3DSurface9_GetDesc(back, &desc))) goto done;
    if (desc.Width < 7 || desc.Height < 5 ||
        FAILED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, 3, 1,
            desc.Format, D3DPOOL_SYSTEMMEM, &src, NULL)) ||
        FAILED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, desc.Width,
            desc.Height, desc.Format, D3DPOOL_SYSTEMMEM, &readback, NULL))) goto done;
    if (FAILED(IDirect3DSurface9_LockRect(src, &lr, NULL, 0))) goto done;
    ((DWORD *)lr.pBits)[0] = 0xff192031;
    ((DWORD *)lr.pBits)[1] = 0xff13ac57;
    ((DWORD *)lr.pBits)[2] = 0xff864b23;
    if (FAILED(IDirect3DSurface9_UnlockRect(src)) ||
        FAILED(IDirect3DDevice9_UpdateSurface(dev, src, &from, back, &at)) ||
        FAILED(IDirect3DDevice9_GetRenderTargetData(dev, back, readback)) ||
        FAILED(IDirect3DSurface9_LockRect(readback, &lr, NULL, D3DLOCK_READONLY))) goto done;
    {
        const DWORD *row = (const DWORD *)((const BYTE *)lr.pBits + 2 * lr.Pitch);
        ok = (row[3] & 0xffffff) == 0x0000aa && (row[4] & 0xffffff) == 0x13ac57 &&
             (row[5] & 0xffffff) == 0x864b23 && (row[6] & 0xffffff) == 0x0000aa;
    }
    if (FAILED(IDirect3DSurface9_UnlockRect(readback))) ok = 0;
    if (!ok) goto done;
    ok = 0;
    if (FAILED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, 3, 1,
            desc.Format, D3DPOOL_DEFAULT, &scene, NULL)) ||
        FAILED(IDirect3DDevice9_UpdateSurface(dev, src, NULL, scene, NULL)) ||
        FAILED(IDirect3DDevice9_ColorFill(dev, back, NULL, 0xffa1a2a3)) ||
        FAILED(IDirect3DDevice9_StretchRect(dev, scene, &from, back, &scaled, D3DTEXF_POINT)) ||
        FAILED(IDirect3DDevice9_GetRenderTargetData(dev, back, readback)) ||
        FAILED(IDirect3DSurface9_LockRect(readback, &lr, NULL, D3DLOCK_READONLY))) goto done;
    {
        const DWORD *row = (const DWORD *)((const BYTE *)lr.pBits + 4 * lr.Pitch);
        ok = (row[1] & 0xffffff) == 0xa1a2a3 && (row[2] & 0xffffff) == 0x13ac57 &&
             (row[3] & 0xffffff) == 0x13ac57 && (row[4] & 0xffffff) == 0x864b23 &&
             (row[5] & 0xffffff) == 0x864b23 && (row[6] & 0xffffff) == 0xa1a2a3;
    }
    if (FAILED(IDirect3DSurface9_UnlockRect(readback))) ok = 0;
done:
    if (scene) IDirect3DSurface9_Release(scene);
    if (readback) IDirect3DSurface9_Release(readback);
    if (src) IDirect3DSurface9_Release(src);
    if (back) IDirect3DSurface9_Release(back);
    return ok;
}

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
    pp.BackBufferWidth = 113;
    pp.BackBufferHeight = 67;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    if (IDirect3D9_CreateDevice(d3d, 0, D3DDEVTYPE_HAL, GetDesktopWindow(),
                                D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &device) ||
        !device) {
        return 3;
    }
    if (IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET, 0xff0000aa, 1.0f, 0)) {
        return 4;
    }
    if (!upload_and_read_pixels(device)) return 9;
    if (IDirect3DDevice9_Present(device, 0, 0, 0, 0)) {
        return 5;
    }
    if (IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET, 0xffa1b2c3, 1.0f, 0) ||
        IDirect3DDevice9_Present(device, 0, 0, 0, 0)) {
        return 7;
    }
    ZeroMemory(&pp, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferWidth = 79;
    pp.BackBufferHeight = 41;
    if (IDirect3DDevice9_Reset(device, &pp) ||
        IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET, 0xff39a572, 1.0f, 0) ||
        IDirect3DDevice9_Present(device, 0, 0, 0, 0)) {
        return 8;
    }
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(d3d);
    file = CreateFileA("wine64-d3d9.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file != INVALID_HANDLE_VALUE) {
        WriteFile(file, "d3", 2, &written, 0);
        CloseHandle(file);
    }
    return written == 2 ? 0 : 1;
}
