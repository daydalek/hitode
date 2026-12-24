/* Win64 Wine DirectShow probe. Build:
 *   win64_dshow.exe
 * Creates a filter graph and writes wine64-dshow.txt. The PE is hashed; its
 * Windows exit is not frozen until those exact bytes run once on native
 * Windows x64.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>

int main(void) {
    IGraphBuilder *graph = 0;
    HANDLE file;
    DWORD written = 0;
    if (CoInitialize(0)) {
        return 2;
    }
    if (CoCreateInstance(&CLSID_FilterGraph, 0, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder,
                         (void **)&graph) ||
        !graph) {
        return 3;
    }
    IGraphBuilder_RenderFile(graph, L"wine64-dshow.avi", 0);
    file = CreateFileA("wine64-dshow.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file != INVALID_HANDLE_VALUE) {
        WriteFile(file, "dv", 2, &written, 0);
        CloseHandle(file);
    }
    CoUninitialize();
    return written == 2 ? 0 : 1;
}
