"""Exercise both directions of adv-run process handoff with authored guests."""
import argparse
from pathlib import Path
import subprocess
import tempfile

SOURCE = r"""
#include <windows.h>
void probe_entry(void) {
#ifdef CHILD
    ExitProcess(sizeof(void *) == 8 ? 64 : 32);
#else
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!n || n >= MAX_PATH - 12) ExitProcess(10);
    while (n && path[n-1] != '\\') --n;
    const WCHAR *name = sizeof(void *) == 8 ? L"child32.exe" : L"child64.exe";
    for (DWORD i = 0; i < 12; ++i) path[n+i] = name[i];
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if (!CreateProcessW(path, NULL, NULL, NULL, FALSE, 0, NULL, NULL,
                        &startup, &process)) ExitProcess(11);
    ExitProcess(12);
#endif
}
"""


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for bits, target in [(32, "i686"), (64, "x86_64")]:
        for kind in ["parent", "child"]:
            entry = "_probe_entry" if bits == 32 else "probe_entry"
            subprocess.run([
                target + "-w64-mingw32-gcc", "-x", "c", "-", "-Os", "-nostdlib",
                "-Wl,--entry," + entry, "-Wl,--no-insert-timestamp", "-D" + kind.upper(),
                "-o", directory / f"{kind}{bits}.exe", "-lkernel32",
            ], input=SOURCE, text=True, check=True)


def run(directory, runner, wine):
    for name, expected in [("child32", 32), ("parent32", 64), ("parent64", 32)]:
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([
                runner.resolve(), "--headless", "--wine", wine.resolve(),
                "--exe", directory.resolve() / f"{name}.exe",
                "--data-dir", Path(tmp) / "data", "--seconds", "20",
            ], cwd=tmp, timeout=45)
            if result.returncode != expected:
                raise SystemExit(f"{name}: expected child exit {expected}, got {result.returncode}")
            print(f"{name}: pass", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "run"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--wine", type=Path)
    parser.add_argument("--adv-run", type=Path)
    args = parser.parse_args()
    if args.action == "build":
        build(args.directory)
    elif args.wine and args.adv_run:
        run(args.directory, args.adv_run, args.wine)
    else:
        parser.error("run requires --wine and --adv-run")
