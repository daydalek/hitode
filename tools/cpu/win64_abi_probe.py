#!/usr/bin/env python3
"""Verify an AMD64 integer ABI probe natively and write its PE32+ fixture."""

import argparse
import json
from pathlib import Path
import platform
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
ASSEMBLY = ROOT / "crates/adv-runtime/tests/probe/win64_integer_abi.S"
ORACLE = Path(__file__).resolve().with_name("win64_abi_native.c")
IMAGE_BASE = 0x140000000


def verify_guest(runner: Path, work: Path, entry: int, status: int) -> None:
    report_path = work / "guest-report.json"
    process = subprocess.run(
        [
            str(runner.resolve(strict=True)), "--headless", "--backend", "interpreter",
            "--exe", str(work / "probe.exe"), "--seconds", "3", "--report", str(report_path),
        ],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if process.returncode != status:
        raise SystemExit(
            f"adv-run exited {process.returncode}, expected {status}: {process.stderr.strip()}"
        )
    if not report_path.is_file():
        raise SystemExit("adv-run did not create a fresh guest report")
    report = json.loads(report_path.read_text())
    for key, expected in {
        "backend": "interpreter",
        "guest_arch": "amd64",
        "stop_reason": "guest_exit",
        "guest_exit_code": status,
        "guest_entry": entry,
    }.items():
        observed = report.get(key)
        if type(observed) is not type(expected) or observed != expected:
            raise SystemExit(f"adv-run guest report: {key} was {observed!r}, expected {expected!r}")
    instructions = report.get("instructions")
    if type(instructions) is not int or instructions <= 0:
        raise SystemExit("adv-run did not report retired guest instructions")
    print(f"adv-run verified guest exit {status} after {instructions} instructions at {entry:#x}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("target/win64_integer_abi.exe"))
    parser.add_argument(
        "--mismatch", action="store_true", help="build the fixture that exits 73"
    )
    parser.add_argument(
        "--adv-run", type=Path, help="also verify the guest with this adv-run executable"
    )
    args = parser.parse_args()
    status = 73 if args.mismatch else 0
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("the native oracle requires x86-64 Linux")

    with tempfile.TemporaryDirectory(prefix="hitode-abi-") as tmp:
        work = Path(tmp)

        def run(*command: str, timeout: int = 60) -> None:
            subprocess.run(command, cwd=work, check=True, timeout=timeout)

        define = ("--defsym", "ABI_RESULT_MISMATCH=1") if args.mismatch else ()
        run("as", "--64", *define, str(ASSEMBLY), "-o", "probe.o")
        run(
            "cc", "-O2", "-Wall", "-Wextra", "-Werror", f"-DABI_EXPECTED_STATUS={status}",
            str(ORACLE), "probe.o", "-o", "oracle",
        )
        run("./oracle", timeout=5)
        run("objcopy", "-O", "binary", "-j", ".text", "probe.o", "native.text")
        run("objcopy", "-O", "pe-x86-64", "probe.o", "probe.obj")
        run(
            "ld", "-m", "i386pep", "--subsystem", "console", "--strip-all",
            "--no-insert-timestamp", "--image-base", hex(IMAGE_BASE),
            "--entry", "hitode_win64_abi_entry", "probe.obj", "-o", "probe.exe",
        )
        run("objcopy", "-O", "binary", "-j", ".text", "probe.exe", "guest.text")
        code = (work / "native.text").read_bytes()
        if not code or not (work / "guest.text").read_bytes().startswith(code):
            raise SystemExit("PE code differs from the native oracle")

        probe = (work / "probe.exe").read_bytes()
        pe = struct.unpack_from("<I", probe, 0x3C)[0]
        optional = pe + 24
        entry, code_base = struct.unpack_from("<II", probe, optional + 16)
        if (
            not probe.startswith(b"MZ")
            or probe[pe:pe + 6] != b"PE\0\0\x64\x86"
            or struct.unpack_from("<H", probe, optional)[0] != 0x20B
            or struct.unpack_from("<Q", probe, optional + 24)[0] != IMAGE_BASE
            or entry != code_base
        ):
            raise SystemExit("expected an AMD64 PE32+ with entry at the beginning of code")
        if args.adv_run is not None:
            verify_guest(args.adv_run, work, IMAGE_BASE + entry, status)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(probe)
    print(f"Wrote {args.output}: {len(code)} verified bytes, expected guest exit {status}")


if __name__ == "__main__":
    main()
