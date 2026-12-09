#!/usr/bin/env python3
"""Unit tests for tools/release/publish_adv_run_channel.py."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

MOD_PATH = Path(__file__).with_name("publish_adv_run_channel.py")
SPEC = importlib.util.spec_from_file_location("publish_adv_run_channel", MOD_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class PublishAdvRunChannelTests(unittest.TestCase):
    def test_parse_version_ordering(self) -> None:
        self.assertLess(MOD.parse_version("0.3.1-rc.1"), MOD.parse_version("0.3.1"))
        self.assertLess(MOD.parse_version("0.3.1-1"), MOD.parse_version("0.3.1-2"))
        self.assertLess(MOD.parse_version("0.3.1"), MOD.parse_version("0.3.2"))
        self.assertLess(MOD.parse_version("0.3.9"), MOD.parse_version("0.3.10"))
        with self.assertRaises(ValueError):
            MOD.parse_version("v0.3.1")
        with self.assertRaises(ValueError):
            MOD.parse_version("../0.3.1")

    def test_validate_manifest_accepts_valid_entry(self) -> None:
        sha_cli = "a" * 64
        sha_wine = "b" * 64
        info = {
            "version": "0.3.1",
            "cliDownloadURL": "https://github.com/daydalek/hitode/releases/download/adv-run-v0.3.1/Hitode-0.3.1-adv-run-macos-arm64.tar.gz",
            "cliSHA256": sha_cli,
            "wineRuntimeDownloadURL": "https://github.com/daydalek/hitode/releases/download/adv-run-v0.3.1/wine11-sse-strip.tar.xz",
            "wineRuntimeSHA256": sha_wine,
            "publishedAt": "2026-12-09T09:30:00Z",
        }
        out = MOD.validate_manifest("daydalek/hitode", "adv-run-v0.3.1", info)
        self.assertEqual(out["schemaVersion"], 1)
        self.assertEqual(out["tag"], "adv-run-v0.3.1")
        self.assertEqual(out["cliSHA256"], sha_cli)
        self.assertEqual(out["wineRuntimeSHA256"], sha_wine)

    def test_validate_manifest_rejects_bad_url_or_digest(self) -> None:
        sha = "c" * 64
        base = {
            "version": "0.3.1",
            "cliDownloadURL": "https://github.com/daydalek/hitode/releases/download/adv-run-v0.3.1/Hitode-0.3.1-adv-run-macos-arm64.tar.gz",
            "cliSHA256": sha,
            "wineRuntimeDownloadURL": "https://github.com/daydalek/hitode/releases/download/adv-run-v0.3.1/wine11-sse-strip.tar.xz",
            "wineRuntimeSHA256": sha,
        }
        bad_url = dict(base, cliDownloadURL="https://evil.example/Hitode-0.3.1-adv-run-macos-arm64.tar.gz")
        with self.assertRaises(ValueError):
            MOD.validate_manifest("daydalek/hitode", "adv-run-v0.3.1", bad_url)

        bad_sha = dict(base, cliSHA256="not-a-sha")
        with self.assertRaises(ValueError):
            MOD.validate_manifest("daydalek/hitode", "adv-run-v0.3.1", bad_sha)


if __name__ == "__main__":
    unittest.main()
