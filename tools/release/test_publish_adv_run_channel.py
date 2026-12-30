#!/usr/bin/env python3
"""Unit tests for tools/release/publish_adv_run_channel.py."""
from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

MOD_PATH = Path(__file__).with_name("publish_adv_run_channel.py")
SPEC = importlib.util.spec_from_file_location("publish_adv_run_channel", MOD_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class PublishAdvRunChannelTests(unittest.TestCase):
    def test_draft_requires_matching_uploaded_assets(self) -> None:
        repo, version = "daydalek/hitode", "0.3.4-beta.1"
        tag = "adv-run-v" + version
        manifest = dict(schemaVersion=2, tag=tag, version=version)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            files = {}
            for key, name in [("cli", MOD.cli_archive_name(version)),
                              ("wineRuntime", MOD.WINE_ASSET_NAME),
                              ("wine64Runtime", MOD.WINE64_ASSET_NAME)]:
                files[name] = name.encode()
                manifest[key + "DownloadURL"] = f"https://github.com/{repo}/releases/download/{tag}/{name}"
                manifest[key + "SHA256"] = hashlib.sha256(files[name]).hexdigest()
            files[MOD.MANIFEST_NAME] = json.dumps(manifest).encode()
            files["SHA256SUMS.txt"] = "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()
            ).encode()
            assets = []
            for name, data in files.items():
                (directory / name).write_bytes(data)
                assets.append(dict(name=name, size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest()))
            draft = dict(isDraft=True, tagName=tag, assets=assets)
            MOD.verify_draft(repo, tag, draft, directory)
            for bad in (dict(draft, isDraft=False), dict(draft, assets=assets[:-1]),
                        dict(draft, assets=[dict(assets[0], digest="bad")] + assets[1:])):
                with self.assertRaises(ValueError):
                    MOD.verify_draft(repo, tag, bad, directory)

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
        self.assertEqual(MOD.channel_for(out), "runtime-channel")
        dual = dict(info, schemaVersion=2, wine64RuntimeSHA256="c" * 64,
                    wine64RuntimeDownloadURL=info["wineRuntimeDownloadURL"].replace(
                        "wine11-sse-strip", "wine11-win64"))
        checked = MOD.validate_manifest("daydalek/hitode", "adv-run-v0.3.1", dual)
        self.assertEqual(MOD.channel_for(checked), "runtime-channel-v2")
        self.assertEqual(MOD.channel_for(dict(checked, version="0.3.1-beta.1")), "runtime-channel-beta")
        for bad in (dict(dual, wine64RuntimeSHA256=""), dict(dual, schemaVersion=1),
                    dict(dual, wine64RuntimeDownloadURL=info["wineRuntimeDownloadURL"])):
            with self.assertRaises(ValueError):
                MOD.validate_manifest("daydalek/hitode", "adv-run-v0.3.1", bad)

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
