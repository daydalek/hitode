#!/usr/bin/env python3
"""Check release assets and publish Maltoria's legacy, stable v2 or beta manifest."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.parse
import urllib.request

CHANNEL_BRANCH = "runtime-channel"
MANIFEST_NAME = "adv-run-manifest.json"
WINE_ASSET_NAME = "wine11-sse-strip.tar.xz"
WINE64_ASSET_NAME = "wine11-win64.tar.xz"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
PRIVATE_DATA_RE = re.compile(
    rb"/(?:Users|home)/[A-Za-z0-9_.-]+/|-----BEGIN .*PRIVATE KEY-----|github_pat_|ghp_"
)


def gh(*args: str, payload: dict | None = None, allow_missing: bool = False):
    command = ["gh", *args]
    if payload is not None:
        command += ["--input", "-"]
    result = subprocess.run(
        command,
        input=json.dumps(payload) if payload is not None else None,
        text=True,
        capture_output=True,
    )
    if result.returncode:
        if allow_missing and "(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip())
    return json.loads(result.stdout) if result.stdout.strip() else None


def parse_version(raw: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse X.Y.Z or X.Y.Z-suffix into a comparable key (release > prerelease)."""
    match = VERSION_RE.fullmatch(raw)
    if not match:
        raise ValueError(f"Invalid runtime version: {raw!r}")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    suffix = match.group(4)
    if suffix is None:
        return (major, minor, patch, 1, ())
    parts: list[tuple[int, int | str]] = []
    for token in suffix.split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (major, minor, patch, 0, tuple(parts))


def cli_archive_name(version: str) -> str:
    return f"Hitode-{version}-adv-run-macos-arm64.tar.gz"


def download_small(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Hitode-Runtime-Channel"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(65537)
    if len(data) > 65536:
        raise ValueError("Manifest exceeds 64 KiB")
    return data


def verify_asset_digest(asset: dict, expected_sha256: str) -> None:
    asset_digest = asset.get("digest")
    if asset_digest:
        if asset_digest != f"sha256:{expected_sha256}":
            raise ValueError(
                f"{asset['name']}: GitHub asset digest {asset_digest} != sha256:{expected_sha256}"
            )
        return
    hasher = hashlib.sha256()
    request = urllib.request.Request(
        asset["browser_download_url"],
        headers={"User-Agent": "Hitode-Runtime-Channel"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        for block in iter(lambda: response.read(1 << 20), b""):
            hasher.update(block)
    if hasher.hexdigest() != expected_sha256:
        raise ValueError(
            f"{asset['name']}: downloaded digest {hasher.hexdigest()} != {expected_sha256}"
        )


def validate_manifest(repo: str, tag: str, info: dict) -> dict:
    version = info.get("version")
    if not isinstance(version, str):
        raise ValueError("Manifest missing string version")
    parse_version(version)
    schema = info.get("schemaVersion", 1)
    if type(schema) is not int or schema not in (1, 2) or tag != f"adv-run-v{version}" or info.get("tag", tag) != tag:
        raise ValueError("Unexpected runtime schema or tag")

    quoted_tag = urllib.parse.quote(tag, safe="")
    prefix = f"https://github.com/{repo}/releases/download/{quoted_tag}/"
    expected_cli = prefix + cli_archive_name(version)
    expected_wine = prefix + WINE_ASSET_NAME

    if info.get("cliDownloadURL") != expected_cli:
        raise ValueError(f"Unexpected cliDownloadURL: {info.get('cliDownloadURL')!r}")
    if info.get("wineRuntimeDownloadURL") != expected_wine:
        raise ValueError(
            f"Unexpected wineRuntimeDownloadURL: {info.get('wineRuntimeDownloadURL')!r}"
        )

    cli_sha = info.get("cliSHA256", "")
    wine_sha = info.get("wineRuntimeSHA256", "")
    if not isinstance(cli_sha, str) or not SHA256_RE.fullmatch(cli_sha):
        raise ValueError("Manifest cliSHA256 must be 64 lowercase hex characters")
    if not isinstance(wine_sha, str) or not SHA256_RE.fullmatch(wine_sha):
        raise ValueError("Manifest wineRuntimeSHA256 must be 64 lowercase hex characters")

    public: dict[str, object] = {
        "schemaVersion": schema,
        "version": version,
        "tag": tag,
        "cliDownloadURL": expected_cli,
        "cliSHA256": cli_sha,
        "wineRuntimeDownloadURL": expected_wine,
        "wineRuntimeSHA256": wine_sha,
    }
    if isinstance(info.get("publishedAt"), str) and info["publishedAt"]:
        public["publishedAt"] = info["publishedAt"]

    if schema == 2:
        sha = info.get("wine64RuntimeSHA256")
        url = prefix + WINE64_ASSET_NAME
        if info.get("wine64RuntimeDownloadURL") != url or not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            raise ValueError("Invalid Wine64 archive")
        public.update(wine64RuntimeDownloadURL=url, wine64RuntimeSHA256=sha)
    elif "wine64RuntimeDownloadURL" in info or "wine64RuntimeSHA256" in info:
        raise ValueError("Wine64 requires schema 2")
    encoded = (json.dumps(public, indent=2, sort_keys=False) + "\n").encode("utf-8")
    if PRIVATE_DATA_RE.search(encoded):
        raise ValueError("Private data pattern in manifest")
    return public


def manifest_for_release(repo: str, release: dict) -> dict | None:
    if release.get("draft"):
        raise ValueError("Release must be published before updating runtime-channel")
    assets = {a["name"]: a for a in release.get("assets", []) if a.get("state") == "uploaded"}
    if not {MANIFEST_NAME, WINE_ASSET_NAME} <= assets.keys():
        return None
    tag = release["tag_name"]
    quoted_tag = urllib.parse.quote(tag, safe="")
    prefix = f"https://github.com/{repo}/releases/download/{quoted_tag}/"
    manifest_asset = assets[MANIFEST_NAME]
    if manifest_asset["browser_download_url"] != prefix + MANIFEST_NAME:
        raise ValueError("Unexpected manifest download URL")

    raw = download_small(manifest_asset["browser_download_url"])
    info = json.loads(raw.decode("utf-8"))
    public = validate_manifest(repo, tag, info)

    cli_name = cli_archive_name(str(public["version"]))
    if cli_name not in assets:
        return None
    cli_asset = assets[cli_name]
    wine_asset = assets[WINE_ASSET_NAME]
    if cli_asset["browser_download_url"] != public["cliDownloadURL"]:
        raise ValueError("Uploaded CLI asset URL disagrees with manifest")
    if wine_asset["browser_download_url"] != public["wineRuntimeDownloadURL"]:
        raise ValueError("Uploaded Wine asset URL disagrees with manifest")

    verify_asset_digest(cli_asset, str(public["cliSHA256"]))
    verify_asset_digest(wine_asset, str(public["wineRuntimeSHA256"]))
    if public["schemaVersion"] == 2:
        asset = assets.get(WINE64_ASSET_NAME)
        if not asset or asset["browser_download_url"] != public["wine64RuntimeDownloadURL"]:
            raise ValueError("Missing or unexpected Wine64 asset")
        verify_asset_digest(asset, public["wine64RuntimeSHA256"])
    return public


def publish(repo: str, info: dict) -> None:
    CHANNEL_BRANCH = channel_for(info)
    ref = gh("api", f"repos/{repo}/git/ref/heads/{CHANNEL_BRANCH}", allow_missing=True)
    previous = (
        gh(
            "api",
            f"repos/{repo}/contents/{MANIFEST_NAME}?ref={CHANNEL_BRANCH}",
            allow_missing=True,
        )
        if ref
        else None
    )
    if previous:
        old = json.loads(base64.b64decode(previous["content"]).decode("utf-8"))
        new_ver = parse_version(str(info["version"]))
        old_ver = parse_version(str(old["version"]))
        if new_ver < old_ver:
            print("Keeping the newer adv-run runtime already in the channel")
            return
        if new_ver == old_ver and (
            info.get("cliSHA256") != old.get("cliSHA256")
            or info.get("wineRuntimeSHA256") != old.get("wineRuntimeSHA256")
            or info.get("wine64RuntimeSHA256") != old.get("wine64RuntimeSHA256")
        ):
            raise ValueError("Changed runtime archives require a bumped version/tag")
        if info == old:
            print("Runtime channel already current")
            return

    encoded = (json.dumps(info, indent=2, sort_keys=False) + "\n").encode("utf-8")
    blob = gh(
        "api",
        "--method",
        "POST",
        f"repos/{repo}/git/blobs",
        payload={"content": base64.b64encode(encoded).decode("ascii"), "encoding": "base64"},
    )
    tree = gh(
        "api",
        "--method",
        "POST",
        f"repos/{repo}/git/trees",
        payload={
            "tree": [
                {
                    "path": MANIFEST_NAME,
                    "mode": "100644",
                    "type": "blob",
                    "sha": blob["sha"],
                }
            ]
        },
    )
    parents = [ref["object"]["sha"]] if ref else []
    commit = gh(
        "api",
        "--method",
        "POST",
        f"repos/{repo}/git/commits",
        payload={
            "message": f"Publish Hitode adv-run runtime {info['version']}",
            "tree": tree["sha"],
            "parents": parents,
            "author": {
                "name": "Hitode Runtime CI",
                "email": "runtime-channel@users.noreply.github.com",
            },
        },
    )
    if ref:
        gh(
            "api",
            "--method",
            "PATCH",
            f"repos/{repo}/git/refs/heads/{CHANNEL_BRANCH}",
            payload={"sha": commit["sha"], "force": False},
        )
    else:
        gh(
            "api",
            "--method",
            "POST",
            f"repos/{repo}/git/refs",
            payload={"ref": f"refs/heads/{CHANNEL_BRANCH}", "sha": commit["sha"]},
        )
    print(f"Published https://raw.githubusercontent.com/{repo}/{CHANNEL_BRANCH}/{MANIFEST_NAME}")


def channel_for(info: dict) -> str:
    if info["schemaVersion"] == 1:
        return CHANNEL_BRANCH
    return "runtime-channel-beta" if "-" in info["version"] else "runtime-channel-v2"


def verify_draft(repo: str, tag: str, draft: dict, directory: Path) -> None:
    if not draft.get("isDraft") or draft["tagName"] != tag:
        raise ValueError("Expected a draft matching the requested tag")
    info = validate_manifest(repo, tag, json.loads((directory / MANIFEST_NAME).read_bytes()))
    if info["schemaVersion"] != 2:
        raise ValueError("New releases require schema 2")
    expected = {
        cli_archive_name(info["version"]): info["cliSHA256"],
        WINE_ASSET_NAME: info["wineRuntimeSHA256"],
        WINE64_ASSET_NAME: info["wine64RuntimeSHA256"],
        MANIFEST_NAME: hashlib.sha256((directory / MANIFEST_NAME).read_bytes()).hexdigest(),
    }
    sums = "".join(f"{digest}  {name}\n" for name, digest in expected.items()).encode()
    if (directory / "SHA256SUMS.txt").read_bytes() != sums:
        raise ValueError("Checksum inventory mismatch")
    expected["SHA256SUMS.txt"] = hashlib.sha256(sums).hexdigest()
    if sorted(a["name"] for a in draft["assets"]) != sorted(expected):
        raise ValueError("Draft inventory mismatch")
    for asset in draft["assets"]:
        name = asset["name"]
        if (asset["size"] != (directory / name).stat().st_size
                or asset.get("digest") != "sha256:" + expected[name]):
            raise ValueError(f"Draft size or digest mismatch: {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY"),
    )
    parser.add_argument(
        "--tag",
        default="",
        help="Specific release tag; empty selects the newest compatible published release",
    )
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--verify-draft", type=Path)
    parser.add_argument("--directory", type=Path)
    args = parser.parse_args()

    if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
        parser.error("Provide owner/repository")

    if args.verify_draft:
        if not args.tag or not args.directory:
            parser.error("Draft verification needs --tag and --directory")
        verify_draft(args.repo, args.tag, json.loads(args.verify_draft.read_bytes()), args.directory)
        return 0
    if args.tag:
        quoted = urllib.parse.quote(args.tag, safe="")
        releases = [gh("api", f"repos/{args.repo}/releases/tags/{quoted}")]
    else:
        all_releases = gh("api", f"repos/{args.repo}/releases?per_page=100")
        releases = sorted(
            (r for r in all_releases if not r.get("draft") and r.get("published_at")),
            key=lambda r: r["published_at"],
            reverse=True,
        )

    for release in releases:
        info = manifest_for_release(args.repo, release)
        if info:
            if args.check_only:
                print(json.dumps(info, indent=2))
            else:
                publish(args.repo, info)
            return 0

    raise RuntimeError(
        f"No published release found carrying {MANIFEST_NAME}, {WINE_ASSET_NAME}, and CLI archive"
    )


if __name__ == "__main__":
    raise SystemExit(main())
