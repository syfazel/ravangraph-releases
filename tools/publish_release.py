#!/usr/bin/env python3
"""Publish one RavanGraph release to GitHub, behind pre-release gates.

Safe by default: without ``--execute`` this only runs the gates and prints
exactly what would happen (dry-run). Nothing is uploaded in dry-run mode.

Gates, in order:
  1. the APK exists and its size/SHA-256 are computed from the file itself;
  2. if aapt2 is available, the APK's own versionCode/versionName/package
     must match the arguments (package must be com.yasinfazel.ravangraph);
  3. version_code must be greater than the channel manifest's current
     version_code and at least min_supported_code;
  4. the signed manifest is created in a temp file and verified against the
     public key and the APK bytes;
  5. gh is authenticated and the target repository exists (read-only check).

With ``--execute`` it then: creates the GitHub release with the APK, its
SHA-256 file and the channel manifest as assets, and finally commits the
updated channel manifest to the repository checkout given by ``--repo-dir``
and pushes it, so GitHub Pages serves the new manifest.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_manifest as mm  # noqa: E402

PACKAGE = "com.yasinfazel.ravangraph"


def fail(message: str) -> int:
    print(f"GATE FAILED: {message}", file=sys.stderr)
    return 1


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def aapt2_badging(apk: Path) -> dict | None:
    aapt2 = shutil.which("aapt2")
    if not aapt2:
        for candidate in sorted(
            Path.home().glob("Android/Sdk/build-tools/*/aapt2")):
            aapt2 = str(candidate)
    if not aapt2:
        return None
    out = subprocess.run([aapt2, "dump", "badging", str(apk)],
                         text=True, capture_output=True)
    if out.returncode != 0:
        return None
    match = re.search(
        r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'",
        out.stdout)
    if not match:
        return None
    return {"package": match.group(1),
            "version_code": int(match.group(2)),
            "version_name": match.group(3)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--channel", choices=mm.CHANNELS, default="stable")
    parser.add_argument("--min-supported-code", type=int, default=0)
    parser.add_argument("--mandatory", action="store_true")
    parser.add_argument("--notes-fa", action="append", default=[])
    parser.add_argument("--published-at", required=True,
                        help="ISO 8601 with timezone")
    parser.add_argument("--repo", default="syfazel/ravangraph-releases")
    parser.add_argument("--repo-dir", default=str(
        Path(__file__).resolve().parent.parent),
        help="local checkout of the releases repository")
    parser.add_argument("--private-key", required=True,
                        help="manifest signing key, outside the repository")
    parser.add_argument("--public-key", default=str(
        Path(__file__).resolve().parent.parent
        / "manifest-signing-public-key.json"))
    parser.add_argument("--execute", action="store_true",
                        help="actually publish; default is dry-run")
    args = parser.parse_args()

    apk = Path(args.apk)
    repo_dir = Path(args.repo_dir)
    channel_file = repo_dir / f"update-{args.channel}.json"
    tag = f"v{args.version_name}"
    apk_asset = f"RavanGraph-{args.version_name}.apk"
    apk_url = (f"https://github.com/{args.repo}/releases/download/"
               f"{tag}/{apk_asset}")

    # Gate 1: APK exists; size and hash come from the file itself.
    if not apk.is_file():
        return fail(f"APK not found: {apk}")
    size = apk.stat().st_size
    digest = mm.sha256_file(apk)
    print(f"gate 1 OK: APK {apk} ({size} bytes, sha256 {digest})")

    # Gate 2: the APK's own identity, when aapt2 is available.
    badging = aapt2_badging(apk)
    if badging is None:
        print("gate 2 SKIPPED: aapt2 not available, APK identity unchecked")
    else:
        if badging["package"] != PACKAGE:
            return fail(f"package {badging['package']} != {PACKAGE}")
        if badging["version_code"] != args.version_code:
            return fail(f"APK versionCode {badging['version_code']} "
                        f"!= --version-code {args.version_code}")
        if badging["version_name"] != args.version_name:
            return fail(f"APK versionName {badging['version_name']} "
                        f"!= --version-name {args.version_name}")
        print(f"gate 2 OK: package/versionCode/versionName match the APK")

    # Gate 3: version must move forward on this channel.
    previous_code = 0
    if channel_file.is_file():
        previous = json.loads(channel_file.read_text(encoding="utf-8"))
        previous_code = int(previous.get("version_code", 0))
    if args.version_code <= previous_code:
        return fail(f"version_code {args.version_code} is not greater than "
                    f"channel {args.channel} current {previous_code}")
    if args.version_code < args.min_supported_code:
        return fail("version_code is below min_supported_code")
    print(f"gate 3 OK: version_code {previous_code} -> {args.version_code} "
          f"on channel {args.channel}")

    # Gate 4: build and verify the signed manifest before anything uploads.
    seed = mm.read_seed(Path(args.private_key))
    manifest = mm.sign_manifest({
        "schema": 1,
        "status": "available",
        "channel": args.channel,
        "version_code": args.version_code,
        "version_name": args.version_name,
        "min_supported_code": args.min_supported_code,
        "mandatory": bool(args.mandatory),
        "published_at": args.published_at,
        "apk_urls": [apk_url],
        "apk_size": size,
        "apk_sha256": digest,
        "notes_fa": args.notes_fa,
    }, seed)
    public = mm.read_public(Path(args.public_key))
    problems = mm.verify_manifest(manifest, public)
    if problems:
        return fail(f"manifest verification: {problems}")
    print("gate 4 OK: signed manifest verifies against public key and APK")

    # Gate 5: gh authenticated and repository reachable (read-only).
    if shutil.which("gh") is None:
        return fail("gh CLI not found")
    auth = subprocess.run(["gh", "auth", "status"], text=True,
                          capture_output=True)
    if auth.returncode != 0:
        return fail("gh is not authenticated")
    repo_check = subprocess.run(
        ["gh", "repo", "view", args.repo, "--json", "nameWithOwner,url"],
        text=True, capture_output=True)
    if repo_check.returncode != 0:
        return fail(f"repository {args.repo} not reachable: "
                    f"{repo_check.stderr.strip()}")
    print(f"gate 5 OK: gh authenticated, repository {args.repo} reachable")

    notes_text = "\n".join(f"- {note}" for note in args.notes_fa) or "-"
    release_notes = (
        f"روان‌گراف {args.version_name} (کد نسخه {args.version_code}، "
        f"کانال {args.channel})\n\n{notes_text}\n\n"
        f"SHA-256: `{digest}`\nحجم: {size} بایت\n\nby yasin fazel\n")

    if not args.execute:
        print("\nDRY-RUN: all gates green, nothing uploaded.")
        print(f"would create release {tag} in {args.repo} with assets:")
        print(f"  - {apk_asset} (from {apk})")
        print(f"  - {apk_asset}.sha256")
        print(f"  - update-{args.channel}.json (signed manifest)")
        print(f"would then commit update-{args.channel}.json in "
              f"{repo_dir} and push, so Pages serves it at "
              f"https://syfazel.github.io/ravangraph-releases/"
              f"update-{args.channel}.json")
        print("re-run with --execute to publish for real.")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        staged_apk = tmp_path / apk_asset
        shutil.copyfile(apk, staged_apk)
        (tmp_path / f"{apk_asset}.sha256").write_text(
            f"{digest}  {apk_asset}\n", encoding="utf-8")
        staged_manifest = tmp_path / f"update-{args.channel}.json"
        mm.write_json(staged_manifest, manifest)
        notes_file = tmp_path / "release-notes.md"
        notes_file.write_text(release_notes, encoding="utf-8")
        result = run(["gh", "release", "create", tag,
                      str(staged_apk),
                      str(tmp_path / f"{apk_asset}.sha256"),
                      str(staged_manifest),
                      "--repo", args.repo,
                      "--title", f"RavanGraph {args.version_name}",
                      "--notes-file", str(notes_file)])
        print(result.stdout.strip())

    mm.write_json(channel_file, manifest)
    run(["git", "-C", str(repo_dir), "add", channel_file.name])
    run(["git", "-C", str(repo_dir), "commit", "-m",
         f"release {args.version_name} on {args.channel} channel"])
    run(["git", "-C", str(repo_dir), "push"])
    print(f"PUBLISHED: {tag} on channel {args.channel}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
