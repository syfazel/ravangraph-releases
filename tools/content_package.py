#!/usr/bin/env python3
"""RavanGraph signed content package: build, verify, extract.

A content package is a small deterministic ZIP carrying only question and
cluster data, so a question fix or a new exam year does not need a new APK:

    content-manifest.json   signed manifest (see below)
    data/questions.json     verbatim question rows (JSON array of objects)
    data/clusters.json      verbatim cluster rows (JSON array of objects)

Signing contract is identical to the update manifest in
ravangraph-releases/tools/make_manifest.py: Ed25519 (RFC 8032, implemented
there, no third-party dependency) over the canonical JSON encoding (UTF-8,
sorted keys, compact separators) of every manifest field except ``signature``
itself; ``key_id`` is the first 16 hex chars of SHA-256 of the raw public
key. The same key pair signs update manifests and content packages, so the
app embeds exactly one public key.

Safety rules enforced on verify (all must pass, any failure rejects the
whole package and nothing is extracted):
  * exact entry set: no extra, missing, duplicated or traversing paths,
    no symlinks, size and compression-ratio caps (zip-bomb guard);
  * manifest schema/kind/channel, positive monotonic content_version;
  * Ed25519 signature and key_id against the embedded public key;
  * SHA-256 and size of every data file against the signed manifest;
  * data shape: row counts, field names and order, all values verbatim
    strings, unique question identity and cluster_id, member count;
  * app compatibility: min/max app version_code window;
  * downgrade refusal: content_version must exceed the installed one,
    unless an explicit rollback is requested. The preferred rollback is
    re-issuing the old data under a NEW, higher content_version (same
    rule as the APK corrective build); --allow-rollback exists only for
    local recovery of an already-signed older package.

The private key is only ever read from the path given with --private-key
(the existing manifest-signing key location); it is never printed, copied
or embedded. This tool never uploads anything.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path


def _load_make_manifest():
    """Import make_manifest from beside this file (merged layout) or from
    the releases checkout relative to the parallel-work layout."""
    try:
        import make_manifest  # noqa: F401
        return make_manifest
    except ImportError:
        pass
    here = Path(__file__).resolve()
    candidates = [
        here.parent / "make_manifest.py",
        here.parents[3] / "ravangraph-releases" / "tools" / "make_manifest.py",
    ]
    for candidate in candidates:
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location(
                "make_manifest", candidate)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise SystemExit(
        "make_manifest.py not found beside this tool or in "
        "ravangraph-releases/tools/; merge this file next to it first")


mm = _load_make_manifest()

KIND = "ravangraph-content"
MANIFEST_NAME = "content-manifest.json"
DATA_FILES = ("data/questions.json", "data/clusters.json")
EXPECTED_ENTRIES = frozenset((MANIFEST_NAME, *DATA_FILES))
MAX_MANIFEST_BYTES = 64 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_RATIO = 100  # uncompressed/compressed per entry
ZIP_DATE = (1980, 1, 1, 0, 0, 0)  # deterministic archives


# --------------------------------------------------------------------------
# Data validation
# --------------------------------------------------------------------------

def validate_rows(name: str, rows, fields: list[str]) -> list[str]:
    problems = []
    if not isinstance(rows, list) or not rows:
        return [f"{name}: must be a non-empty JSON array"]
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            problems.append(f"{name}[{i}]: row is not an object")
            continue
        if list(row.keys()) != fields:
            problems.append(
                f"{name}[{i}]: fields {list(row.keys())} != declared {fields}")
        for field, value in row.items():
            if not isinstance(value, str):
                problems.append(
                    f"{name}[{i}].{field}: value is not a verbatim string")
    return problems


def validate_data(questions, clusters, manifest: dict) -> list[str]:
    problems = []
    q_fields = manifest.get("question_fields") or []
    c_fields = manifest.get("cluster_fields") or []
    problems += validate_rows("questions", questions, q_fields)
    problems += validate_rows("clusters", clusters, c_fields)
    if problems:
        return problems
    counts = manifest.get("counts") or {}
    if counts.get("questions") != len(questions):
        problems.append("counts.questions does not match questions.json")
    if counts.get("clusters") != len(clusters):
        problems.append("counts.clusters does not match clusters.json")
    members = sum(
        len([x for x in r["years_qnos"].split(";") if x.strip()])
        for r in clusters) if "years_qnos" in c_fields else None
    if members is not None and counts.get("cluster_members") != members:
        problems.append("counts.cluster_members does not match clusters.json")
    identities = [(r.get("year"), r.get("booklet_code"), r.get("q_no"))
                  for r in questions]
    if len(set(identities)) != len(identities):
        problems.append("duplicate question identity (year, booklet_code, q_no)")
    cluster_ids = [r.get("cluster_id") for r in clusters]
    if len(set(cluster_ids)) != len(cluster_ids):
        problems.append("duplicate cluster_id")
    return problems


def canonical_json_bytes(data) -> bytes:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=False).encode("utf-8")


# --------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------

def build_package(*, questions, clusters, source_manifest: dict | None,
                  seed: bytes, channel: str, content_version: int,
                  content_version_name: str, published_at: str,
                  min_app_version_code: int,
                  max_app_version_code: int | None,
                  notes_fa: list[str]) -> bytes:
    if channel not in mm.CHANNELS:
        raise ValueError(f"channel must be one of {mm.CHANNELS}")
    if not isinstance(content_version, int) or content_version <= 0:
        raise ValueError("content_version must be a positive integer")
    if min_app_version_code < 0:
        raise ValueError("min_app_version_code must be >= 0")
    if (max_app_version_code is not None
            and max_app_version_code < min_app_version_code):
        raise ValueError("max_app_version_code is below min_app_version_code")

    q_fields = list(questions[0].keys()) if questions else []
    c_fields = list(clusters[0].keys()) if clusters else []
    members = sum(len([x for x in r["years_qnos"].split(";") if x.strip()])
                  for r in clusters) if "years_qnos" in c_fields else 0
    manifest = {
        "schema": 1,
        "kind": KIND,
        "status": "available",
        "channel": channel,
        "content_version": content_version,
        "content_version_name": content_version_name,
        "data_schema": 1,
        "min_app_version_code": min_app_version_code,
        "max_app_version_code": max_app_version_code,
        "published_at": published_at,
        "counts": {
            "questions": len(questions),
            "clusters": len(clusters),
            "cluster_members": members,
        },
        "question_fields": q_fields,
        "cluster_fields": c_fields,
        "source": {
            "questions_sha256": (source_manifest or {}).get("questions_sha256"),
            "clusters_sha256": (source_manifest or {}).get("clusters_sha256"),
        },
        "files": [],
        "notes_fa": notes_fa,
    }
    problems = validate_data(questions, clusters, manifest)
    if problems:
        raise ValueError("data validation failed: " + "; ".join(problems[:10]))

    payloads = {
        "data/questions.json": canonical_json_bytes(questions),
        "data/clusters.json": canonical_json_bytes(clusters),
    }
    for name in DATA_FILES:
        blob = payloads[name]
        manifest["files"].append({
            "path": name,
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        })
    signed = mm.sign_manifest(manifest, seed)
    payloads[MANIFEST_NAME] = (
        json.dumps(signed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    with tempfile.SpooledTemporaryFile() as fh:
        with zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED,
                             compresslevel=9) as zf:
            for name in sorted(payloads):
                info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                zf.writestr(info, payloads[name])
        fh.seek(0)
        return fh.read()


# --------------------------------------------------------------------------
# Verify / extract
# --------------------------------------------------------------------------

def verify_package(blob: bytes, public: bytes, *,
                   app_version_code: int | None = None,
                   installed_content_version: int | None = None,
                   allow_rollback: bool = False) -> tuple[dict | None, list[str]]:
    """Return (manifest, problems). Empty problems means safe to apply."""
    problems: list[str] = []
    try:
        zf = zipfile.ZipFile(_bytes_io(blob))
    except zipfile.BadZipFile:
        return None, ["package is not a readable ZIP archive"]
    with zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if len(names) != len(set(names)):
            problems.append("duplicate entries in package")
        if set(names) != EXPECTED_ENTRIES:
            problems.append(
                f"entries {sorted(names)} != expected {sorted(EXPECTED_ENTRIES)}")
        total = 0
        for info in infos:
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                problems.append(f"unsafe entry path: {name}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                problems.append(f"symlink entry not allowed: {name}")
            total += info.file_size
            if info.file_size > MAX_FILE_BYTES:
                problems.append(f"entry too large: {name} ({info.file_size})")
            if (info.compress_size and info.file_size / info.compress_size
                    > MAX_RATIO):
                problems.append(f"entry compression ratio too high: {name}")
        if total > MAX_TOTAL_BYTES:
            problems.append(f"package uncompressed size too large: {total}")
        if problems:
            return None, problems

        manifest_blob = zf.read(MANIFEST_NAME)
        if len(manifest_blob) > MAX_MANIFEST_BYTES:
            return None, ["content manifest too large"]
        try:
            manifest = json.loads(manifest_blob.decode("utf-8"))
        except Exception:
            return None, ["content manifest is not valid UTF-8 JSON"]

        required = ["schema", "kind", "status", "channel", "content_version",
                    "content_version_name", "data_schema",
                    "min_app_version_code", "max_app_version_code",
                    "published_at", "counts", "question_fields",
                    "cluster_fields", "source", "files", "notes_fa",
                    "key_id", "signature"]
        for field in required:
            if field not in manifest:
                problems.append(f"missing manifest field: {field}")
        if problems:
            return manifest, problems
        if manifest["schema"] != 1:
            problems.append("schema must be 1")
        if manifest["kind"] != KIND:
            problems.append(f"kind must be {KIND}")
        if manifest["status"] != "available":
            problems.append("status must be 'available'")
        if manifest["channel"] not in mm.CHANNELS:
            problems.append(f"channel must be one of {mm.CHANNELS}")
        if manifest["data_schema"] != 1:
            problems.append("unsupported data_schema (app must be updated first)")
        cv = manifest["content_version"]
        if not isinstance(cv, int) or cv <= 0:
            problems.append("content_version must be a positive integer")
        if manifest["key_id"] != mm.key_id(public):
            problems.append("key_id does not match the public key")
        try:
            signature = base64.b64decode(manifest["signature"], validate=True)
        except Exception:
            problems.append("signature is not valid base64")
            return manifest, problems
        if not mm.ed25519_verify(public, mm.canonical_bytes(manifest), signature):
            problems.append("Ed25519 signature verification failed")

        declared = {f.get("path"): f for f in manifest["files"]
                    if isinstance(f, dict)}
        if set(declared) != set(DATA_FILES):
            problems.append("manifest files must declare exactly the data files")
        data = {}
        for name in DATA_FILES:
            blob_file = zf.read(name)
            entry = declared.get(name) or {}
            if entry.get("size") != len(blob_file):
                problems.append(f"{name}: size does not match manifest")
            if entry.get("sha256") != hashlib.sha256(blob_file).hexdigest():
                problems.append(f"{name}: SHA-256 does not match manifest")
            try:
                data[name] = json.loads(blob_file.decode("utf-8"))
            except Exception:
                problems.append(f"{name}: not valid UTF-8 JSON")
        if len(data) == len(DATA_FILES):
            problems += validate_data(data["data/questions.json"],
                                      data["data/clusters.json"], manifest)

        if app_version_code is not None:
            if app_version_code < manifest["min_app_version_code"]:
                problems.append(
                    f"app version_code {app_version_code} is below package "
                    f"minimum {manifest['min_app_version_code']}")
            max_code = manifest["max_app_version_code"]
            if max_code is not None and app_version_code > max_code:
                problems.append(
                    f"app version_code {app_version_code} is above package "
                    f"maximum {max_code}")
        if installed_content_version is not None and isinstance(cv, int):
            if cv <= installed_content_version and not allow_rollback:
                problems.append(
                    f"content_version {cv} does not exceed installed "
                    f"{installed_content_version} (downgrade refused; "
                    "re-issue old data under a higher content_version, or "
                    "pass explicit rollback for local recovery)")
        return manifest, problems


def _bytes_io(blob: bytes):
    import io
    return io.BytesIO(blob)


def extract_package(blob: bytes, public: bytes, dest: Path, *,
                    force: bool = False, **verify_kwargs) -> dict:
    """Verify, then atomically place questions/clusters/bank.json in dest.

    Writes to a sibling temp directory and renames, so a crash mid-extract
    never leaves a half-applied content directory. The caller (app) keeps
    the previous content directory until the new one is verified and only
    then flips its pointer; the bundled bank stays the final fallback.
    """
    manifest, problems = verify_package(blob, public, **verify_kwargs)
    if problems:
        raise ValueError("package rejected: " + "; ".join(problems))
    if dest.exists() and not force:
        raise ValueError(f"destination exists (use --force): {dest}")
    with zipfile.ZipFile(_bytes_io(blob)) as zf:
        questions = json.loads(zf.read("data/questions.json").decode("utf-8"))
        clusters = json.loads(zf.read("data/clusters.json").decode("utf-8"))
    bank = {
        "manifest": {
            "questions_sha256": manifest["source"]["questions_sha256"],
            "clusters_sha256": manifest["source"]["clusters_sha256"],
            "questions": manifest["counts"]["questions"],
            "clusters": manifest["counts"]["clusters"],
            "cluster_members": manifest["counts"]["cluster_members"],
            "question_fields": manifest["question_fields"],
            "cluster_fields": manifest["cluster_fields"],
            "content_version": manifest["content_version"],
            "content_version_name": manifest["content_version_name"],
        },
        "questions": questions,
        "clusters": clusters,
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=dest.name + ".tmp-", dir=dest.parent))
    try:
        (tmp / "data").mkdir()
        (tmp / "data" / "questions.json").write_bytes(
            canonical_json_bytes(questions))
        (tmp / "data" / "clusters.json").write_bytes(
            canonical_json_bytes(clusters))
        (tmp / MANIFEST_NAME).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        (tmp / "bank.json").write_bytes(canonical_json_bytes(bank))
        if dest.exists():
            shutil.rmtree(dest)
        os.rename(tmp, dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return manifest


# --------------------------------------------------------------------------
# Content pointer manifest (how the app discovers a content package)
# --------------------------------------------------------------------------
# The app polls one small signed pointer per channel
# (content-internal.json / content-stable.json on GitHub Pages), exactly
# like the update manifest. The pointer names the package URL(s), size and
# SHA-256; the package itself is then verified as above. Same signing
# contract and same key.

POINTER_KIND = "ravangraph-content-pointer"


def build_pointer(*, package_blob: bytes, package_manifest: dict,
                  package_urls: list[str], published_at: str,
                  seed: bytes, notes_fa: list[str]) -> dict:
    if not package_urls or any(not u.startswith("https://")
                               for u in package_urls):
        raise ValueError("package_urls must be non-empty https URLs")
    pointer = {
        "schema": 1,
        "kind": POINTER_KIND,
        "status": "available",
        "channel": package_manifest["channel"],
        "content_version": package_manifest["content_version"],
        "content_version_name": package_manifest["content_version_name"],
        "min_app_version_code": package_manifest["min_app_version_code"],
        "max_app_version_code": package_manifest["max_app_version_code"],
        "published_at": published_at,
        "package_urls": list(package_urls),
        "package_size": len(package_blob),
        "package_sha256": hashlib.sha256(package_blob).hexdigest(),
        "notes_fa": notes_fa,
    }
    return mm.sign_manifest(pointer, seed)


def verify_pointer(pointer: dict, public: bytes, *,
                   package_blob: bytes | None = None,
                   app_version_code: int | None = None,
                   installed_content_version: int | None = None,
                   allow_rollback: bool = False) -> list[str]:
    problems = []
    required = ["schema", "kind", "status", "channel", "content_version",
                "content_version_name", "min_app_version_code",
                "max_app_version_code", "published_at", "package_urls",
                "package_size", "package_sha256", "notes_fa", "key_id",
                "signature"]
    for field in required:
        if field not in pointer:
            problems.append(f"missing pointer field: {field}")
    if problems:
        return problems
    if pointer["schema"] != 1 or pointer["kind"] != POINTER_KIND:
        problems.append("pointer schema/kind mismatch")
    if pointer["status"] != "available":
        problems.append("pointer status must be 'available'")
    if pointer["channel"] not in mm.CHANNELS:
        problems.append(f"channel must be one of {mm.CHANNELS}")
    if pointer["key_id"] != mm.key_id(public):
        problems.append("key_id does not match the public key")
    if not pointer["package_urls"] or any(
            not str(u).startswith("https://")
            for u in pointer["package_urls"]):
        problems.append("package_urls must be non-empty https URLs")
    try:
        signature = base64.b64decode(pointer["signature"], validate=True)
        if not mm.ed25519_verify(public, mm.canonical_bytes(pointer),
                                 signature):
            problems.append("Ed25519 signature verification failed")
    except Exception:
        problems.append("signature is not valid base64")
    if package_blob is not None:
        if pointer["package_size"] != len(package_blob):
            problems.append("package size does not match pointer")
        if pointer["package_sha256"] != hashlib.sha256(
                package_blob).hexdigest():
            problems.append("package SHA-256 does not match pointer")
    if app_version_code is not None:
        if app_version_code < pointer["min_app_version_code"]:
            problems.append("app version_code below pointer minimum")
        max_code = pointer["max_app_version_code"]
        if max_code is not None and app_version_code > max_code:
            problems.append("app version_code above pointer maximum")
    if (installed_content_version is not None
            and pointer["content_version"] <= installed_content_version
            and not allow_rollback):
        problems.append("content_version does not exceed installed "
                        "(downgrade refused)")
    return problems


def cmd_build_pointer(args) -> int:
    blob = Path(args.package).read_bytes()
    seed = mm.read_seed(Path(args.private_key))  # read-only, never printed
    public = mm.ed25519_public_key(seed)
    manifest, problems = verify_package(blob, public)
    if problems:
        print(f"BUILD-POINTER FAILED: package invalid: {problems}",
              file=sys.stderr)
        return 1
    try:
        pointer = build_pointer(package_blob=blob, package_manifest=manifest,
                                package_urls=args.package_url,
                                published_at=args.published_at, seed=seed,
                                notes_fa=args.notes_fa or [])
    except ValueError as exc:
        print(f"BUILD-POINTER FAILED: {exc}", file=sys.stderr)
        return 1
    problems = verify_pointer(pointer, public, package_blob=blob)
    if problems:
        print(f"BUILD-POINTER FAILED self-verification: {problems}",
              file=sys.stderr)
        return 1
    mm.write_json(Path(args.out), pointer)
    print(f"content pointer written and self-verified: {args.out} "
          f"(channel {pointer['channel']}, "
          f"content_version {pointer['content_version']}, "
          f"package_sha256 {pointer['package_sha256']}, "
          f"key_id {pointer['key_id']})")
    return 0


def cmd_verify_pointer(args) -> int:
    pointer = json.loads(Path(args.pointer).read_text(encoding="utf-8"))
    public = mm.read_public(Path(args.public_key))
    blob = Path(args.package).read_bytes() if args.package else None
    problems = verify_pointer(
        pointer, public, package_blob=blob,
        app_version_code=args.app_version_code,
        installed_content_version=args.installed_content_version,
        allow_rollback=args.allow_rollback)
    if problems:
        for problem in problems:
            print(f"INVALID: {problem}", file=sys.stderr)
        return 1
    print(f"VALID: {args.pointer} (channel {pointer['channel']}, "
          f"content_version {pointer['content_version']}, "
          f"key_id {pointer['key_id']})")
    return 0


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def _load_bank(path: Path):
    bank = json.loads(path.read_text(encoding="utf-8"))
    return bank["questions"], bank["clusters"], bank.get("manifest")


def cmd_build(args) -> int:
    if args.bank:
        questions, clusters, source = _load_bank(Path(args.bank))
    else:
        questions = json.loads(Path(args.questions).read_text(encoding="utf-8"))
        clusters = json.loads(Path(args.clusters).read_text(encoding="utf-8"))
        source = None
    seed = mm.read_seed(Path(args.private_key))  # read-only, never printed
    try:
        blob = build_package(
            questions=questions, clusters=clusters, source_manifest=source,
            seed=seed, channel=args.channel,
            content_version=args.content_version,
            content_version_name=args.content_version_name,
            published_at=args.published_at,
            min_app_version_code=args.min_app_version_code,
            max_app_version_code=args.max_app_version_code,
            notes_fa=args.notes_fa or [])
    except ValueError as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        return 1
    # Self-verify with the public half before anything is written out.
    public = mm.ed25519_public_key(seed)
    manifest, problems = verify_package(blob, public)
    if problems:
        print(f"BUILD FAILED self-verification: {problems}", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"content package written and self-verified: {out} "
          f"({len(blob)} bytes, sha256 {hashlib.sha256(blob).hexdigest()}, "
          f"channel {manifest['channel']}, "
          f"content_version {manifest['content_version']}, "
          f"questions {manifest['counts']['questions']}, "
          f"clusters {manifest['counts']['clusters']}, "
          f"key_id {manifest['key_id']})")
    return 0


def cmd_verify(args) -> int:
    blob = Path(args.package).read_bytes()
    public = mm.read_public(Path(args.public_key))
    manifest, problems = verify_package(
        blob, public, app_version_code=args.app_version_code,
        installed_content_version=args.installed_content_version,
        allow_rollback=args.allow_rollback)
    if problems:
        for problem in problems:
            print(f"INVALID: {problem}", file=sys.stderr)
        return 1
    print(f"VALID: {args.package} (channel {manifest['channel']}, "
          f"content_version {manifest['content_version']} "
          f"{manifest['content_version_name']}, "
          f"questions {manifest['counts']['questions']}, "
          f"clusters {manifest['counts']['clusters']}, "
          f"key_id {manifest['key_id']})")
    return 0


def cmd_extract(args) -> int:
    blob = Path(args.package).read_bytes()
    public = mm.read_public(Path(args.public_key))
    try:
        manifest = extract_package(
            blob, public, Path(args.dest), force=args.force,
            app_version_code=args.app_version_code,
            installed_content_version=args.installed_content_version,
            allow_rollback=args.allow_rollback)
    except ValueError as exc:
        print(f"EXTRACT FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"extracted verified content_version {manifest['content_version']} "
          f"to {args.dest} (bank.json reconstructed)")
    return 0


def cmd_inspect(args) -> int:
    blob = Path(args.package).read_bytes()
    with zipfile.ZipFile(_bytes_io(blob)) as zf:
        manifest = json.loads(zf.read(MANIFEST_NAME).decode("utf-8"))
    shown = {k: v for k, v in manifest.items() if k != "signature"}
    shown["signature"] = "<present, not shown>"
    print(json.dumps(shown, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("build", help="build and sign a content package")
    p.add_argument("--bank", help="bank.json with questions/clusters/manifest")
    p.add_argument("--questions", help="questions JSON array (instead of --bank)")
    p.add_argument("--clusters", help="clusters JSON array (instead of --bank)")
    p.add_argument("--private-key", required=True,
                   help="existing manifest-signing key path; read-only")
    p.add_argument("--out", required=True)
    p.add_argument("--channel", choices=mm.CHANNELS, required=True)
    p.add_argument("--content-version", type=int, required=True)
    p.add_argument("--content-version-name", required=True)
    p.add_argument("--published-at", required=True,
                   help="ISO 8601 with timezone")
    p.add_argument("--min-app-version-code", type=int, default=0)
    p.add_argument("--max-app-version-code", type=int)
    p.add_argument("--notes-fa", action="append", default=[])
    p.set_defaults(func=cmd_build)

    for name, func, help_text in (
            ("verify", cmd_verify, "verify a signed content package"),
            ("extract", cmd_extract, "verify then extract atomically")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--package", required=True)
        p.add_argument("--public-key", required=True)
        p.add_argument("--app-version-code", type=int)
        p.add_argument("--installed-content-version", type=int)
        p.add_argument("--allow-rollback", action="store_true",
                       help="local recovery only; prefer re-issuing old "
                            "data under a higher content_version")
        if name == "extract":
            p.add_argument("--dest", required=True)
            p.add_argument("--force", action="store_true")
        p.set_defaults(func=func)


    p = sub.add_parser("build-pointer",
                       help="build signed content pointer for a package")
    p.add_argument("--package", required=True)
    p.add_argument("--package-url", action="append", required=True)
    p.add_argument("--private-key", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--published-at", required=True)
    p.add_argument("--notes-fa", action="append", default=[])
    p.set_defaults(func=cmd_build_pointer)

    p = sub.add_parser("verify-pointer", help="verify a content pointer")
    p.add_argument("--pointer", required=True)
    p.add_argument("--public-key", required=True)
    p.add_argument("--package")
    p.add_argument("--app-version-code", type=int)
    p.add_argument("--installed-content-version", type=int)
    p.add_argument("--allow-rollback", action="store_true")
    p.set_defaults(func=cmd_verify_pointer)

    p = sub.add_parser("inspect", help="show the signed manifest (no verify)")
    p.add_argument("--package", required=True)
    p.set_defaults(func=cmd_inspect)

    args = parser.parse_args()
    if getattr(args, "command", None) == "build" and not (
            args.bank or (args.questions and args.clusters)):
        parser.error("build needs --bank or both --questions and --clusters")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
