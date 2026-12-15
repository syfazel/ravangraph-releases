#!/usr/bin/env python3
"""RavanGraph update-manifest tool: create, sign and verify manifests.

No third-party dependency: Ed25519 is implemented here following RFC 8032
(reference algorithm) so the release machine needs only Python 3. Signing a
small manifest takes well under a second; this code is not meant for bulk data.

The signature covers the canonical JSON encoding (UTF-8, sorted keys, compact
separators) of every manifest field except ``signature`` itself.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

# --------------------------------------------------------------------------
# Ed25519 (RFC 8032)
# --------------------------------------------------------------------------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32)
    )


def _decode_int(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decode_point(s: bytes) -> tuple[int, int]:
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7) & 1:
        x = _Q - x
    return (x, y)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    a = _clamp(_sha512(seed))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    public = _encode_point(_scalarmult(_B, a))
    r = _decode_int(_sha512(h[32:] + message)) % _L
    r_point = _scalarmult(_B, r)
    r_enc = _encode_point(r_point)
    k = _decode_int(_sha512(r_enc + public + message)) % _L
    s = (r + k * a) % _L
    return r_enc + _encode_int(s)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public)
    except Exception:
        return False
    s = _decode_int(signature[32:])
    if s >= _L:
        return False
    k = _decode_int(_sha512(signature[:32] + public + message)) % _L
    return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, k))


# --------------------------------------------------------------------------
# Manifest helpers
# --------------------------------------------------------------------------

CHANNELS = ("internal", "stable")


def canonical_bytes(manifest: dict) -> bytes:
    payload = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def key_id(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


def sign_manifest(manifest: dict, seed: bytes) -> dict:
    public = ed25519_public_key(seed)
    manifest = dict(manifest)
    manifest["key_id"] = key_id(public)
    signature = ed25519_sign(seed, canonical_bytes(manifest))
    manifest["signature"] = base64.b64encode(signature).decode("ascii")
    return manifest


def verify_manifest(manifest: dict, public: bytes) -> list[str]:
    """Return a list of problems; empty means the manifest is valid."""
    problems: list[str] = []
    required = [
        "schema", "status", "channel", "version_code", "version_name",
        "min_supported_code", "mandatory", "published_at", "apk_urls",
        "apk_size", "apk_sha256", "notes_fa", "key_id", "signature",
    ]
    for field in required:
        if field not in manifest:
            problems.append(f"missing field: {field}")
    if problems:
        return problems
    if manifest["schema"] != 1:
        problems.append("schema must be 1")
    if manifest["channel"] not in CHANNELS:
        problems.append(f"channel must be one of {CHANNELS}")
    if manifest["status"] not in ("available", "no_release"):
        problems.append("status must be 'available' or 'no_release'")
    if manifest["key_id"] != key_id(public):
        problems.append("key_id does not match the public key")
    if manifest["status"] == "available":
        if not isinstance(manifest["version_code"], int) or manifest["version_code"] <= 0:
            problems.append("available manifest needs a positive version_code")
        if not manifest["apk_urls"]:
            problems.append("available manifest needs at least one apk_url")
        if not isinstance(manifest["apk_size"], int) or manifest["apk_size"] <= 0:
            problems.append("available manifest needs a positive apk_size")
        sha = manifest["apk_sha256"]
        if not (isinstance(sha, str) and len(sha) == 64
                and all(c in "0123456789abcdef" for c in sha)):
            problems.append("apk_sha256 must be 64 lowercase hex characters")
    if manifest["status"] == "no_release":
        if manifest["version_code"] != 0 or manifest["apk_urls"]:
            problems.append("no_release manifest must have version_code 0 and no apk_urls")
    try:
        signature = base64.b64decode(manifest["signature"], validate=True)
    except Exception:
        problems.append("signature is not valid base64")
        return problems
    if not ed25519_verify(public, canonical_bytes(manifest), signature):
        problems.append("Ed25519 signature verification failed")
    return problems


def read_seed(path: Path) -> bytes:
    seed = bytes.fromhex(path.read_text(encoding="utf-8").strip())
    if len(seed) != 32:
        raise SystemExit(f"private key file {path} does not hold a 32-byte seed")
    return seed


def read_public(path: Path) -> bytes:
    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        data = json.loads(text)
        return base64.b64decode(data["public_key_base64"])
    try:
        return bytes.fromhex(text)
    except ValueError:
        return base64.b64decode(text)


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> int:
    private_path = Path(args.private_key)
    public_path = Path(args.public_key)
    if private_path.exists() and not args.force:
        print(f"refusing to overwrite existing private key: {private_path}",
              file=sys.stderr)
        return 2
    seed = secrets.token_bytes(32)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(private_path.parent, 0o700)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(seed.hex() + "\n")
    os.chmod(private_path, 0o600)
    public = ed25519_public_key(seed)
    write_json(public_path, {
        "algorithm": "Ed25519",
        "key_id": key_id(public),
        "public_key_base64": base64.b64encode(public).decode("ascii"),
        "public_key_hex": public.hex(),
        "purpose": "RavanGraph update-manifest signature verification",
    })
    print(f"private key written (mode 600): {private_path}")
    print(f"public key written: {public_path} (key_id {key_id(public)})")
    return 0


def cmd_create(args: argparse.Namespace) -> int:
    seed = read_seed(Path(args.private_key))
    if args.status == "no_release":
        manifest = {
            "schema": 1,
            "status": "no_release",
            "channel": args.channel,
            "version_code": 0,
            "version_name": None,
            "min_supported_code": 0,
            "mandatory": False,
            "published_at": args.published_at,
            "apk_urls": [],
            "apk_size": 0,
            "apk_sha256": None,
            "notes_fa": args.notes_fa or ["هنوز نسخه‌ای در این کانال منتشر نشده است."],
        }
    else:
        apk = Path(args.apk)
        if not apk.is_file():
            print(f"APK not found: {apk}", file=sys.stderr)
            return 2
        if not args.apk_url:
            print("available manifest needs at least one --apk-url",
                  file=sys.stderr)
            return 2
        manifest = {
            "schema": 1,
            "status": "available",
            "channel": args.channel,
            "version_code": args.version_code,
            "version_name": args.version_name,
            "min_supported_code": args.min_supported_code,
            "mandatory": bool(args.mandatory),
            "published_at": args.published_at,
            "apk_urls": list(args.apk_url),
            "apk_size": apk.stat().st_size,
            "apk_sha256": sha256_file(apk),
            "notes_fa": args.notes_fa or [],
        }
    signed = sign_manifest(manifest, seed)
    problems = verify_manifest(signed, ed25519_public_key(seed))
    if problems:
        print("created manifest failed self-verification:", problems,
              file=sys.stderr)
        return 1
    write_json(Path(args.out), signed)
    print(f"manifest written and self-verified: {args.out} "
          f"(channel {signed['channel']}, status {signed['status']}, "
          f"version_code {signed['version_code']})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    public = read_public(Path(args.public_key))
    problems = verify_manifest(manifest, public)
    if args.apk:
        apk = Path(args.apk)
        if not apk.is_file():
            problems.append(f"APK not found: {apk}")
        else:
            if apk.stat().st_size != manifest.get("apk_size"):
                problems.append("APK size does not match manifest apk_size")
            if sha256_file(apk) != manifest.get("apk_sha256"):
                problems.append("APK SHA-256 does not match manifest apk_sha256")
    if problems:
        for problem in problems:
            print(f"INVALID: {problem}", file=sys.stderr)
        return 1
    print(f"VALID: {args.manifest} (channel {manifest['channel']}, "
          f"status {manifest['status']}, version_code {manifest['version_code']})")
    return 0


def cmd_selftest(_args: argparse.Namespace) -> int:
    # RFC 8032 test vector 1 (empty message).
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_public = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_public_key(seed) == expected_public, "RFC8032 public key"
    assert ed25519_sign(seed, b"") == expected_sig, "RFC8032 signature"
    assert ed25519_verify(expected_public, b"", expected_sig)
    assert not ed25519_verify(expected_public, b"x", expected_sig)
    print("selftest: RFC 8032 vector OK")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        private_path = tmp_path / "private.hex"
        public_path = tmp_path / "public.json"
        assert cmd_keygen(argparse.Namespace(
            private_key=str(private_path), public_key=str(public_path),
            force=False)) == 0
        assert oct(private_path.stat().st_mode)[-3:] == "600"
        fake_apk = tmp_path / "RavanGraph-test.apk"
        fake_apk.write_bytes(b"ravangraph-selftest-apk" * 1024)
        manifest_path = tmp_path / "update-internal.json"
        assert cmd_create(argparse.Namespace(
            private_key=str(private_path), status="available",
            channel="internal", apk=str(fake_apk), version_code=400,
            version_name="4.0.0", min_supported_code=400, mandatory=False,
            published_at="2026-12-15T12:00:00+03:30",
            apk_url=["https://example.invalid/RavanGraph-4.0.0.apk"],
            notes_fa=["تست"], out=str(manifest_path))) == 0
        assert cmd_verify(argparse.Namespace(
            manifest=str(manifest_path), public_key=str(public_path),
            apk=str(fake_apk))) == 0
        print("selftest: sign/verify round-trip OK")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version_code"] = 999
        tampered_path = tmp_path / "tampered.json"
        write_json(tampered_path, manifest)
        assert cmd_verify(argparse.Namespace(
            manifest=str(tampered_path), public_key=str(public_path),
            apk=None)) == 1
        print("selftest: tampered manifest rejected OK")

        empty_path = tmp_path / "update-stable.json"
        assert cmd_create(argparse.Namespace(
            private_key=str(private_path), status="no_release",
            channel="stable", apk=None, version_code=0, version_name=None,
            min_supported_code=0, mandatory=False,
            published_at="2026-12-15T12:00:00+03:30", apk_url=[],
            notes_fa=[], out=str(empty_path))) == 0
        assert cmd_verify(argparse.Namespace(
            manifest=str(empty_path), public_key=str(public_path),
            apk=None)) == 0
        print("selftest: signed no_release manifest OK")
    print("SELFTEST_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create a new Ed25519 manifest key pair")
    p.add_argument("--private-key", required=True)
    p.add_argument("--public-key", required=True)
    p.add_argument("--force", action="store_true",
                   help="overwrite an existing private key (dangerous)")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("create", help="create and sign a manifest")
    p.add_argument("--private-key", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--channel", choices=CHANNELS, required=True)
    p.add_argument("--status", choices=("available", "no_release"),
                   default="available")
    p.add_argument("--apk")
    p.add_argument("--apk-url", action="append", default=[])
    p.add_argument("--version-code", type=int, default=0)
    p.add_argument("--version-name")
    p.add_argument("--min-supported-code", type=int, default=0)
    p.add_argument("--mandatory", action="store_true")
    p.add_argument("--published-at", required=True,
                   help="ISO 8601 with timezone, e.g. 2026-12-15T12:00:00+03:30")
    p.add_argument("--notes-fa", action="append", default=[])
    p.set_defaults(func=cmd_create)

    p = sub.add_parser("verify", help="verify a signed manifest")
    p.add_argument("--manifest", required=True)
    p.add_argument("--public-key", required=True)
    p.add_argument("--apk", help="also check APK size and SHA-256")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("selftest", help="run the built-in test suite")
    p.set_defaults(func=cmd_selftest)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
