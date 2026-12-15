#!/usr/bin/env python3
"""RavanGraph release maneuver, dry-run only.

This script has no publish mode at all: there is no execute flag, it
makes no network calls and uploads nothing. It rehearses the whole
release path so the real publish (tools/publish_release.py in the
releases repo, run by the main line) is a formality:

  gates (any red gate stops the maneuver, exit 1):
    1. APK exists, size within cap, SHA-256 computed from the file itself;
    2. APK identity from aapt2 badging when available (package must be
       com.yasinfazel.ravangraph, versionCode/Name must match arguments);
       when aapt2 is absent the gate is reported SKIPPED, never passed;
    3. version_code strictly greater than both current channel manifests
       and at least min_supported_code; notes_fa non-empty;
       published_at parses as ISO 8601 with timezone;
    4. internal + stable manifests are built and signed, then verified
       against the public key and the APK bytes; both channels must carry
       identical apk_size/apk_sha256/version fields (promotion changes
       only channel, published_at and notes);
    5. optional signed content package verifies (content_package.py);
    6. install page honesty: while channels are no_release the download
       button must be disabled and no .apk link may exist on the page.

  outputs (written only under --out-dir):
    update-internal.json / update-stable.json  signed rehearsal manifests
    RELEASE-CHECKLIST-FA.md   ring checklist: Yasin, then 2-3, then 10
    ROLLBACK-PLAN-FA.md       corrective-build rollback (higher code)

Rollback law (Android): a lower versionCode can never install over a
higher one, so rollback is always a corrective build carrying the old
known-good code under a NEW higher version_code. The same law applies
to content: old data is re-issued under a higher content_version.

Signing: --private-key points at the existing manifest-signing key and
is only read, never printed or copied. With --test-key a throwaway key
pair is generated inside --out-dir for rehearsal and clearly labelled;
rehearsal manifests signed with it must never be published.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def _load(name: str):
    try:
        return __import__(name)
    except ImportError:
        pass
    here = Path(__file__).resolve()
    candidates = [
        here.parent / f"{name}.py",
        here.parents[3] / "ravangraph-releases" / "tools" / f"{name}.py",
    ]
    for candidate in candidates:
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location(name, candidate)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            return module
    raise SystemExit(f"{name}.py not found beside this tool or in "
                     "ravangraph-releases/tools/")


mm = _load("make_manifest")
cp = _load("content_package")

PACKAGE = "com.yasinfazel.ravangraph"
DEFAULT_MAX_APK_BYTES = 64 * 1024 * 1024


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


def build_manifest(channel, args, size, digest, seed, notes):
    tag = f"v{args.version_name}"
    apk_asset = f"RavanGraph-{args.version_name}.apk"
    return mm.sign_manifest({
        "schema": 1,
        "status": "available",
        "channel": channel,
        "version_code": args.version_code,
        "version_name": args.version_name,
        "min_supported_code": args.min_supported_code,
        "mandatory": bool(args.mandatory),
        "published_at": args.published_at,
        "apk_urls": [f"https://github.com/{args.repo}/releases/download/"
                     f"{tag}/{apk_asset}"],
        "apk_size": size,
        "apk_sha256": digest,
        "notes_fa": notes,
    }, seed)


def checklist_fa(args, digest, size) -> str:
    return f"""# چک‌لیست انتشار حلقه‌ای روان‌گراف {args.version_name}

کد نسخه: {args.version_code} · حجم APK: {size} بایت · SHA-256: `{digest}`

قانون کلی: هیچ حلقه‌ای بدون تیک حلقهٔ قبلی شروع نمی‌شود. هر خطای بحرانی
(نصب ناموفق، خرابی داده، کرش شروع) یعنی توقف همان حلقه و رفتن به
برنامهٔ برگشت؛ انتشار به حلقهٔ بعد ممنوع است.

## حلقهٔ صفر ـ فقط یاسین (کانال internal)

- [ ] مانور خشک سبز است و هر دروازه با مدرک ثبت شده است.
- [ ] انتشار واقعی فقط روی کانال internal انجام شده است.
- [ ] نصب/آپدیت درون‌برنامه‌ای روی Galaxy S24 FE یاسین انجام شد.
- [ ] دادهٔ کاربر (نشانه، یادداشت، غلط، تاریخچه، پیش‌نویس آزمون) سالم ماند.
- [ ] مقابلهٔ ۱۶٬۷۰۰ فیلد داده خطای صفر است.
- [ ] شروع سرد، خواندن، آزمون و بازگشت بدون کرش و لگ غیرعادی است.
- [ ] یاسین صریحاً اجازهٔ حلقهٔ بعد را داد.

## حلقهٔ یک ـ دو تا سه نفر (کانال stable، ارتقای همان APK)

- [ ] مانیفست stable همان apk_sha256 و version_code حلقهٔ صفر را دارد؛
      فقط کانال و تاریخ و یادداشت عوض شده و دوباره امضا شده است.
- [ ] لینک ثابت صفحهٔ نصب برای ۲ تا ۳ نفر فرستاده شد؛ لینک تازه‌ای ساخته نشد.
- [ ] مدل گوشی و نسخهٔ اندروید هر نفر ثبت شد (فقط arm64 پشتیبانی می‌شود).
- [ ] نصب اول و اجازهٔ «نصب از مرورگر» بدون کمک مستقیم انجام شد.
- [ ] آپدیت درون‌برنامه‌ای دست‌کم روی یک گوشی این حلقه دیده شد.
- [ ] بازخورد اصطکاک نصب جمع و اصلاح لازم انجام شد.
- [ ] یاسین صریحاً اجازهٔ حلقهٔ بعد را داد.

## حلقهٔ دو ـ هر ده نفر

- [ ] همان لینک ثابت برای بقیه فرستاده شد؛ سقف ده نفر نرم و اجتماعی است
      و لینک عمومی سقف فنی نمی‌سازد.
- [ ] صفحهٔ نصب نسخه و تاریخ و حجم و چک‌سام و QR همین نسخه را نشان می‌دهد.
- [ ] مانیفست stable زنده با کلید عمومی راستی‌آزمایی شد.
- [ ] نسخه‌های قدیمی در ریلیزها ماندند و حذف نشدند.
- [ ] گزارش انتشار با عدد و مدرک ثبت شد.

by yasin fazel
"""


def rollback_fa(args) -> str:
    corrective = args.version_code + 1
    return f"""# برنامهٔ برگشت روان‌گراف {args.version_name} (کد {args.version_code})

قانون اندروید: نصب versionCode کوچک‌تر روی بزرگ‌تر رد می‌شود؛ برگشت
هرگز «نصب نسخهٔ قبلی» نیست.

## برگشت APK

1. انتشار به حلقه‌های بعد همان لحظه متوقف می‌شود؛ مانیفست stable به
   نسخهٔ خراب اشاره نمی‌کند اگر هنوز ارتقا نیافته است.
2. کد شناخته‌شدهٔ سالم قبلی با version_code تازهٔ دست‌کم {corrective}
   و نام نسخهٔ اصلاحی (مثلاً {args.version_name}.1) ساخته و امضا می‌شود.
3. همان دروازه‌های مانور خشک روی بیلد اصلاحی سبز می‌شوند؛ مقابلهٔ
   ۱۶٬۷۰۰ فیلد و سالم‌ماندن دادهٔ کاربر دوباره اثبات می‌شود.
4. بیلد اصلاحی اول کانال internal یاسین، بعد همان حلقه‌ای که نسخهٔ
   خراب را گرفته است؛ یادداشت فارسی صادقانه علت اصلاح را می‌گوید.
5. نسخهٔ خراب از ریلیزها حذف نمی‌شود؛ فقط مانیفست‌ها به آن اشاره
   نمی‌کنند تا سابقه و امکان بررسی بماند.

## برگشت محتوا

دادهٔ سالم قبلی با content_version تازه و بزرگ‌تر از نسخهٔ خراب دوباره
منتشر می‌شود؛ اپ هرگز محتوای قدیمی‌تر را روی جدیدتر اعمال نمی‌کند.
بستهٔ محتوای خراب هم حذف نمی‌شود، فقط از مانیفست محتوا کنار می‌رود.

## معیار فعال‌سازی

کرش شروع، خرابی یا گم‌شدن دادهٔ کاربر، نصب ناموفق روی گوشی حلقه، یا
خطای مقابلهٔ داده. تصمیم فعال‌سازی با یاسین است؛ تا آن تصمیم هیچ
ارتقای حلقه‌ای انجام نمی‌شود.

by yasin fazel
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--min-supported-code", type=int, default=0)
    parser.add_argument("--mandatory", action="store_true")
    parser.add_argument("--notes-fa", action="append", default=[])
    parser.add_argument("--published-at", required=True)
    parser.add_argument("--repo", default="syfazel/ravangraph-releases")
    parser.add_argument("--releases-dir", required=True,
                        help="read-only checkout: current channel manifests "
                             "and index.html are only read")
    parser.add_argument("--private-key",
                        help="existing manifest-signing key path; read-only")
    parser.add_argument("--public-key",
                        help="default: <releases-dir>/manifest-signing-"
                             "public-key.json")
    parser.add_argument("--test-key", action="store_true",
                        help="rehearse with a throwaway key in --out-dir")
    parser.add_argument("--content-package",
                        help="optional signed content package to gate")
    parser.add_argument("--app-version-code", type=int,
                        help="app code for content compatibility gate")
    parser.add_argument("--max-apk-bytes", type=int,
                        default=DEFAULT_MAX_APK_BYTES)
    parser.add_argument("--channels", default="internal,stable",
                        help="comma list subset of internal,stable "
                             "(default both; internal-only rehearsal "
                             "must not touch the stable manifest)")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    if bool(args.private_key) == bool(args.test_key):
        parser.error("exactly one of --private-key or --test-key is required")

    channels = tuple(c.strip() for c in args.channels.split(",") if c.strip())
    if not channels or any(c not in mm.CHANNELS for c in channels):
        parser.error("--channels must be a comma list subset of internal,stable")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    releases = Path(args.releases_dir)
    failures = []

    def gate(ok: bool, label: str, detail: str = ""):
        print(f"{'gate OK  ' if ok else 'gate FAIL'}: {label}"
              + (f" — {detail}" if detail else ""))
        if not ok:
            failures.append(label)
        return ok

    # Gate 1: APK exists, capped, hashed from the file itself.
    apk = Path(args.apk)
    if not apk.is_file():
        print(f"gate FAIL: APK not found: {apk}", file=sys.stderr)
        return 1
    size = apk.stat().st_size
    digest = mm.sha256_file(apk)
    gate(size <= args.max_apk_bytes, "1 APK size cap",
         f"{size} bytes, sha256 {digest}")

    # Gate 2: APK identity.
    badging = aapt2_badging(apk)
    if badging is None:
        print("gate SKIP: 2 APK identity — aapt2 not available, "
              "identity unchecked (not a pass)")
    else:
        gate(badging["package"] == PACKAGE
             and badging["version_code"] == args.version_code
             and badging["version_name"] == args.version_name,
             "2 APK identity", str(badging))

    # Gate 3: forward-only version, notes, timestamp.
    current = {}
    for channel in mm.CHANNELS:
        path = releases / f"update-{channel}.json"
        current[channel] = (json.loads(path.read_text(encoding="utf-8"))
                            if path.is_file() else {"version_code": 0})
    for channel in channels:
        gate(args.version_code > int(current[channel].get("version_code", 0)),
             f"3 version forward on {channel}",
             f"{current[channel].get('version_code', 0)} -> {args.version_code}")
    gate(args.version_code >= args.min_supported_code,
         "3 version >= min_supported_code")
    gate(bool(args.notes_fa) and all(n.strip() for n in args.notes_fa),
         "3 notes_fa non-empty")
    try:
        parsed = datetime.fromisoformat(args.published_at)
        gate(parsed.tzinfo is not None, "3 published_at has timezone",
             args.published_at)
    except ValueError:
        gate(False, "3 published_at parses", args.published_at)

    # Signing key: existing key read-only, or labelled throwaway test key.
    if args.test_key:
        private_path = out_dir / "TEST-ONLY-manifest-private-key.hex"
        public_path = out_dir / "TEST-ONLY-manifest-public-key.json"
        if private_path.exists():
            seed = mm.read_seed(private_path)
        else:
            rc = mm.cmd_keygen(argparse.Namespace(
                private_key=str(private_path), public_key=str(public_path),
                force=False))
            if rc != 0:
                return 1
            seed = mm.read_seed(private_path)
        public = mm.ed25519_public_key(seed)
        print("signing: TEST-ONLY throwaway key — rehearsal manifests "
              "must never be published")
    else:
        seed = mm.read_seed(Path(args.private_key))  # never printed/copied
        public = mm.read_public(Path(
            args.public_key
            or releases / "manifest-signing-public-key.json"))
        gate(mm.key_id(mm.ed25519_public_key(seed)) == mm.key_id(public),
             "4 signing key matches public key", f"key_id {mm.key_id(public)}")

    # Gate 4: build + verify both channel manifests; promotion identity.
    manifests = {}
    for channel in channels:
        notes = list(args.notes_fa)
        if channel == "internal":
            notes = ["حلقهٔ داخلی: اول فقط یاسین."] + notes
        manifests[channel] = build_manifest(channel, args, size, digest,
                                            seed, notes)
        problems = mm.verify_manifest(manifests[channel], public)
        gate(not problems, f"4 {channel} manifest verifies",
             "; ".join(problems))
        gate(manifests[channel]["apk_sha256"] == digest
             and manifests[channel]["apk_size"] == size,
             f"4 {channel} manifest matches APK bytes")
    if len(channels) == 2:
        shared = ("version_code", "version_name", "apk_size", "apk_sha256",
                  "apk_urls", "min_supported_code")
        gate(all(manifests["internal"][f] == manifests["stable"][f]
                 for f in shared),
             "4 promotion identity internal==stable on APK fields")
    else:
        print(f"gate SKIP: 4 promotion identity — single channel {channels}")

    # Gate 5: optional content package.
    if args.content_package:
        blob = Path(args.content_package).read_bytes()
        manifest, problems = cp.verify_package(
            blob, public, app_version_code=args.app_version_code)
        gate(not problems, "5 content package verifies",
             "; ".join(problems) or
             f"content_version {manifest['content_version']}")
    else:
        print("gate SKIP: 5 content package — none supplied")

    # Gate 6: install-page honesty while nothing is released.
    index = releases / "index.html"
    if index.is_file():
        html = index.read_text(encoding="utf-8")
        no_release = all(current[c].get("status") == "no_release"
                         for c in mm.CHANNELS)
        if no_release:
            gate("disabled" in html and ".apk" not in html,
                 "6 install page honest while no_release",
                 "download disabled, no .apk link")
            gate("در حال ساخت" in html,
                 "6 install page states under construction")
        else:
            gate(".apk" in html or "releases/download" in html,
                 "6 install page links the released APK")
    else:
        gate(False, "6 install page exists", str(index))

    if failures:
        print(f"\nDRY-RUN FAILED: {len(failures)} gate(s) red: {failures}",
              file=sys.stderr)
        print("nothing uploaded (this tool cannot upload).")
        return 1

    for channel in channels:
        mm.write_json(out_dir / f"update-{channel}.json", manifests[channel])
    (out_dir / "RELEASE-CHECKLIST-FA.md").write_text(
        checklist_fa(args, digest, size), encoding="utf-8")
    (out_dir / "ROLLBACK-PLAN-FA.md").write_text(
        rollback_fa(args), encoding="utf-8")
    print(f"\nDRY-RUN OK: all gates green, nothing uploaded.")
    print(f"rehearsal manifests + checklist + rollback plan in {out_dir}")
    print("real publish stays with publish_release.py on the main line, "
          "ring by ring, after Yasin's tick.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
