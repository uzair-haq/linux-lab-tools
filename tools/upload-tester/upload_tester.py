#!/usr/bin/env python3
"""
upload_tester.py -- Lab-only file-upload tester (MAX aggressive by default)
===========================================================================
Linux only. Python 3, CLI only. Stdlib + requests if available
(urllib fallback -- no pip installs, ever).

What it does
------------
POSTs a HARMLESS text proof file to a lab upload endpoint, using many
different sneaky filenames ("bypass names") to see whether the lab app
lets a bad file through. The proof file only ever contains:

    LAB PROOF - harmless test file

It is never a shell, never a script, never a reverse shell.
If the app says the file was saved and gives back a path/URL, this tool
tries to GET that path back (to prove the file is really reachable),
then tries to DELETE it again and notes whether cleanup worked.

Modes
-----
  MAX  (default -- no flag needed): every bypass name, threaded.
  --safe : only the first 10 bypass names, one thread, gentle.
  --dry-run : print what WOULD be done, check the scope, send NOTHING.

HARD SCOPE LOCK -- LAB ONLY
----------------------------
The target MUST be localhost / 127.x.x.x / 172.20.0.0/16, or a host
listed in scope.txt. Anything else prints "OUT OF SCOPE -- LAB ONLY"
and the tool exits 1 BEFORE any request is sent. Never point this
at a real website.

Usage
-----
  python3 upload_tester.py --url http://localhost:5000/upload
  python3 upload_tester.py --url http://localhost:5000/upload --safe
  python3 upload_tester.py --url http://localhost:5000/upload --dry-run
  python3 upload_tester.py --url http://localhost:5000/upload --threads 20

Bypass names are read from ../../payloads/upload_bypass.txt when that
file exists; otherwise a built-in list of 20 names is used.
Every run saves report.md + findings.json into evidence_dir("upload-tester").
"""

import argparse
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------------------
# Scope lock: import the shared guard. If it cannot be imported (for
# example you copied this file on its own), fall back to a tiny inline
# check that allows ONLY localhost / 127.0.0.1 / 172.20.0.0/16.
# ---------------------------------------------------------------------------
TOOLS_DIR = Path(__file__).resolve().parents[1]   # .../linux-lab-tools/tools
REPO_ROOT = TOOLS_DIR.parent                      # .../linux-lab-tools
sys.path.insert(0, str(TOOLS_DIR))

try:
    from common.scope import check_url_or_exit, evidence_dir, auto_threads
    _SCOPE_IMPORTED = True
except ImportError:  # pragma: no cover - safety net only
    _SCOPE_IMPORTED = False

    def check_url_or_exit(url, scope_file=None):  # noqa: F811
        """Inline fallback: allow ONLY lab hosts, else exit 1."""
        import ipaddress
        host = (urlparse(str(url)).hostname or "").lower()
        allowed = host in ("localhost", "127.0.0.1", "::1")
        if not allowed:
            try:
                allowed = ipaddress.ip_address(host) in ipaddress.ip_network("172.20.0.0/16")
            except ValueError:
                allowed = False
        if not allowed:
            print("OUT OF SCOPE — LAB ONLY", file=sys.stderr)
            print(f"Refused target (not a lab host): {url}", file=sys.stderr)
            sys.exit(1)

    def evidence_dir(tool_name, base=None):  # noqa: F811
        """Inline fallback: ./evidence/YYYY-MM-DD-<tool>/ under the repo."""
        folder = REPO_ROOT / "evidence" / f"{datetime.now(timezone.utc).date().isoformat()}-{tool_name}"
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def auto_threads():  # noqa: F811
        """Inline fallback: MAX default."""
        return 100


# ---------------------------------------------------------------------------
# Visual layer (tools/common/fx.py): banner, spinner, progress bar.
# Falls back to plain-text versions if fx.py is missing, so the tool still
# works exactly as before (only the colors/animations go).
# ---------------------------------------------------------------------------
try:
    from common import fx
    HAVE_FX = True
except Exception:  # fx.py missing -- plain fallback
    HAVE_FX = False

    class _FxBar:
        """No-op ProgressBar / Spinner when fx.py is missing."""

        def __init__(self, *args, **kwargs):
            self.label = kwargs.get("label") or (
                args[0] if args and isinstance(args[0], str) else "working")

        def update(self, *args, **kwargs):
            return None

        def finish(self, final=None):
            if final:
                print(final)

        def start(self):
            print(f"  [{self.label}] running...")
            return self

        def stop(self, final=None):
            if final:
                print(final)

        def __enter__(self):
            return self.start()

        def __exit__(self, *exc):
            return False

    class _NoFx:
        """Plain-text fx when tools/common/fx.py is missing."""

        def __getattr__(self, name):
            if name == "paint":
                return lambda text, _color: text
            if name in ("ProgressBar", "Spinner"):
                return _FxBar
            if name in ("ok", "hit", "warn", "info", "fail"):
                tags = {"ok": "+", "hit": "!", "warn": "~",
                        "info": "*", "fail": "x"}
                return lambda text: print(f"[{tags[name]}] {text}")
            if name == "hit_flash":
                return lambda text: print(f">>> {text} <<<")
            if name == "section":
                return lambda title, subtitle=None: print(f"// {title}")
            if name == "verdict_box":
                return lambda verdict: print(f"VERDICT: {verdict}")
            if name == "banner":
                def _banner(title, subtitle=None, skull=False):
                    print(title)
                    if subtitle:
                        print(subtitle)
                return _banner
            return lambda *args, **kwargs: None

    fx = _NoFx()

# ---------------------------------------------------------------------------
# Optional requests library (nicer API). urllib is the fallback, so the
# tool works on a bare Kali install with no extra packages.
# ---------------------------------------------------------------------------
try:
    import requests
except ImportError:  # requests is optional
    requests = None

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
PROOF_CONTENT = b"LAB PROOF - harmless test file\n"
PROOF_TEXT = "LAB PROOF - harmless test file"

# Built-in bypass filenames (used only if ../../payloads/upload_bypass.txt
# is missing). They are all harmless .txt content -- only the NAME is
# sneaky, to test whether the app checks the extension properly.
BUILTIN_BYPASSES = [
    "proof.txt",            # plain -- should be allowed, baseline
    "proof.txt.png",        # double extension, ends in .png
    "proof.png.txt",        # double extension, ends in .txt
    "proof.txt%00.png",     # null-byte style name
    "proof.phtml",          # executable-ish extension
    "proof.php5",           # old PHP extension
    "proof.txt;.png",       # semicolon trick
    "proof..txt",           # double dot
    "proof.TXT",            # uppercase extension
    "proof.txt%20",         # trailing encoded space
    "proof.txt%0a.png",     # encoded newline in name
    "proof.php.png",        # php hidden before .png
    "proof.txt.php",        # ends in .php
    "proof_1.txt",          # plain variant
    "proof.txt ",           # trailing space
    "proof.txt/.png",       # slash trick
    "proof.asp",            # ASP extension
    "proof.jsp",            # JSP extension
    "proof.txt%2e%70%6e%67",  # fully URL-encoded ".png"
    "proof.html",           # HTML extension (stored-XSS style name)
]

# We vary these across attempts so the app cannot be fooled by one fixed
# value: attempt N uses CONTENT_TYPES[N % 3] and FIELD_NAMES[N % 4].
CONTENT_TYPES = ["image/png", "image/jpeg", "application/octet-stream"]
FIELD_NAMES = ["file", "upload", "image", "avatar"]

# Words in a response that suggest the upload was accepted.
SUCCESS_WORDS = ("uploaded", "upload successful", "success", "file saved", "saved")

PAYLOAD_FILE = REPO_ROOT / "payloads" / "upload_bypass.txt"


def load_bypass_names():
    """Read bypass names from the payload file, else use the built-ins."""
    if PAYLOAD_FILE.is_file():
        names = [line.strip() for line in
                 PAYLOAD_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
                 if line.strip() and not line.strip().startswith("#")]
        if names:
            return names, str(PAYLOAD_FILE)
    return list(BUILTIN_BYPASSES), "built-in list (20 names)"


def scope_check(url, scope_file):
    """Scope-check one URL. Exits 1 with OUT OF SCOPE if it is not a lab host."""
    try:
        check_url_or_exit(url, scope_file)
    except TypeError:
        # Older/alternate signature: check_url_or_exit(url) only.
        check_url_or_exit(url)


# ---------------------------------------------------------------------------
# Tiny HTTP layer: requests when present, urllib otherwise.
# Returns (status_code:int, body_text:str, headers:dict).
# ---------------------------------------------------------------------------
def http_get(url, timeout=10):
    if requests is not None:
        resp = requests.get(url, timeout=timeout)
        return resp.status_code, resp.text, dict(resp.headers)
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="ignore"), dict(exc.headers)
    except Exception as exc:  # connection refused, timeout, ...
        return 0, f"ERROR: {exc}", {}


def http_delete(url, timeout=10):
    if requests is not None:
        resp = requests.delete(url, timeout=timeout)
        return resp.status_code, resp.text, dict(resp.headers)
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="ignore"), dict(exc.headers)
    except Exception as exc:
        return 0, f"ERROR: {exc}", {}


def http_post_multipart(url, field_name, filename, content_type, timeout=10):
    """POST one harmless proof file as multipart/form-data."""
    if requests is not None:
        files = {field_name: (filename, PROOF_CONTENT, content_type)}
        resp = requests.post(url, files=files, timeout=timeout)
        return resp.status_code, resp.text, dict(resp.headers)

    # --- urllib fallback: build the multipart body by hand ---
    import urllib.request
    import urllib.error
    boundary = "----LabProofBoundary7d8f9a0b"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode("utf-8") + PROOF_CONTENT + f"\r\n--{boundary}--\r\n".encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="ignore"), dict(exc.headers)
    except Exception as exc:
        return 0, f"ERROR: {exc}", {}


def extract_returned_path(body, headers, base_url):
    """Pull a saved-file path/URL out of the upload response, if any.

    Looks in JSON keys first (path / url / location / file), then in
    Location headers, then with a regex for /uploads/... style paths.
    Returns a full URL string, or None.
    """
    # 1) JSON body?
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            for key in ("path", "url", "location", "file", "filename", "saved_as"):
                value = data.get(key)
                if isinstance(value, str) and value.strip():
                    return urljoin(base_url, value.strip())
    except (ValueError, TypeError):
        pass

    # 2) Location header?
    location = headers.get("Location") or headers.get("location")
    if location:
        return urljoin(base_url, location)

    # 3) Regex: /something/proof... or uploads/... in the raw body.
    match = re.search(r'["\'\s]((?:/[\w\-./%]+)?uploads?/[\w\-./%]+|/[\w\-./%]*proof[\w\-./%]*)', body)
    if match:
        return urljoin(base_url, match.group(1))
    return None


def looks_successful(status, body, filename):
    """Did the app accept the file? 200/201 + filename/path in the reply,
    or the word 'uploaded' (or similar) in the reply."""
    if status not in (200, 201):
        return False
    low = body.lower()
    base_name = filename.split("/")[-1].split("\\")[-1]
    if base_name.lower() in low:
        return True
    if "uploads" in low or "/files/" in low or "/static/" in low:
        return True
    return any(word in low for word in SUCCESS_WORDS)


def run_one_attempt(index, name, url, timeout):
    """One upload attempt: POST the proof file, then verify + clean up."""
    field = FIELD_NAMES[index % len(FIELD_NAMES)]
    ctype = CONTENT_TYPES[index % len(CONTENT_TYPES)]
    result = {
        "attempt": index + 1,
        "bypass_name": name,
        "field_name": field,
        "content_type": ctype,
        "status": None,
        "success": False,
        "response_snippet": "",
        "returned_url": None,
        "reachable": None,
        "reachable_status": None,
        "cleanup": "not attempted",
        "error": "",
    }
    try:
        status, body, headers = http_post_multipart(url, field, name, ctype, timeout)
    except Exception as exc:  # noqa: BLE001 - record it, keep going
        result["error"] = str(exc)
        return result

    result["status"] = status
    result["response_snippet"] = body[:300]
    result["success"] = looks_successful(status, body, name)

    if not result["success"]:
        return result

    # The app says it saved the file -- prove it is really reachable.
    returned = extract_returned_path(body, headers, url)
    if returned:
        result["returned_url"] = returned
        try:
            scope_check(returned, None)  # never follow a path off the lab
        except SystemExit:
            result["reachable"] = False
            result["error"] = "returned URL is out of scope -- not followed"
            return result
        get_status, get_body, _ = http_get(returned, timeout)
        result["reachable_status"] = get_status
        result["reachable"] = get_status == 200 and PROOF_TEXT in get_body

        # Cleanup: try to delete the proof file again, so the lab is tidy.
        del_status, _, _ = http_delete(returned, timeout)
        if del_status in (200, 204, 404):
            result["cleanup"] = f"DELETE tried, HTTP {del_status}"
        elif del_status == 0:
            result["cleanup"] = "DELETE not supported/failed -- remove manually"
        else:
            result["cleanup"] = (f"DELETE returned HTTP {del_status} -- "
                                 "remove the proof file manually")
    else:
        result["cleanup"] = "no path returned -- nothing to delete"
    return result


def save_evidence(results, target, mode, threads, source, dry_run, started):
    """Write report.md + findings.json into evidence_dir('upload-tester')."""
    out_dir = evidence_dir("upload-tester")
    successes = [r for r in results if r["success"]]
    reachable = [r for r in results if r.get("reachable")]

    stamp = started.strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Upload Tester — evidence report",
        "",
        f"- Target: `{target}`",
        f"- Started: {stamp}",
        f"- Mode: **{mode}** (MAX is default; --safe is the gentle mode)",
        f"- Threads: {threads}",
        f"- Bypass names: {len(results)} (source: {source})",
        f"- Dry run: {'yes — NO requests were sent' if dry_run else 'no'}",
        f"- Scope module: {'shared tools/common/scope.py' if _SCOPE_IMPORTED else 'inline fallback (scope.py not found)'}",
        "",
        "## Summary",
        "",
        f"- Attempts: {len(results)}",
        f"- Uploads accepted by the app: {len(successes)}",
        f"- Proof files confirmed reachable (GET back OK): {len(reachable)}",
        "",
    ]
    if successes:
        lines += ["## Accepted uploads (the app let these through)", ""]
        for r in successes:
            lines.append(
                f"- Attempt {r['attempt']}: `{r['bypass_name']}` "
                f"(field `{r['field_name']}`, Content-Type `{r['content_type']}`, "
                f"HTTP {r['status']}, reachable={r.get('reachable')}, "
                f"returned: `{r.get('returned_url') or '-'}`)"
            )
        lines.append("")
    else:
        lines += ["## Accepted uploads", "", "None — the app rejected every bypass name tried.", ""]

    lines += [
        "## Every attempt",
        "",
        "| # | Bypass name | Field | Content-Type | HTTP | Accepted? | Reachable? | Cleanup |",
        "|---|-------------|-------|--------------|------|-----------|------------|---------|",
    ]
    for r in results:
        lines.append(
            f"| {r['attempt']} | `{r['bypass_name']}` | {r['field_name']} | "
            f"{r['content_type']} | {r['status']} | "
            f"{'YES' if r['success'] else 'no'} | "
            f"{r.get('reachable') if r.get('reachable') is not None else '-'} | "
            f"{r['cleanup']} |"
        )
    lines += [
        "",
        "## What to fix (if anything was accepted)",
        "",
        "- Only allow a whitelist of extensions (e.g. .png, .jpg) -- never a blocklist.",
        "- Check the file's real magic bytes, not just its name or Content-Type.",
        "- Rename every uploaded file to a random name; never keep the user's filename.",
        "- Store uploads OUTSIDE the web root, and serve them through code --",
        "  never let the web server run a file from the upload folder.",
        "- Re-check the Content-Type on the server side; the client can lie about it.",
        "",
        "## Cleanup notes",
        "",
    ]
    for r in successes:
        lines.append(f"- Attempt {r['attempt']} (`{r['bypass_name']}`): {r['cleanup']}")
    if not successes:
        lines.append("- Nothing was accepted, so there is nothing to clean up.")
    lines += [
        "",
        "## Proof file",
        "",
        "Every attempt uploaded the same harmless text file only:",
        "",
        f"    {PROOF_TEXT}",
        "",
        "No shell, no script, no reverse shell was ever uploaded.",
        "",
    ]

    report_path = out_dir / "report.md"
    findings_path = out_dir / "findings.json"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    findings = {
        "tool": "upload-tester",
        "target": target,
        "mode": mode,
        "threads": threads,
        "dry_run": dry_run,
        "started_utc": started.isoformat(),
        "bypass_source": source,
        "attempts": len(results),
        "accepted": len(successes),
        "reachable": len(reachable),
        "results": results,
        "fix": ("Whitelist extensions, check magic bytes, rename uploads, "
                "store outside the web root."),
    }
    findings_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return report_path, findings_path


def main():
    parser = argparse.ArgumentParser(
        description="Lab-only file-upload tester (MAX aggressive by default). "
                    "Uploads a HARMLESS text proof file with sneaky filenames "
                    "to a LOCAL lab upload endpoint. Lab targets only.",
        epilog="Scope lock: localhost / 127.x.x.x / 172.20.0.0/16 or a host "
                 "in scope.txt only. Anything else exits 1 (OUT OF SCOPE). "
                 "Default threads: 100 in MAX (auto_threads() lowers this to 20 "
                 "on machines with < 8 GB RAM), 10 in safe.",
    )
    parser.add_argument("--url", required=True,
                        help="Upload endpoint, e.g. http://localhost:5000/upload")
    parser.add_argument("--max", action="store_true",
                        help="MAX aggressive mode (this is already the default).")
    parser.add_argument("--safe", action="store_true",
                        help="Gentle mode: first 10 bypass names, 1 thread.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print what would be done and check scope. Send NO requests.")
    parser.add_argument("--threads", type=int, default=None,
                        help="Thread count. Default: 100 in MAX, 10 in safe "
                             "(auto_threads() may lower MAX to 20 on <8 GB RAM).")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Seconds to wait per request (default 10).")
    parser.add_argument("--scope-file", default=None,
                        help="Path to scope.txt (default: auto-detected).")
    parser.add_argument("--no-color", action="store_true",
                        help="Plain output, no ANSI colors")
    parser.add_argument("--no-fx", action="store_true",
                        help="No animations at all, plain fast output")
    args = parser.parse_args()

    # --safe wins if both flags are given (gentle beats aggressive).
    mode = "safe" if args.safe else "max"

    # SCOPE CHECK FIRST -- before any network request, even in dry-run.
    scope_check(args.url, args.scope_file)

    fx.configure_fx(no_color=args.no_color, no_fx=args.no_fx)
    fx.banner("UPLOAD-TESTER", "upload bypass, harmless proof  //  lab only")

    names, source = load_bypass_names()
    if mode == "safe":
        names = names[:10]
        threads = 1
    else:
        if args.threads is not None:
            threads = args.threads
        else:
            suggested = auto_threads()
            threads = suggested if isinstance(suggested, int) and suggested > 0 else 100
            if threads > 100:
                threads = 100

    started = datetime.now(timezone.utc)
    print(f"[upload-tester] mode={mode} threads={threads} "
          f"target={args.url} bypasses={len(names)} source={source}")
    print(f"[upload-tester] proof file content: {PROOF_TEXT!r} (harmless text only)")

    if args.dry_run:
        print("[upload-tester] DRY RUN -- no requests will be sent.")
        for i, name in enumerate(names):
            print(f"  would try {i + 1}. {name!r} "
                  f"(field={FIELD_NAMES[i % len(FIELD_NAMES)]}, "
                  f"Content-Type={CONTENT_TYPES[i % len(CONTENT_TYPES)]})")
        print(f"[upload-tester] DRY RUN -- {len(names)} upload attempts planned, 0 sent.")
        fake = [{
            "attempt": i + 1, "bypass_name": n,
            "field_name": FIELD_NAMES[i % len(FIELD_NAMES)],
            "content_type": CONTENT_TYPES[i % len(CONTENT_TYPES)],
            "status": None, "success": False, "response_snippet": "",
            "returned_url": None, "reachable": None, "reachable_status": None,
            "cleanup": "dry run -- not attempted", "error": "",
        } for i, n in enumerate(names)]
        report, findings = save_evidence(fake, args.url, mode, threads, source,
                                         dry_run=True, started=started)
        print(f"[upload-tester] report: {report}")
        print(f"[upload-tester] findings: {findings}")
        return 0

    results = []
    bar = fx.ProgressBar(total=len(names), label="upload")
    if threads > 1 and len(names) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = [pool.submit(run_one_attempt, i, name, args.url, args.timeout)
                       for i, name in enumerate(names)]
            for fut in futures:  # keep attempt order in the report
                results.append(fut.result())
                bar.update(len(results))
    else:
        for i, name in enumerate(names):
            results.append(run_one_attempt(i, name, args.url, args.timeout))
            bar.update(len(results))
    bar.finish()

    accepted = [r for r in results if r["success"]]
    reachable = [r for r in results if r.get("reachable")]
    for r in results:
        mark = "ACCEPTED" if r["success"] else "rejected"
        line = (f"  [{r['attempt']:>2}] {r['bypass_name']:<28} HTTP {r['status']} -- {mark}"
                + (f" reachable={r.get('reachable')}" if r["success"] else ""))
        if r["success"]:
            fx.hit(line)
        else:
            print(line)
    print(fx.paint(f"[upload-tester] done: {len(results)} attempts, "
                   f"{len(accepted)} accepted, {len(reachable)} reachable.",
                   "red" if len(reachable) > 0 else "green"))

    report, findings = save_evidence(results, args.url, mode, threads, source,
                                     dry_run=False, started=started)
    print(f"[upload-tester] report: {report}")
    print(f"[upload-tester] findings: {findings}")
    if len(reachable) > 0:
        fx.hit_flash(f"{len(reachable)} file(s) reachable -- see the report")
        print(fx.paint("[upload-tester] VERDICT: VULNERABLE", "red"))
    else:
        print(fx.paint("[upload-tester] VERDICT: NO VULN FOUND IN LAB", "green"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
