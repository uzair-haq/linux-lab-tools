#!/usr/bin/env python3
"""
fuzz_brute.py -- Lab-only fuzzer + brute forcer (MAX aggressive by default)
===========================================================================
Linux only. Python 3, CLI only. Stdlib + requests if available
(urllib fallback -- no pip installs, ever).

Three modes (pick one with --mode):
  dirs   -- GET common paths (/admin, /login, /backup ...) and report the
            interesting ones: 200 / 301 / 302 / 403. 404 is boring.
  params -- GET the base URL with common query strings (?id=1, ?debug=1
            ...) and report which ones CHANGE the response.
  login  -- POST username/password combos to a lab login endpoint and
            report any that log in. Small built-in lists only -- NEVER
            a large external wordlist.

Modes
-----
  MAX  (default -- no flag needed): everything, threaded, delay 0.
  --safe : dirs = first 10 paths, 1 thread; params = first 5;
           login = 5 combos only, 0.5 s delay between tries.
  --dry-run : print what WOULD be done, check the scope, send NOTHING.

HARD SCOPE LOCK -- LAB ONLY
----------------------------
The target MUST be localhost / 127.x.x.x / 172.20.0.0/16, or a host
listed in scope.txt. Anything else prints "OUT OF SCOPE -- LAB ONLY"
and the tool exits 1 BEFORE any request is sent. Never point this
at a real website.

Engine (dirs mode)
------------------
Pure Python is the default engine (no extra tools needed). If ffuf or
gobuster is installed AND you ask for it with --engine ffuf/gobuster,
that tool is used instead via subprocess; the report always says which
engine was used.

Usage
-----
  python3 fuzz_brute.py --url http://localhost:5000 --mode dirs
  python3 fuzz_brute.py --url http://localhost:5000 --mode params --safe
  python3 fuzz_brute.py --url http://localhost:5000/login --mode login
  python3 fuzz_brute.py --url http://localhost:5000 --mode dirs --dry-run
  python3 fuzz_brute.py --url http://localhost:5000 --mode login --delay 0.5

Wordlists are read from ../../payloads/dirs.txt and
../../payloads/lab_passwords.txt when those files exist; otherwise
small built-in lists are used (30 dirs, 10 passwords).
Every run saves report.md + findings.json into evidence_dir("fuzz-brute").
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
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
# Built-in lists (used only when the payload files are missing).
# Small on purpose -- NEVER use a large external wordlist with this tool.
# ---------------------------------------------------------------------------
BUILTIN_DIRS = [
    "admin", "login", "dashboard", "uploads", "backup", "config",
    ".git", "robots.txt", "api", "api/v1", "test", "dev",
    "debug", "phpinfo.php", ".env", "wp-admin", "images", "static",
    "css", "js", "backup.zip", "db.sql", "admin.php", "login.php",
    "register", "forgot-password", "server-status", ".well-known",
    "console", "manage",
]

BUILTIN_PARAMS = [
    "id=1", "page=1", "debug=1", "admin=1", "q=LAB",
    "search=LAB", "user=1", "file=proof.txt", "redirect=/admin",
    "test=1", "lang=en", "sort=id", "view=admin", "action=edit",
    "token=LAB",
]

BUILTIN_USERNAMES = ["admin", "test", "lab"]
BUILTIN_PASSWORDS = [
    "password", "password123", "admin", "admin123", "lab123",
    "test123", "letmein", "123456", "changeme", "qwerty",
]

INTERESTING_STATUS = (200, 301, 302, 403)  # dirs mode: worth reporting
LOGIN_SUCCESS_WORDS = ("welcome", "dashboard", "logout", "log out", "success")
LOGIN_FAIL_WORDS = ("invalid", "incorrect", "failed", "wrong password",
                    "try again", "not found")

DIRS_FILE = REPO_ROOT / "payloads" / "dirs.txt"
PASSWORDS_FILE = REPO_ROOT / "payloads" / "lab_passwords.txt"


def load_lines(path, builtin):
    """Read a payload file (one entry per line, # = comment), else built-ins."""
    if path.is_file():
        items = [line.strip() for line in
                 path.read_text(encoding="utf-8", errors="ignore").splitlines()
                 if line.strip() and not line.strip().startswith("#")]
        if items:
            return items, str(path)
    return list(builtin), "built-in list"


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
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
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


def http_post_form(url, data, timeout=10):
    """POST a login form (application/x-www-form-urlencoded)."""
    if requests is not None:
        resp = requests.post(url, data=data, timeout=timeout, allow_redirects=False)
        return resp.status_code, resp.text, dict(resp.headers)
    import urllib.parse
    import urllib.request
    import urllib.error
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="ignore"), dict(exc.headers)
    except Exception as exc:
        return 0, f"ERROR: {exc}", {}


# ---------------------------------------------------------------------------
# Mode: dirs (pure Python engine)
# ---------------------------------------------------------------------------
def dirs_one(base_url, path, timeout):
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    scope_check(url, None)  # every derived URL is re-checked before use
    status, body, headers = http_get(url, timeout)
    return {
        "path": "/" + path.lstrip("/"),
        "url": url,
        "status": status,
        "length": len(body),
        "interesting": status in INTERESTING_STATUS,
        "location": headers.get("Location", ""),
    }


def dirs_python(base_url, paths, threads, timeout, progress=None):
    if threads > 1 and len(paths) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(dirs_one, base_url, p, timeout): i
                       for i, p in enumerate(paths)}
            results = [None] * len(paths)
            done = 0
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                done += 1
                if progress is not None:
                    progress(done)
            return results
    results = []
    for i, p in enumerate(paths):
        results.append(dirs_one(base_url, p, timeout))
        if progress is not None:
            progress(i + 1)
    return results


def dirs_external(base_url, paths, engine, timeout):
    """ffuf / gobuster via subprocess -- ONLY if that tool is installed.

    Writes the paths to a temp wordlist, runs the tool, parses its
    output back into the same result shape as the Python engine.
    Returns None if the tool is missing or the run fails, so the
    caller can fall back to pure Python.
    """
    binary = shutil.which(engine)
    if not binary:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
        tmp.write("\n".join(paths) + "\n")
        wordlist = tmp.name
    try:
        if engine == "ffuf":
            out_file = wordlist + ".json"
            cmd = [binary, "-u", base_url.rstrip("/") + "/FUZZ", "-w", wordlist,
                   "-mc", "200,301,302,403", "-o", out_file, "-of", "json",
                   "-t", "20", "-timeout", str(timeout)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * 10 + 60)
            data = json.loads(Path(out_file).read_text(encoding="utf-8"))
            results = []
            for item in data.get("results", []):
                results.append({
                    "path": "/" + str(item.get("input", {}).get("FUZZ", "")),
                    "url": item.get("url", ""),
                    "status": item.get("status", 0),
                    "length": item.get("length", 0),
                    "interesting": item.get("status", 0) in INTERESTING_STATUS,
                    "location": "",
                })
            return results
        # gobuster
        cmd = [binary, "dir", "-u", base_url, "-w", wordlist,
               "-s", "200,301,302,403", "-t", "20", "--timeout", f"{timeout}s",
               "-q", "--no-error"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * 10 + 60)
        results, seen = [], set()
        for line in proc.stdout.splitlines():
            # gobuster line: "/admin (Status: 301) [Size: 123]"
            match = __import__("re").match(r"(\S+)\s+\(Status:\s*(\d+)\)", line.strip())
            if match and match.group(1) not in seen:
                seen.add(match.group(1))
                results.append({
                    "path": match.group(1),
                    "url": urljoin(base_url.rstrip("/") + "/", match.group(1).lstrip("/")),
                    "status": int(match.group(2)),
                    "length": 0,
                    "interesting": int(match.group(2)) in INTERESTING_STATUS,
                    "location": "",
                })
        return results
    except Exception:  # noqa: BLE001 - any external-tool failure -> Python fallback
        return None
    finally:
        Path(wordlist).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Mode: params
# ---------------------------------------------------------------------------
def params_run(base_url, params, threads, timeout, progress=None):
    base_status, base_body, _ = http_get(base_url, timeout)
    base_len = len(base_body)

    def one(param):
        url = base_url + ("&" if "?" in base_url else "?") + param
        scope_check(url, None)
        status, body, _ = http_get(url, timeout)
        # "Changed" = different status, or length moved by >10%, or the
        # page now contains a tell-tale word it did not have before.
        changed = status != base_status or abs(len(body) - base_len) > max(50, base_len // 10)
        low = body.lower()
        if any(w in low for w in ("debug", "admin panel", "stack trace", "sql")) and status == 200:
            changed = True
        return {
            "param": param,
            "url": url,
            "status": status,
            "length": len(body),
            "baseline_status": base_status,
            "baseline_length": base_len,
            "changed": changed,
        }

    if threads > 1 and len(params) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(one, p): i for i, p in enumerate(params)}
            results = [None] * len(params)
            done = 0
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                done += 1
                if progress is not None:
                    progress(done)
    else:
        results = []
        for i, p in enumerate(params):
            results.append(one(p))
            if progress is not None:
                progress(i + 1)
    return base_status, base_len, results


# ---------------------------------------------------------------------------
# Mode: login
# ---------------------------------------------------------------------------
def login_one(url, username, password, timeout, delay):
    if delay:
        time.sleep(delay)
    status, body, headers = http_post_form(
        url, {"username": username, "password": password}, timeout)
    low = body.lower()
    # Success = it looks like a real login, not an error page.
    # A redirect to /dashboard (302 + Location) also counts.
    redirect_ok = status in (301, 302) and "dashboard" in headers.get("Location", "").lower()
    success = (status == 200 and any(w in low for w in LOGIN_SUCCESS_WORDS)
               and not any(w in low for w in LOGIN_FAIL_WORDS)) or redirect_ok
    return {
        "username": username,
        "password": password,
        "status": status,
        "success": success,
        "location": headers.get("Location", ""),
        "snippet": body[:200],
    }


def login_run(url, combos, threads, timeout, delay, progress=None):
    if threads > 1 and len(combos) > 1:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(login_one, url, c[0], c[1], timeout, delay): i
                       for i, c in enumerate(combos)}
            results = [None] * len(combos)
            done = 0
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                done += 1
                if progress is not None:
                    progress(done)
            return results
    results = []
    for i, (u, p) in enumerate(combos):
        results.append(login_one(url, u, p, timeout, delay))
        if progress is not None:
            progress(i + 1)
    return results


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------
def save_evidence(mode, target, threads, delay, engine, items, hits, extra,
                  dry_run, started):
    out_dir = evidence_dir("fuzz-brute")
    stamp = started.strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Fuzz / Brute — evidence report",
        "",
        f"- Target: `{target}`",
        f"- Started: {stamp}",
        f"- Mode: **{mode}**",
        f"- Threads: {threads}",
        f"- Delay between requests: {delay}s",
        f"- Engine: {engine}",
        f"- Dry run: {'yes — NO requests were sent' if dry_run else 'no'}",
        f"- Scope module: {'shared tools/common/scope.py' if _SCOPE_IMPORTED else 'inline fallback (scope.py not found)'}",
        "",
        "## Summary",
        "",
        f"- Tried: {len(items)}",
        f"- Hits: {len(hits)}",
        "",
    ]
    for key, value in extra.items():
        lines.append(f"- {key}: {value}")
    if extra:
        lines.append("")

    if hits:
        lines += ["## Hits (interesting results)", ""]
        for hit in hits:
            lines.append(f"- {hit}")
        lines.append("")
    else:
        lines += ["## Hits", "", "None.", ""]

    lines += ["## Every attempt", ""]
    if mode == "dirs":
        lines += ["| Path | HTTP | Size | Interesting? |",
                  "|------|------|------|--------------|"]
        for r in items:
            lines.append(f"| `{r['path']}` | {r['status']} | {r['length']} | "
                         f"{'YES' if r['interesting'] else 'no'} |")
    elif mode == "params":
        lines += ["| Param | HTTP | Size | Changed? |",
                  "|-------|------|------|----------|"]
        for r in items:
            lines.append(f"| `?{r['param']}` | {r['status']} | {r['length']} | "
                         f"{'YES' if r['changed'] else 'no'} |")
    else:
        lines += ["| Username | Password | HTTP | Success? |",
                  "|----------|----------|------|----------|"]
        for r in items:
            lines.append(f"| {r['username']} | {r['password']} | {r['status']} | "
                         f"{'YES' if r['success'] else 'no'} |")
    lines += [
        "",
        "## What to fix",
        "",
    ]
    if mode == "dirs":
        lines += [
            "- Interesting paths (200/301/302/403) should not be reachable by",
            "  anonymous visitors: require login, return 404 for hidden admin",
            "  pages, and remove backup / .env / .git files from the web root.",
            "- A 403 still confirms the path EXISTS -- prefer 404 for hidden paths.",
        ]
    elif mode == "params":
        lines += [
            "- Any parameter that changes the page (especially ?debug=1 or",
            "  ?admin=1) must be checked server-side: debug output and admin",
            "  views need authentication, and inputs need validation.",
        ]
    else:
        lines += [
            "- Any password that worked here is far too weak: require long,",
            "  unique passwords and multi-factor auth for admin accounts.",
            "- Add lockout / rate limiting after a few failed logins, and log",
            "  failed login attempts so brute force shows up in the DFIR logs.",
            "- Never tell the user whether the username or the password was wrong.",
        ]
    lines += [
        "",
        "## Scope note",
        "",
        "Lab targets only (localhost / 127.x.x.x / 172.20.0.0/16 or scope.txt).",
        "Small built-in lists only -- no large external wordlist was used.",
        "",
    ]

    report_path = out_dir / "report.md"
    findings_path = out_dir / "findings.json"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    findings = {
        "tool": "fuzz-brute",
        "target": target,
        "mode": mode,
        "threads": threads,
        "delay": delay,
        "engine": engine,
        "dry_run": dry_run,
        "started_utc": started.isoformat(),
        "tried": len(items),
        "hits": len(hits),
        "results": items,
        "extra": extra,
    }
    findings_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return report_path, findings_path


def main():
    parser = argparse.ArgumentParser(
        description="Lab-only fuzzer + brute forcer (MAX aggressive by default). "
                    "Modes: dirs (find hidden paths), params (find parameters "
                    "that change a page), login (try small credential lists). "
                    "Lab targets only.",
        epilog="Scope lock: localhost / 127.x.x.x / 172.20.0.0/16 or a host "
                 "in scope.txt only. Anything else exits 1 (OUT OF SCOPE). "
                 "Default threads: 100 in MAX (auto_threads() lowers this to 20 "
                 "on machines with < 8 GB RAM), 10 in safe. "
                 "Login mode with --delay 0 is aggressive on purpose (lab only) "
                 "and may trigger lockouts -- that is itself a finding.",
    )
    parser.add_argument("--url", required=True,
                        help="Base URL for dirs/params, login endpoint for login mode, "
                             "e.g. http://localhost:5000 or http://localhost:5000/login")
    parser.add_argument("--mode", choices=["dirs", "params", "login"], default="dirs",
                        help="What to fuzz (default: dirs).")
    parser.add_argument("--max", action="store_true",
                        help="MAX aggressive mode (this is already the default).")
    parser.add_argument("--safe", action="store_true",
                        help="Gentle mode: fewer tries, 1 thread, 0.5s delay for login.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print what would be done and check scope. Send NO requests.")
    parser.add_argument("--threads", type=int, default=None,
                        help="Thread count. Default: 100 in MAX, 10 in safe "
                             "(auto_threads() may lower MAX to 20 on <8 GB RAM).")
    parser.add_argument("--delay", type=float, default=None,
                        help="Seconds between requests. Default: 0 in MAX, 0.5 in safe "
                             "(login mode).")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Seconds to wait per request (default 10).")
    parser.add_argument("--engine", choices=["python", "ffuf", "gobuster"],
                        default="python",
                        help="dirs mode engine (default: python). ffuf/gobuster are "
                             "used ONLY if installed; otherwise pure Python.")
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
    fx.banner("LAB-FUZZ-BRUTE", "dirs / params / login  //  lab only")

    if args.threads is not None:
        threads = args.threads
    elif mode == "safe":
        threads = 1  # safe mode is always single-threaded
    else:
        suggested = auto_threads()
        threads = suggested if isinstance(suggested, int) and suggested > 0 else 100
        if threads > 100:
            threads = 100

    if args.delay is not None:
        delay = args.delay
    elif mode == "safe":
        delay = 0.5
    else:
        delay = 0

    if args.mode == "login" and delay == 0:
        print("[fuzz-brute] WARNING: login mode with --delay 0 is MAX aggressive: "
              "fast login attempts can trigger account lockout. Lab only -- "
              "that lockout (or lack of it) is itself a finding. "
              "Use --delay 0.5 to slow down.", file=sys.stderr)

    started = datetime.now(timezone.utc)

    # ---- Build the try-list for this mode ----
    if args.mode == "dirs":
        items, source = load_lines(DIRS_FILE, BUILTIN_DIRS)
        if mode == "safe":
            items = items[:10]
        plan = [f"GET {urljoin(args.url.rstrip('/') + '/', p.lstrip('/'))}" for p in items]
        engine = "python"
    elif args.mode == "params":
        items, source = load_lines(REPO_ROOT / "payloads" / "params.txt", BUILTIN_PARAMS)
        if mode == "safe":
            items = items[:5]
        plan = [f"GET {args.url}?{p}" for p in items]
        engine = "python"
    else:  # login
        passwords, source = load_lines(PASSWORDS_FILE, BUILTIN_PASSWORDS)
        combos = [(u, p) for u in BUILTIN_USERNAMES for p in passwords]
        if mode == "safe":
            combos = combos[:5]
            delay = 0.5
        items = combos
        plan = [f"POST {args.url} username={u} password={p}" for u, p in combos]
        engine = "python"

    print(f"[fuzz-brute] mode={args.mode} run={mode} threads={threads} "
          f"delay={delay}s target={args.url} tries={len(items)} source={source}")

    if args.dry_run:
        print("[fuzz-brute] DRY RUN -- no requests will be sent.")
        for line in plan[:15]:
            print(f"  would try: {line}")
        if len(plan) > 15:
            print(f"  ... and {len(plan) - 15} more")
        print(f"[fuzz-brute] DRY RUN -- {len(plan)} tries planned, 0 sent.")
        fake_items = []
        if args.mode == "dirs":
            fake_items = [{"path": "/" + p.lstrip("/"), "url": "",
                           "status": None, "length": 0, "interesting": False,
                           "location": ""} for p in items]
        elif args.mode == "params":
            fake_items = [{"param": p, "url": "", "status": None, "length": 0,
                           "baseline_status": None, "baseline_length": 0,
                           "changed": False} for p in items]
        else:
            fake_items = [{"username": u, "password": p, "status": None,
                           "success": False, "location": "", "snippet": ""}
                          for u, p in items]
        report, findings = save_evidence(
            args.mode, args.url, threads, delay, "python (dry run)",
            fake_items, [], {"planned": len(plan), "source": source},
            dry_run=True, started=started)
        print(f"[fuzz-brute] report: {report}")
        print(f"[fuzz-brute] findings: {findings}")
        return 0

    # ---- Run for real ----
    bar = fx.ProgressBar(total=len(items), label="fuzz")
    if args.mode == "dirs":
        engine = "python"
        results = None
        if args.engine in ("ffuf", "gobuster"):
            results = dirs_external(args.url, items, args.engine, args.timeout)
            if results is not None:
                engine = args.engine
                bar.update(len(items))
                bar.finish()
            else:
                print(f"[fuzz-brute] {args.engine} not installed or failed -- "
                      "falling back to pure Python.", file=sys.stderr)
        if results is None:
            results = dirs_python(args.url, items, threads, args.timeout,
                                  progress=bar.update)
            bar.finish()
        hits = [r for r in results if r["interesting"]]
        for r in results:
            if r["interesting"]:
                fx.hit(f"  HIT  {r['path']:<20} HTTP {r['status']} ({r['length']} bytes)")
        print(fx.paint(f"[fuzz-brute] done: {len(results)} paths, {len(hits)} interesting "
                       f"(200/301/302/403).",
                       "yellow" if len(hits) > 0 else "green"))
        report, findings = save_evidence(
            "dirs", args.url, threads, delay, engine, results,
            [f"{r['path']} -> HTTP {r['status']}" for r in hits],
            {"engine": engine, "source": source}, dry_run=False, started=started)

    elif args.mode == "params":
        base_status, base_len, results = params_run(args.url, items, threads, args.timeout,
                                                    progress=bar.update)
        bar.finish()
        hits = [r for r in results if r["changed"]]
        for r in results:
            if r["changed"]:
                fx.warn(f"  CHANGED  ?{r['param']:<18} HTTP {r['status']} "
                        f"({r['length']} bytes vs baseline {base_len})")
        print(fx.paint(f"[fuzz-brute] done: {len(results)} params, {len(hits)} changed "
                       f"the response (baseline HTTP {base_status}, {base_len} bytes).",
                       "yellow" if len(hits) > 0 else "green"))
        report, findings = save_evidence(
            "params", args.url, threads, delay, "python", results,
            [f"?{r['param']} -> HTTP {r['status']}, {r['length']} bytes" for r in hits],
            {"baseline_status": base_status, "baseline_length": base_len,
             "source": source}, dry_run=False, started=started)

    else:  # login
        results = login_run(args.url, items, threads, args.timeout, delay,
                            progress=bar.update)
        bar.finish()
        hits = [r for r in results if r["success"]]
        for r in hits:
            fx.hit(f"  HIT  login success: {r['username']} / {r['password']} "
                   f"(HTTP {r['status']})")
        print(fx.paint(f"[fuzz-brute] done: {len(results)} combos, {len(hits)} logins worked.",
                       "red" if len(hits) > 0 else "green"))
        if hits:
            print("[fuzz-brute] Weak credentials found -- see the report for the fix.")
        report, findings = save_evidence(
            "login", args.url, threads, delay, "python", results,
            [f"{r['username']} / {r['password']} (HTTP {r['status']})" for r in hits],
            {"usernames": BUILTIN_USERNAMES, "password_source": source},
            dry_run=False, started=started)

    print(f"[fuzz-brute] report: {report}")
    print(f"[fuzz-brute] findings: {findings}")
    if args.mode == "login" and len(hits) > 0:
        fx.hit_flash(f"{len(hits)} login(s) worked -- see the report")
        print(fx.paint("[fuzz-brute] VERDICT: VULNERABLE", "red"))
    elif len(hits) > 0:
        print(fx.paint("[fuzz-brute] VERDICT: INTERESTING PATHS FOUND", "yellow"))
    else:
        print(fx.paint("[fuzz-brute] VERDICT: NO VULN FOUND IN LAB", "green"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
