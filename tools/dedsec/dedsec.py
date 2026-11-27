#!/usr/bin/env python3
"""dedsec — ONE command for the whole lab attack loop. DedSec vibe, lab only.

Runs the sibling lab tools in order against YOUR OWN lab shop only:
  1. fuzz    — lab-fuzz-brute, dirs mode (find hidden paths)
  2. xss     — lab-xss-tester (reflected + stored XSS)
  3. sqli    — lab-sqli-tester (login + parameter SQL injection)
  4. upload  — upload-tester (file-upload bypass, harmless proof file)
  5. deface  — deface-watch --once (did the homepage change?)
  6. logs    — log-hunter (attack timeline + IOCs from your lab logs)
  7. shannon — shannon-runner, OPT-IN only with --with-shannon (needs a Groq key)

MAX is the DEFAULT (no flag needed). --safe is the optional gentle mode.
--dry-run prints the plan and writes a report skeleton — it runs NOTHING
and sends zero requests.

Linux only: Python 3 stdlib only, CLI only. Lab only — the scope lock runs
FIRST, before the banner, before any health check or tool call. If the
target is not a lab host, this exits 1 with "OUT OF SCOPE — LAB ONLY".

Each tool runs as a subprocess (same as lab-nuke does) — dedsec never
re-implements payloads or attack logic. Every module keeps its own
evidence folder, and dedsec also writes ONE unified report:
  evidence/YYYY-MM-DD-dedsec/DEDSEC-REPORT.md
  evidence/YYYY-MM-DD-dedsec/findings.json

Usage:
  python3 tools/dedsec/dedsec.py --url http://localhost:5000
  python3 tools/dedsec/dedsec.py --url http://localhost:5000 --safe
  python3 tools/dedsec/dedsec.py --url http://localhost:5000 --dry-run
  python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only xss,sqli
  python3 tools/dedsec/dedsec.py --url http://localhost:5000 --with-shannon
  python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-color

Exit codes: 0 = finished (see the report verdict), 1 = out of scope / bad
args / target down before step 1, 130 = stopped with Ctrl+C (a partial
report is still written).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Scope helpers — import the shared tools/common/scope.py if it exists.
# tools/ is the parent of this file's folder: tools/dedsec/dedsec.py
#   -> tools/ is Path(__file__).parent.parent
# If the import fails (scope.py not built yet), fall back to a small
# inline localhost-only check with the SAME function names, so this file
# still works and still refuses non-lab targets.
# ---------------------------------------------------------------------------
TOOLS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS_DIR))

try:
    from common.scope import check_url_or_exit, evidence_dir, auto_threads
except Exception:  # scope.py missing / broken — inline fallback, same API
    try:
        sys.path.insert(0, str(TOOLS_DIR / "common"))
        from scope import check_url_or_exit, evidence_dir, auto_threads  # type: ignore
    except Exception:
        import ipaddress

        def _fallback_host(url):
            u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url)
            u = u.split("@")[-1].split("/")[0].split(":")[0]
            return u.strip().lower()

        def _fallback_allowed(url, scope_file=None):
            host = _fallback_host(url)
            if host in ("localhost", "localhost.localdomain", "127.0.0.1"):
                return True
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network("172.20.0.0/16"):
                    return True
            except ValueError:
                pass
            candidates = [Path("scope.txt"), Path("scope.example.txt")]
            for f in candidates:
                try:
                    for line in f.read_text().splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        if _fallback_host(line) == host or url.startswith(line):
                            return True
                except OSError:
                    continue
            return False

        def check_url_or_exit(url, scope_file=None):
            """Fallback: refuse anything that is not a lab host. Exit 1."""
            if not _fallback_allowed(url, scope_file):
                print("OUT OF SCOPE — LAB ONLY", file=sys.stderr)
                print(f"Refusing dedsec against: {url}", file=sys.stderr)
                sys.exit(1)

        def evidence_dir(tool_name, base=None):
            """Fallback: ./evidence/YYYY-MM-DD-<tool>/ relative to cwd."""
            d = Path.cwd() / "evidence" / f"{datetime.now().date().isoformat()}-{tool_name}"
            d.mkdir(parents=True, exist_ok=True)
            return d

        def auto_threads():
            """Fallback: 100 threads (fits a 7.4 GB laptop)."""
            return 100


# ---------------------------------------------------------------------------
# Visual layer (tools/common/fx.py): gradient banner, matrix intro,
# typewriter, spinner, progress bar, hit flashes, verdict box.
# Falls back to plain-text versions if fx.py is missing, so dedsec still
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


# Default thread count comes from the shared helper when available.
try:
    DEFAULT_THREADS = int(auto_threads())
except Exception:
    DEFAULT_THREADS = 100

# Words that mean "this step found something" in a sibling tool's output.
HIT_WORDS = ("VULNERABLE", "FOUND", "HIT", "DEFACED")


# ---------------------------------------------------------------------------
# Visuals -- all in tools/common/fx.py now (gradient banner, matrix intro,
# typewriter tagline, spinner, hit flashes, verdict box). The old local
# Paint class, BANNER and section_header were replaced by fx. The scope
# lock still runs FIRST in main(), before any of this is printed.
# ---------------------------------------------------------------------------
BANNER_TAGLINE = "one command. full lab loop. nothing leaves localhost."


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def health_check(url, timeout=5):
    """True if the target answers with a non-5xx HTTP status.
    A plain GET — it is NOT an attack, just "are you still up?"."""
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False


def tail_lines(text, n=8):
    """Last n lines of some output, for the terminal and the report."""
    lines = (text or "").strip().splitlines()
    return "\n".join(lines[-n:])


def run_module(cmd, label):
    """Run one module and return (exit_code, output).

    On a real terminal with fx on: run the child on a pty and stream its
    output live, so the child's own banner / progress bar / colors render
    exactly as if you ran the tool directly (live progress passthrough).
    The returned output is cleaned (ANSI stripped, progress redraws
    collapsed) so parsers and report tails stay readable.
    Anything else (piped output, --no-fx, --no-color): capture the output
    with an fx.Spinner next to the module's real name.
    Falls back to capture mode if the pty path fails for any reason.
    """
    if fx.fx_enabled() and sys.stdout.isatty():
        try:
            return _run_pty(cmd, label)
        except Exception:
            pass  # fall through to capture mode
    return _run_capture(cmd, label)


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Z]")


def _clean_terminal_output(text):
    """Strip ANSI codes and collapse \\r progress redraws (keep the last
    segment of each line) so the parsed output and report tails stay
    readable. The LIVE display is unaffected -- it already streamed raw.

    NOTE: a pty turns every newline into \\r\\n (ONLCR), so normalize
    those FIRST -- otherwise every line would collapse to empty.
    """
    text = _ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n")
    lines = []
    for line in text.split("\n"):
        if "\r" in line:
            line = line.rsplit("\r", 1)[-1]
        lines.append(line)
    return "\n".join(lines)


def _run_pty(cmd, label):
    """Run cmd on a pty, streaming its raw output to our terminal live."""
    import pty
    import select

    master, slave = pty.openpty()
    # Give the child our terminal size, so its banner and progress bar lay
    # out right (otherwise the pty reports 0x0 and everything compresses).
    try:
        import fcntl
        import shutil
        import struct
        import termios
        cols, rows = shutil.get_terminal_size(fallback=(80, 24))
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
    except Exception:
        pass
    proc = subprocess.Popen(cmd, stdout=slave, stderr=slave,
                            stdin=subprocess.DEVNULL, close_fds=True)
    os.close(slave)
    out = bytearray()
    try:
        while True:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
            if proc.poll() is not None:
                # Drain whatever is left, then stop.
                try:
                    while True:
                        chunk = os.read(master, 65536)
                        if not chunk:
                            break
                        out += chunk
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                except OSError:
                    pass
                break
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    proc.wait()
    return proc.returncode, _clean_terminal_output(
        out.decode("utf-8", errors="replace"))


def _run_capture(cmd, label):
    """Capture the child's output with a spinner next to its name."""
    with fx.Spinner(label, "running..."):
        proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


# ---------------------------------------------------------------------------
# Result parsers — one per module. Each returns
# (status, summary, hit, defaced).
# status: HIT / CLEAN / WARN / FAILED
# ---------------------------------------------------------------------------
def parse_fuzz(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    m = re.search(r"(\d+)\s+interesting", output)
    n = int(m.group(1)) if m else 0
    if n > 0:
        return "WARN", f"{n} interesting path(s) found", False, False
    return "CLEAN", "no hidden paths found", False, False


def parse_xss(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    m = re.search(r"(\d+)\s+vulnerable field", output)
    n = int(m.group(1)) if m else 0
    if n > 0:
        return "HIT", f"{n} vulnerable field(s)", True, False
    return "CLEAN", "clean — no XSS found", False, False


def parse_sqli(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    m = re.search(r"(\d+)\s+vulnerable field", output)
    n = int(m.group(1)) if m else 0
    if n > 0:
        return "HIT", f"{n} vulnerable field(s)", True, False
    return "CLEAN", "clean — no SQLi found", False, False


def parse_upload(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    m = re.search(r"(\d+)\s+accepted,\s*(\d+)\s+reachable", output)
    if not m:
        return "CLEAN", "no files accepted", False, False
    accepted, reachable = int(m.group(1)), int(m.group(2))
    if reachable > 0:
        return "HIT", f"{accepted} accepted, {reachable} reachable", True, False
    if accepted > 0:
        return "WARN", f"{accepted} accepted, 0 reachable", False, False
    return "CLEAN", "no files accepted", False, False


def parse_deface(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    if "HOMEPAGE CHANGED" in output or "!!! ALERT" in output:
        return "HIT", "homepage changed — possible defacement", True, True
    if "No changes detected" in output or "No changes vs baseline" in output:
        return "CLEAN", "no changes — homepage and files clean", False, False
    return "CLEAN", "no changes reported", False, False


def parse_logs(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    m = re.search(r"Suspicious:\s*(\d+)", output)
    n = int(m.group(1)) if m else 0
    if n > 0:
        return "WARN", f"{n} suspicious log line(s) — see the timeline", False, False
    return "CLEAN", "0 suspicious log lines", False, False


def parse_shannon(output, exit_code):
    if exit_code != 0:
        return "FAILED", f"exit {exit_code} — see the report", False, False
    upper = output.upper()
    if "DEFACED" in upper:
        return "HIT", "Shannon reports defacement — see reports/", True, True
    if any(w in upper for w in ("VULNERABLE", "FOUND")):
        return "HIT", "Shannon found something — see reports/", True, False
    return "CLEAN", "Shannon finished — see reports/", False, False


# Fix advice shown in the unified report, one per module.
FIX_ADVICE = {
    "fuzz": "Fix: remove or protect hidden paths. /admin must require a login. "
            "Do not expose /upload or /user without auth.",
    "xss": "Fix: escape all output (never print raw user input into HTML), "
           "set a Content-Security-Policy header, use HttpOnly cookies.",
    "sqli": "Fix: use prepared statements / parameterized queries everywhere — "
            "never build SQL by concatenating user input. Use least-privilege "
            "database accounts and hide database error details from users.",
    "upload": "Fix: extension whitelist (jpg/png only), magic-byte check, "
              "rename every upload, store files outside the web root.",
    "deface": "Fix: if the homepage changed, restore it from backup, find the "
              "entry point in the log-hunter timeline, then fix that hole.",
    "logs": "Fix: use the timeline to find the FIRST attack request — that is "
            "your entry point. Patch that hole first.",
    "shannon": "Fix: read Shannon's report in reports/ and patch its top "
               "finding first, then re-run dedsec.",
}


# ---------------------------------------------------------------------------
# The 7 steps, in order. Each entry: (key, display name, tool label,
# argv builder, parser, fix key).
# argv builders take the parsed args and return a command list, or None
# to skip the step (e.g. logs with no log source given).
# ---------------------------------------------------------------------------
def build_steps(args):
    """Return the ordered step list for this run."""
    base = args.url.rstrip("/")
    mode_flag = "--safe" if args.safe else "--max"
    dry = ["--dry-run"] if args.dry_run else []
    # Pass the visual flags down so every child tool renders the same way
    # dedsec does (children accept --no-color / --no-fx after the fx wiring).
    extra = []
    if args.no_color:
        extra += ["--no-color"]
    if args.no_fx:
        extra += ["--no-fx"]
    threads = str(args.threads)
    py = sys.executable

    def fuzz_cmd(a):
        return [py, str(TOOLS_DIR / "lab-fuzz-brute" / "fuzz_brute.py"),
                "--url", base, "--mode", "dirs",
                mode_flag, "--threads", threads] + dry + extra

    def xss_cmd(a):
        return [py, str(TOOLS_DIR / "lab-xss-tester" / "xss_tester.py"),
                "--url", a.xss_url or base,
                mode_flag, "--threads", threads] + dry + extra

    def sqli_cmd(a):
        return [py, str(TOOLS_DIR / "lab-sqli-tester" / "sqli_tester.py"),
                "--url", a.sqli_url or f"{base}/login",
                mode_flag, "--threads", threads] + dry + extra

    def upload_cmd(a):
        return [py, str(TOOLS_DIR / "upload-tester" / "upload_tester.py"),
                "--url", a.upload_url or f"{base}/upload",
                mode_flag, "--threads", threads] + dry + extra

    def deface_cmd(a):
        cmd = [py, str(TOOLS_DIR / "deface-watch" / "deface_watch.py"),
               "--url", base, "--once", mode_flag] + dry + extra
        if a.watch_dir:
            cmd += ["--watch-dir", a.watch_dir]
        if a.log:
            cmd += ["--log", a.log[0]]
        return cmd

    def logs_cmd(a):
        if not a.log and not a.log_dir:
            return None  # no log source — skip, do not fake a timeline
        cmd = [py, str(TOOLS_DIR / "log-hunter" / "log_hunter.py"),
               mode_flag, "--out", str(a._dedsec_dir / "log-hunter")] + dry + extra
        for log in (a.log or []):
            cmd += ["--log", log]
        if a.log_dir:
            cmd += ["--log-dir", a.log_dir]
        return cmd

    def shannon_cmd(a):
        cmd = [str(TOOLS_DIR / "shannon-runner" / "shannon-runner"),
               "--url", base, mode_flag] + dry + extra
        if a.repo:
            cmd += ["--repo", a.repo]
        return cmd

    return [
        ("fuzz", "lab-fuzz-brute  (dirs)", "lab-fuzz-brute", fuzz_cmd, parse_fuzz),
        ("xss", "lab-xss-tester", "lab-xss-tester", xss_cmd, parse_xss),
        ("sqli", "lab-sqli-tester", "lab-sqli-tester", sqli_cmd, parse_sqli),
        ("upload", "upload-tester", "upload-tester", upload_cmd, parse_upload),
        ("deface", "deface-watch  (--once)", "deface-watch", deface_cmd, parse_deface),
        ("logs", "log-hunter  (timeline)", "log-hunter", logs_cmd, parse_logs),
        ("shannon", "shannon-runner  (AI)", "shannon-runner", shannon_cmd, parse_shannon),
    ]


def tool_file_for(cmd):
    """The tool file a step command calls (argv[0] is python, argv[1] is the
    script — except shannon-runner, where argv[0] IS the script)."""
    if cmd[0] == sys.executable:
        return Path(cmd[1])
    return Path(cmd[0])


# ---------------------------------------------------------------------------
# Report writers — DEDSEC-REPORT.md + findings.json in the dedsec evidence dir.
# ---------------------------------------------------------------------------
def write_report(report_path, findings_path, *, url, mode, threads, dry_run,
                 started, results, verdict, notes):
    """results is a list of dicts: {key, name, label, status, summary,
    exit_code, command, tail, fix}."""
    ended = datetime.now()
    elapsed = (ended - started).total_seconds()
    lines = []
    lines.append(f"# dedsec report — {ended.strftime('%Y-%m-%d')}")
    lines.append("")
    lines.append(f"- **Target:** `{url}`")
    lines.append(f"- **Mode:** {mode} (MAX is default; --safe for gentle mode)")
    lines.append(f"- **Threads:** {threads}")
    lines.append(f"- **Dry-run:** {'yes — nothing was run' if dry_run else 'no'}")
    lines.append(f"- **Started:** {started.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- **Finished:** {ended.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- **Time taken:** {elapsed:.1f} seconds ({elapsed / 60:.1f} minutes)")
    lines.append(f"- **Verdict:** **{verdict}**")
    lines.append("")
    lines.append("## Modules (in order)")
    lines.append("")
    lines.append("| # | Module | Status | Result |")
    lines.append("|---|--------|--------|--------|")
    for i, r in enumerate(results, 1):
        code = "" if r["exit_code"] is None else str(r["exit_code"])
        lines.append(f"| {i} | {r['name']} | {r['status']} | {r['summary']} |")
    lines.append("")
    for r in results:
        lines.append(f"### {r['name']} — {r['status']}")
        lines.append("")
        lines.append(f"- **Result:** {r['summary']}")
        if r["command"]:
            lines.append("")
            lines.append("```")
            lines.append(" ".join(r["command"]))
            lines.append("```")
        if r["tail"]:
            lines.append("")
            lines.append("Output tail:")
            lines.append("```")
            lines.append(r["tail"])
            lines.append("```")
        if r["fix"]:
            lines.append("")
            lines.append(f"_{r['fix']}_")
        lines.append("")
    lines.append("## Notes")
    lines.append("")
    if notes:
        for note in notes:
            lines.append(f"- {note}")
    else:
        lines.append("- No notes.")
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append(f"**{verdict}**")
    lines.append("")
    if verdict == "DEFACED-PROVEN":
        lines.append("A module proved defacement in the lab (homepage changed / "
                     "proof file dropped). The lab shop did NOT survive MAX.")
    elif verdict == "VULNERABLE":
        lines.append("At least one module found a vulnerability in the lab, but no "
                     "defacement was proven. Fix the top finding and re-run dedsec.")
    else:
        lines.append("No module reported a vulnerability in this lab run. "
                     "If this was a dry-run, nothing was actually tested.")
    lines.append("")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")

    findings = {
        "tool": "dedsec",
        "target": url,
        "mode": mode,
        "threads": threads,
        "dry_run": dry_run,
        "started": started.strftime("%Y-%m-%d %H:%M:%S"),
        "finished": ended.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_seconds": round(elapsed, 1),
        "verdict": verdict,
        "modules": [
            {
                "key": r["key"],
                "tool": r["name"],
                "status": r["status"],
                "summary": r["summary"],
                "exit_code": r["exit_code"],
                "command": " ".join(r["command"]) if r["command"] else "",
                "fix": r["fix"],
            }
            for r in results
        ],
        "notes": notes,
    }
    findings_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return report_path


def status_color(status):
    """Which color a module status gets."""
    return {"HIT": "red", "CLEAN": "green", "WARN": "yellow",
            "FAILED": "red", "ERROR": "red", "SKIPPED": "dim",
            "DRY-RUN": "cyan", "NOT RUN (Ctrl+C)": "dim"}.get(status, "dim")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dedsec.py",
        description="dedsec — ONE command for the whole lab attack loop: "
                    "fuzz -> XSS -> SQLi -> upload -> deface-check -> logs "
                    "(+ Shannon with --with-shannon). Lab only. MAX is default.",
        epilog="Lab only: localhost, 127.0.0.1, 172.20.0.0/16, or scope.txt. "
               "Anything else exits 1 with OUT OF SCOPE — LAB ONLY.")
    parser.add_argument("--url", required=True,
                        help="Lab target URL, e.g. http://localhost:5000 (required)")
    parser.add_argument("--safe", action="store_true",
                        help="Gentle mode for every module (only if you ask for it)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Show the plan and write a report skeleton. Runs nothing, "
                             "sends zero requests.")
    parser.add_argument("--only", default=None,
                        help="Run only these modules, comma-separated: "
                             "fuzz,xss,sqli,upload,deface,logs,shannon — "
                             "e.g. --only xss,sqli")
    parser.add_argument("--with-shannon", action="store_true",
                        help="Also run shannon-runner (AI pentester). Off by default — "
                             "it needs a Groq key and Docker + npx.")
    parser.add_argument("--no-color", action="store_true",
                        help="Plain output, no ANSI colors (also set by NO_COLOR env, "
                             "or automatically when piped to a file)")
    parser.add_argument("--no-fx", action="store_true",
                        help="No animations at all (no banner matrix, no spinner, "
                             "no progress bars) — plain fast output")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                        help=f"Threads to pass to the attack modules (default: {DEFAULT_THREADS})")
    parser.add_argument("--watch-dir", default=None,
                        help="Web root for deface-watch, e.g. ~/lab/secure-shop/shop-v1-vulnerable")
    parser.add_argument("--log", action="append", default=None,
                        help="Log file for log-hunter (repeatable). If no --log or "
                             "--log-dir is given, the logs step is skipped.")
    parser.add_argument("--log-dir", default=None,
                        help="Directory of *.log files for log-hunter")
    parser.add_argument("--repo", default=None,
                        help="Shop source path, passed to shannon-runner with --with-shannon")
    parser.add_argument("--xss-url", default=None,
                        help="URL for the XSS tester (default: the base --url). "
                             "For the shop: http://localhost:5000/search?q=LABTEST")
    parser.add_argument("--sqli-url", default=None,
                        help="URL for the SQLi tester (default: <base>/login)")
    parser.add_argument("--upload-url", default=None,
                        help="URL for the upload tester (default: <base>/upload)")
    args = parser.parse_args(argv)

    # --- Scope lock FIRST, before the banner, before any health check,
    # before any module runs. check_url_or_exit() prints
    # OUT OF SCOPE — LAB ONLY and exits 1 itself.
    check_url_or_exit(args.url)

    fx.configure_fx(no_color=args.no_color, no_fx=args.no_fx)

    # --- Which modules run?
    only = None
    if args.only:
        only = [p.strip().lower() for p in args.only.split(",") if p.strip()]
        valid = {"fuzz", "xss", "sqli", "upload", "deface", "logs", "shannon"}
        bad = [p for p in only if p not in valid]
        if bad:
            print(f"dedsec: unknown module(s) in --only: {', '.join(bad)}", file=sys.stderr)
            print(f"dedsec: valid modules are: {', '.join(sorted(valid))}", file=sys.stderr)
            return 1
    include_shannon = args.with_shannon or (only is not None and "shannon" in only)

    mode = "SAFE" if args.safe else "MAX"
    dry_run = args.dry_run
    started = datetime.now()

    # Report paths: evidence/YYYY-MM-DD-dedsec/DEDSEC-REPORT.md + findings.json
    try:
        report_dir = Path(evidence_dir("dedsec"))
    except Exception:
        report_dir = Path.cwd() / "evidence" / f"{started.strftime('%Y-%m-%d')}-dedsec"
    report_dir.mkdir(parents=True, exist_ok=True)
    args._dedsec_dir = report_dir
    report_path = report_dir / "DEDSEC-REPORT.md"
    findings_path = report_dir / "findings.json"

    # --- Banner + scope line (scope already passed above).
    fx.matrix_line()
    fx.banner("DEDSEC", "lab only // scope locked", skull=True)
    fx.typewriter(BANNER_TAGLINE, speed=0.015, color="dim")
    fx.ok(f"Scope: OK — {args.url} is a lab target.")
    fx.info(f"Mode: {mode}  |  Threads: {args.threads}")
    if dry_run:
        fx.warn("DRY-RUN — showing the plan, running nothing.")
    print()

    steps = build_steps(args)
    selected = []
    for step in steps:
        key = step[0]
        if only is not None and key not in only:
            continue
        if key == "shannon" and not include_shannon:
            continue
        selected.append(step)

    results = []
    notes = []
    any_hit = False
    any_defaced = False

    # --- Dry-run: list the steps, write the skeleton report, run nothing.
    if dry_run:
        for i, (key, name, label, builder, _parser) in enumerate(selected, 1):
            cmd = builder(args)
            if cmd is None:
                print(f"  Step {i}/{len(selected)}: {name} — SKIPPED "
                      f"(no --log / --log-dir given)")
                results.append({"key": key, "name": name, "label": label,
                                "status": "SKIPPED", "summary": "no log source given",
                                "exit_code": None, "command": [],
                                "tail": "", "fix": FIX_ADVICE.get(key, "")})
                continue
            print(f"  Step {i}/{len(selected)}: {name}")
            print(fx.paint(f"    {' '.join(cmd)}", "dim"))
            results.append({"key": key, "name": name, "label": label,
                            "status": "DRY-RUN", "summary": "planned, not run",
                            "exit_code": None, "command": cmd,
                            "tail": "", "fix": FIX_ADVICE.get(key, "")})
        if not include_shannon and only is None:
            notes.append("Shannon skipped (default) — run with --with-shannon "
                         "when you have a Groq key.")
        notes.append("Dry-run — no steps were executed, so no verdict applies.")
        write_report(report_path, findings_path, url=args.url, mode=mode,
                     threads=args.threads, dry_run=True, started=started,
                     results=results, verdict="NO VULN FOUND IN LAB", notes=notes)
        print()
        fx.info(f"Dry-run report skeleton: {report_path}")
        print("[dedsec] Nothing was run. No requests were sent.")
        return 0

    # --- Real run: health check first. A dead target makes every module
    # fail and the verdict meaningless, so stop here with a clear message.
    if not health_check(args.url):
        fx.fail(f"Target is not responding: {args.url}")
        print("Start your lab shop first, then re-run dedsec. "
              "Example: cd ~/lab/secure-shop/shop-v1-vulnerable && "
              "docker compose up -d")
        return 1
    fx.ok("Target is up. Starting the loop.")
    print()

    try:
        for i, (key, name, label, builder, parser_fn) in enumerate(selected, 1):
            fx.section(f"[{label}]", f"step {i}/{len(selected)} — {name}")
            cmd = builder(args)
            if cmd is None:
                fx.warn(f"[{label}] SKIPPED — no --log / --log-dir given, "
                        "so there is no timeline to build.")
                notes.append("logs: skipped — no --log or --log-dir given.")
                results.append({"key": key, "name": name, "label": label,
                                "status": "SKIPPED",
                                "summary": "no log source given",
                                "exit_code": None, "command": [],
                                "tail": "", "fix": FIX_ADVICE.get(key, "")})
                print()
                continue

            tool_file = tool_file_for(cmd)
            if not tool_file.exists():
                fx.warn(f"[{label}] SKIPPED — tool not found: {tool_file}")
                notes.append(f"{key}: skipped — tool not found at {tool_file}")
                results.append({"key": key, "name": name, "label": label,
                                "status": "SKIPPED",
                                "summary": f"tool not found: {tool_file}",
                                "exit_code": None, "command": cmd,
                                "tail": "", "fix": FIX_ADVICE.get(key, "")})
                print()
                continue

            # shannon-runner may not be executable — run it via bash then.
            run_cmd = list(cmd)
            if tool_file.name == "shannon-runner" and not tool_file.stat().st_mode & 0o111:
                run_cmd = ["bash", str(tool_file)] + cmd[1:]

            print(fx.paint(f"  $ {' '.join(run_cmd)}", "dim"))
            try:
                exit_code, output = run_module(run_cmd, label)
            except KeyboardInterrupt:
                raise
            except Exception as e:
                fx.fail(f"[{label}] ERROR — failed to start: {e}")
                results.append({"key": key, "name": name, "label": label,
                                "status": "ERROR", "summary": str(e),
                                "exit_code": None, "command": cmd,
                                "tail": str(e), "fix": FIX_ADVICE.get(key, "")})
                print()
                continue

            status, summary, hit, defaced = parser_fn(output, exit_code)
            if defaced:
                any_defaced = True
            if hit:
                any_hit = True
            color = status_color(status)
            print(fx.paint(f"[{label}] {status} — {summary}", color))
            if status == "HIT":
                fx.hit_flash(f"[{label}] HIT — {summary}")
            tail = tail_lines(output, 6)
            if tail:
                print(fx.paint(tail, "dim"))
            results.append({"key": key, "name": name, "label": label,
                            "status": status, "summary": summary,
                            "exit_code": exit_code, "command": cmd,
                            "tail": tail_lines(output, 20),
                            "fix": FIX_ADVICE.get(key, "")})
            print()
    except KeyboardInterrupt:
        print()
        fx.warn("[dedsec] Stopped by user (Ctrl+C) — writing a partial "
                "report and exiting.")
        verdict = ("DEFACED-PROVEN" if any_defaced else
                   "VULNERABLE" if any_hit else "NO VULN FOUND IN LAB")
        for key, name, label, _builder, _parser in selected[len(results):]:
            results.append({"key": key, "name": name, "label": label,
                            "status": "NOT RUN (Ctrl+C)", "summary": "stopped",
                            "exit_code": None, "command": [],
                            "tail": "", "fix": FIX_ADVICE.get(key, "")})
        write_report(report_path, findings_path, url=args.url, mode=mode,
                     threads=args.threads, dry_run=False, started=started,
                     results=results, verdict=verdict,
                     notes=notes + ["Stopped by user (Ctrl+C) — partial report."])
        fx.info(f"Partial report: {report_path}")
        return 130

    # --- Verdict (one of the three, in priority order).
    if any_defaced:
        verdict = "DEFACED-PROVEN"
    elif any_hit:
        verdict = "VULNERABLE"
    else:
        verdict = "NO VULN FOUND IN LAB"

    if not include_shannon and only is None:
        notes.append("Shannon skipped (default) — run with --with-shannon "
                     "when you have a Groq key.")
    write_report(report_path, findings_path, url=args.url, mode=mode,
                 threads=args.threads, dry_run=False, started=started,
                 results=results, verdict=verdict, notes=notes)

    print()
    fx.verdict_box(verdict)
    fx.info(f"Report: {report_path}")
    fx.info(f"Findings: {findings_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
