#!/usr/bin/env python3
"""lab-nuke — MAX orchestrator. One command, full lab attack, no manual steps.

Runs the sibling lab tools in order against YOUR OWN lab shop only:
  1. fuzz_brute.py --mode dirs   (directory / path fuzzing)
  2. xss_tester.py               (cross-site scripting)
  3. sqli_tester.py              (SQL injection)
  4. upload_tester.py            (file-upload bypass)
  5. shannon-runner              (Shannon AI pentester)

MAX is the DEFAULT (no flag needed). --safe is the optional gentle mode.
--dry-run prints the 5 steps in order and writes a report skeleton — it
runs NOTHING, sends no attack requests.

Linux only: Python 3 + Bash, CLI only. Lab only — the scope lock runs FIRST,
before any health check or tool call. If the target is not a lab host,
this exits 1 with "OUT OF SCOPE — LAB ONLY".

If the target stops responding mid-run (connection refused / 5xx), and
--compose was given, it restarts the target with docker compose ONCE,
waits 5 seconds, re-checks, and carries on. Without --compose it just
logs that the target is down.

Usage:
  python3 lab_nuke.py --url http://localhost:5000 --max
  python3 lab_nuke.py --url http://localhost:5000 --safe --threads 20
  python3 lab_nuke.py --url http://localhost:5000 --dry-run
  python3 lab_nuke.py --url http://localhost:5000 --compose docker/docker-compose.juice.yml

Report (one file per day):
  <evidence_dir('lab-nuke')>/MAX-REPORT-YYYY-MM-DD.md
  (by default ./evidence/lab-nuke/ relative to where you run it)

Exit codes: 0 = finished (see the report verdict), 1 = out of scope / bad
args, 130 = stopped with Ctrl+C (a partial report is still written).
"""

import argparse
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Scope helpers — import the shared tools/common/scope.py if it exists.
# tools/ is the parent of this file's folder: tools/lab-nuke/lab_nuke.py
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
        # Maybe common/ is not a package; try importing scope.py directly.
        sys.path.insert(0, str(TOOLS_DIR / "common"))
        from scope import check_url_or_exit, evidence_dir, auto_threads  # type: ignore
    except Exception:
        import ipaddress
        import re

        def _fallback_host(url):
            """Host part of a URL, lowercased, no port/path. (Fallback only.)"""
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
            # Extra hosts listed in scope.txt / scope.example.txt
            candidates = []
            if scope_file:
                candidates.append(Path(scope_file))
            candidates += [Path("scope.txt"), Path("scope.example.txt"),
                           TOOLS_DIR / "scope.txt", TOOLS_DIR / "scope.example.txt"]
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
                print(f"Refusing lab-nuke against: {url}", file=sys.stderr)
                sys.exit(1)

        def evidence_dir(tool_name):
            """Fallback: ./evidence/<tool_name>/ relative to cwd."""
            d = Path.cwd() / "evidence" / tool_name
            d.mkdir(parents=True, exist_ok=True)
            return d

        def auto_threads():
            """Fallback: 100 threads (fits a 7.4 GB laptop)."""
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

# Default thread count comes from the shared helper when available.
try:
    DEFAULT_THREADS = int(auto_threads())
except Exception:
    DEFAULT_THREADS = 100

# Words that mean "this step found something" in a sibling tool's output.
# Kept simple on purpose: exit 0 AND one of these words in the output.
HIT_WORDS = ("VULNERABLE", "FOUND", "HIT", "DEFACED")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def health_check(url, timeout=5):
    """True if the target answers with a non-5xx HTTP status.

    Returns False on connection refused, timeout, DNS failure, or 5xx.
    This is a plain GET — it is NOT an attack, just "are you still up?".
    """
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False


def docker_exists():
    """True if a `docker` command is on PATH."""
    try:
        return subprocess.run(["docker", "--version"],
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


def restart_target(compose_file, report_notes):
    """Restart the lab target ONCE via docker compose. Returns True if it
    came back up. Logs what happened into report_notes (a list of strings)."""
    if not compose_file:
        report_notes.append("Target stopped responding and no --compose file "
                            "was given, so no restart was attempted.")
        return False
    if not docker_exists():
        report_notes.append("Target stopped responding but `docker` was not "
                            "found, so no restart was attempted.")
        return False
    report_notes.append(f"Target stopped responding — restarting it once with: "
                        f"docker compose -f {compose_file} restart")
    fx.warn(f"Target down — restarting once: docker compose -f {compose_file} restart")
    try:
        subprocess.run(["docker", "compose", "-f", str(compose_file), "restart"],
                       capture_output=True, text=True, timeout=120)
    except Exception as e:
        report_notes.append(f"docker compose restart failed to run: {e}")
        return False
    time.sleep(5)  # give the container 5 seconds to come back up
    return True


def tail_lines(text, n=20):
    """Last n lines of some output, for the report."""
    lines = (text or "").strip().splitlines()
    return "\n".join(lines[-n:])


# ---------------------------------------------------------------------------
# The 5 steps, in order. Each entry: (step name, tool path, argv builder)
# argv builders take (url, mode_flag, threads, dry_run) and return a list.
# Sibling tools are called as subprocesses — never imported — so a broken
# sibling can be marked SKIPPED without killing the whole run.
# ---------------------------------------------------------------------------
def build_steps(url, mode_flag, threads, dry_run):
    """Return the ordered step list as (name, command-list) tuples."""
    dry = ["--dry-run"] if dry_run else []
    steps = [
        ("fuzz-brute (dirs)",
         [sys.executable, str(TOOLS_DIR / "lab-fuzz-brute" / "fuzz_brute.py"),
          "--url", url, "--mode", "dirs", mode_flag, "--threads", str(threads)] + dry),
        ("xss-tester",
         [sys.executable, str(TOOLS_DIR / "lab-xss-tester" / "xss_tester.py"),
          "--url", url, mode_flag, "--threads", str(threads)] + dry),
        ("sqli-tester",
         [sys.executable, str(TOOLS_DIR / "lab-sqli-tester" / "sqli_tester.py"),
          "--url", url, mode_flag, "--threads", str(threads)] + dry),
        ("upload-tester",
         [sys.executable, str(TOOLS_DIR / "upload-tester" / "upload_tester.py"),
          "--url", url, mode_flag, "--threads", str(threads)] + dry),
        ("shannon-runner",
         [str(TOOLS_DIR / "shannon-runner" / "shannon-runner"),
          "--url", url, mode_flag] + dry),
    ]
    return steps


def tool_file_for(cmd):
    """The tool file a step command calls (argv[0] is python, argv[1] is the
    script — except shannon-runner, where argv[0] IS the script)."""
    if cmd[0] == sys.executable:
        return Path(cmd[1])
    return Path(cmd[0])


# ---------------------------------------------------------------------------
# Report writer — one MAX-REPORT file per day.
# ---------------------------------------------------------------------------
def write_report(report_path, *, url, mode, threads, dry_run, started,
                 results, chain_notes, restart_notes, verdict):
    """Write the single Markdown report. results is a list of dicts:
    {name, status, exit_code, command, tail}."""
    ended = datetime.now()
    elapsed = (ended - started).total_seconds()
    lines = []
    lines.append(f"# lab-nuke MAX report — {ended.strftime('%Y-%m-%d')}")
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
    lines.append("## Steps (in order)")
    lines.append("")
    lines.append("| # | Step | Status | Exit code |")
    lines.append("|---|------|--------|-----------|")
    for i, r in enumerate(results, 1):
        code = "" if r["exit_code"] is None else str(r["exit_code"])
        lines.append(f"| {i} | {r['name']} | {r['status']} | {code} |")
    lines.append("")
    for r in results:
        lines.append(f"### {r['name']} — {r['status']}")
        lines.append("")
        lines.append("```")
        lines.append(" ".join(r["command"]))
        lines.append("```")
        lines.append("")
        if r["tail"]:
            lines.append("Output tail:")
            lines.append("```")
            lines.append(r["tail"])
            lines.append("```")
            lines.append("")
        else:
            lines.append("_(no output captured)_")
            lines.append("")
    lines.append("## Chain notes")
    lines.append("")
    if chain_notes:
        for note in chain_notes:
            lines.append(f"- {note}")
    else:
        lines.append("- No chain notes — no step reported a hit, or nothing ran yet.")
    lines.append("")
    lines.append("## Target restarts")
    lines.append("")
    if restart_notes:
        for note in restart_notes:
            lines.append(f"- {note}")
    else:
        lines.append("- Target stayed up (or was never checked — dry-run skips health checks).")
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append(f"**{verdict}**")
    lines.append("")
    if verdict == "DEFACED-PROVEN":
        lines.append("A step proved defacement in the lab (homepage changed / "
                     "proof file dropped). The lab shop did NOT survive MAX.")
    elif verdict == "VULNERABLE":
        lines.append("At least one step found a vulnerability in the lab, but no "
                     "defacement was proven. Chain the finding and try again.")
    elif verdict == "TARGET DOWN":
        lines.append("The target stopped responding and did not come back, even "
                     "after a restart attempt (if one was possible). Check the "
                     "container logs before re-running.")
    else:
        lines.append("No step reported a vulnerability in this lab run. "
                     "If this was a dry-run, nothing was actually tested.")
    lines.append("")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lab_nuke.py",
        description="lab-nuke — MAX orchestrator: runs fuzz, XSS, SQLi, upload "
                    "and Shannon against your OWN lab shop, in order, and writes "
                    "one MAX report. Lab only. MAX is the default.",
        epilog="Lab only: localhost, 127.0.0.1, 172.20.0.0/16, or scope.txt. "
               "Anything else exits 1 with OUT OF SCOPE — LAB ONLY.")
    parser.add_argument("--url", required=True,
                        help="Lab target URL, e.g. http://localhost:5000 (required)")
    parser.add_argument("--max", "--aggressive", dest="max", action="store_true",
                        help="MAX aggressive mode (this is the default)")
    parser.add_argument("--safe", action="store_true",
                        help="Gentle mode (only if you ask for it)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print the 5 steps and write a report skeleton. Runs nothing.")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                        help=f"Threads to pass to the sibling tools (default: {DEFAULT_THREADS})")
    parser.add_argument("--compose", default=None,
                        help="docker compose file, e.g. docker/docker-compose.juice.yml — "
                             "used to restart the target ONCE if it stops responding")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colors")
    parser.add_argument("--no-fx", action="store_true",
                        help="Disable animations (banner/spinner/progress)")
    args = parser.parse_args(argv)

    # --- Scope lock FIRST, before any health check, restart, or tool call.
    # check_url_or_exit() prints OUT OF SCOPE — LAB ONLY and exits 1 itself.
    check_url_or_exit(args.url)

    fx.configure_fx(no_color=args.no_color, no_fx=args.no_fx)
    fx.banner("LAB-NUKE", "full chain: fuzz -> XSS -> SQLi -> upload -> Shannon  //  lab only")

    mode = "SAFE" if args.safe else "MAX"
    mode_flag = "--safe" if args.safe else "--max"
    dry_run = args.dry_run
    started = datetime.now()

    # Report path: evidence_dir('lab-nuke')/MAX-REPORT-YYYY-MM-DD.md
    try:
        report_dir = Path(evidence_dir("lab-nuke"))
    except Exception:
        report_dir = Path.cwd() / "evidence" / "lab-nuke"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"MAX-REPORT-{started.strftime('%Y-%m-%d')}.md"

    steps = build_steps(args.url, mode_flag, args.threads, dry_run)
    # Pass --no-color / --no-fx down to the child tools (they accept them).
    if args.no_color or args.no_fx:
        for _name, _cmd in steps:
            if args.no_color:
                _cmd.append("--no-color")
            if args.no_fx:
                _cmd.append("--no-fx")
    results = []       # per-step dicts for the report
    chain_notes = []   # "CHAIN: <step> succeeded, continuing to next step"
    restart_notes = []  # target-down / restart log lines
    restarted_once = False
    any_hit = False
    any_defaced = False
    target_down = False

    print(f"[lab-nuke] Mode: {mode}  |  Target: {args.url}  |  Threads: {args.threads}")
    if dry_run:
        print("[lab-nuke] DRY-RUN — printing the 5 steps, running nothing.")
    print()

    # --- Dry-run: list the steps, write the skeleton report, run nothing.
    if dry_run:
        for i, (name, cmd) in enumerate(steps, 1):
            print(f"  Step {i}/5: {name}")
            print(f"    {' '.join(cmd)}")
            results.append({"name": name, "status": "DRY-RUN",
                            "exit_code": None, "command": cmd, "tail": ""})
        verdict = "NO VULN FOUND IN LAB"
        write_report(report_path, url=args.url, mode=mode, threads=args.threads,
                     dry_run=True, started=started, results=results,
                     chain_notes=["Dry-run — no steps were executed, so no chain "
                                  "notes apply."],
                     restart_notes=["Dry-run — health checks skipped, no restart attempted."],
                     verdict=verdict)
        print()
        print(f"[lab-nuke] Dry-run report skeleton: {report_path}")
        print("[lab-nuke] Nothing was run. No requests were sent.")
        return 0

    # --- Real run.
    if not health_check(args.url):
        fx.warn("Target is not responding before the first step.")
        if restart_target(args.compose, restart_notes):
            restarted_once = True
            if health_check(args.url):
                restart_notes.append("target restarted — target is responding again.")
                print("[lab-nuke] Target is responding again after restart.")
            else:
                restart_notes.append("target restarted — target is STILL not responding.")
                target_down = True
        else:
            target_down = True
    else:
        print("[lab-nuke] Target is up. Starting the chain.")
    print()

    try:
        for i, (name, cmd) in enumerate(steps, 1):
            fx.section(f"Step {i}/5: {name}")
            tool_file = tool_file_for(cmd)
            if not tool_file.exists():
                fx.fail(f"Missing sibling tool, skipping: {tool_file}")
                chain_notes.append(f"{name}: SKIPPED — tool not found at {tool_file}")
                results.append({"name": name, "status": "SKIPPED",
                                "exit_code": None, "command": cmd,
                                "tail": f"Tool not found: {tool_file}"})
                continue

            # shannon-runner may not be executable yet — run it via bash then.
            run_cmd = list(cmd)
            if tool_file.name == "shannon-runner" and not tool_file.stat().st_mode & 0o111:
                run_cmd = ["bash", str(tool_file)] + cmd[1:]

            print(f"    {' '.join(run_cmd)}")
            try:
                import threading
                with fx.Spinner(name, "running..."):
                    proc = subprocess.Popen(run_cmd, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, text=True)
                    _result = {}

                    def _drain():
                        _out, _err = proc.communicate()
                        _result["output"] = (_out or "") + (_err or "")
                        _result["exit_code"] = proc.returncode

                    _t = threading.Thread(target=_drain, daemon=True)
                    _t.start()
                    while _t.is_alive():
                        time.sleep(0.1)
                    _t.join()
                output = _result.get("output", "")
                exit_code = _result.get("exit_code")
            except KeyboardInterrupt:
                raise
            except Exception as e:
                fx.fail(f"{name} failed to start: {e}")
                results.append({"name": name, "status": "ERROR",
                                "exit_code": None, "command": cmd,
                                "tail": str(e)})
                continue

            upper = output.upper()
            hit = (exit_code == 0 and any(w in upper for w in HIT_WORDS))
            defaced = "DEFACED" in upper
            if defaced:
                any_defaced = True
            if hit:
                any_hit = True
                note = f"CHAIN: {name} succeeded, continuing to next step"
                chain_notes.append(note)
                fx.ok(note)
                fx.hit_flash(f"CHAIN: {name} succeeded")
            status = "HIT" if hit else ("OK" if exit_code == 0 else "FAILED")
            print(f"[{name}] exit={exit_code} status={status}")
            print(tail_lines(output, 10))
            results.append({"name": name, "status": status,
                            "exit_code": exit_code, "command": cmd,
                            "tail": tail_lines(output, 20)})

            # After each step: is the target still up? Restart ONCE if not.
            if i < len(steps) and not health_check(args.url):
                fx.warn("Target stopped responding after this step.")
                if restarted_once:
                    restart_notes.append("Target stopped responding again — "
                                         "already restarted once, not restarting again.")
                    target_down = True
                elif restart_target(args.compose, restart_notes):
                    restarted_once = True
                    if health_check(args.url):
                        restart_notes.append("target restarted — target is responding again.")
                        print("[lab-nuke] Target is responding again after restart.")
                        target_down = False
                    else:
                        restart_notes.append("target restarted — target is STILL not responding.")
                        target_down = True
                else:
                    target_down = True
            print()
    except KeyboardInterrupt:
        print()
        fx.warn("Stopped by user (Ctrl+C) — writing a partial report and exiting.")
        verdict = "TARGET DOWN" if target_down else (
            "DEFACED-PROVEN" if any_defaced else (
                "VULNERABLE" if any_hit else "NO VULN FOUND IN LAB"))
        for name, cmd in steps[len(results):]:
            results.append({"name": name, "status": "NOT RUN (Ctrl+C)",
                            "exit_code": None, "command": cmd, "tail": ""})
        write_report(report_path, url=args.url, mode=mode, threads=args.threads,
                     dry_run=False, started=started, results=results,
                     chain_notes=chain_notes, restart_notes=restart_notes,
                     verdict=verdict)
        print(f"[lab-nuke] Partial report: {report_path}")
        return 130

    # --- Verdict (one of the four, in priority order).
    if any_defaced:
        verdict = "DEFACED-PROVEN"
    elif target_down:
        verdict = "TARGET DOWN"
    elif any_hit:
        verdict = "VULNERABLE"
    else:
        verdict = "NO VULN FOUND IN LAB"

    write_report(report_path, url=args.url, mode=mode, threads=args.threads,
                 dry_run=False, started=started, results=results,
                 chain_notes=chain_notes, restart_notes=restart_notes,
                 verdict=verdict)
    fx.verdict_box(verdict)
    print(f"[lab-nuke] Report: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
