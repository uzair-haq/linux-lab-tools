#!/usr/bin/env python3
"""
log_hunter.py — DFIR log triage for Uzzy's Linux pentest lab.
=============================================================
Reads your OWN lab web-server logs (Apache / Nginx combined format, or
plain lines) and pulls out the attack story: who hit you, when, with what
payload, and what broke.

What it does:
  * Parses each line: timestamp, IP, method, path, status, user-agent.
  * Flags suspicious lines: payload keywords (script, UNION, SELECT, ../,
    <script, OR 1=1, .php, upload, admin), plus 404 / 403 / 500 bursts
    and one IP making far too many requests.
  * Builds a Markdown timeline (sorted by time) + an IOC list
    (unique IPs, payload strings, suspicious paths).
  * Saves report.md + iocs.txt in the evidence folder and prints a summary.

Modes:
  * Default = MAX aggressive: low thresholds, flags more (5 bad statuses
    from one IP = burst, 20 requests from one IP = noisy).
  * --safe  = gentle mode: higher thresholds (10 bad statuses, 50 requests).
  * --dry-run = parse 3 built-in sample lines and show the output.
    No real files needed, nothing written.

Sources (use any mix):
  * --log <file>        (repeatable: --log a.log --log b.log)
  * --log-dir <dir>     (scans *.log / *.txt inside)
  * --docker <name>     (tries `docker logs <name>`)

Lab proof only. HARD SCOPE LOCK: this tool reads LOCAL log files only —
it never fetches a URL, so there is nothing to scope-check, but the
--docker source only ever runs `docker logs` on YOUR machine.

Linux only. Python 3, stdlib only (re, subprocess, collections).
No pip installs, no GUI, CLI only.

Examples:
  python3 log_hunter.py --log /var/log/apache2/access.log
  python3 log_hunter.py --log a.log --log b.log --since "2026-11-26 18:00" --until "2026-11-26 20:00"
  python3 log_hunter.py --log-dir /var/log/apache2
  python3 log_hunter.py --docker juice-shop
  python3 log_hunter.py --dry-run
"""

import argparse
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Scope helper import — log_hunter reads LOCAL files only, so it does not
# need the URL scope check. We still import evidence_dir / auto_threads so
# every lab tool stores evidence the same way. Inline fallback if scope.py
# is not built yet.
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from common.scope import evidence_dir, auto_threads
except Exception:  # scope.py not built yet / import failed — inline fallback
    def evidence_dir(tool_name):
        """Evidence folder: ./evidence/YYYY-MM-DD-<tool>/ relative to cwd."""
        folder = Path.cwd() / "evidence" / f"{date.today().isoformat()}-{tool_name}"
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def auto_threads():
        import os
        return min(32, (os.cpu_count() or 4) * 4)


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

TOOL_NAME = "log-hunter"

# --- Suspicious payload keywords (checked in the path + user-agent + line).
PAYLOAD_KEYWORDS = [
    "<script", "script", "UNION", "SELECT", "../", "..\\",
    "OR 1=1", "or 1=1", "' OR '", '" OR "', ".php",
    "upload", "admin", "/etc/passwd", "eval(", "base64",
    "DROP TABLE", "xp_cmdshell", "%3cscript", "%27", "%22",
    "wget ", "curl ", ";id", "|id", "`id`", "$(id)",
]

# Apache / Nginx combined log format:
# 127.0.0.1 - - [26/Nov/2026:18:05:12 +0400] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>[^"]*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

# Looser fallback: IP + [timestamp] + "METHOD path..." — no referer/UA needed.
LOOSE_RE = re.compile(
    r'^(?P<ip>\S+).*?\[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>[^"]*?)(?: HTTP/[\d.]+)?"'
    r'(?: (?P<status>\d{3}))?'
)

# 3 built-in sample lines used ONLY by --dry-run (no real files needed).
SAMPLE_LINES = [
    '127.0.0.1 - - [26/Nov/2026:18:05:12 +0400] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
    '172.20.0.5 - - [26/Nov/2026:18:06:40 +0400] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 512 "-" "curl/8.0"',
    "172.20.0.5 - - [26/Nov/2026:18:07:03 +0400] \"GET /admin.php?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\" 404 231 \"-\" \"sqlmap/1.7\"",
]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def parse_apache_ts(text):
    """Parse '26/Nov/2026:18:05:12 +0400' -> naive datetime (tz dropped,
    so it compares cleanly with --since / --until). Returns None on failure."""
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(text.strip(), fmt)
            return dt.replace(tzinfo=None)
        except ValueError:
            continue
    return None


def parse_line(line):
    """Parse one log line into a dict. Always returns a dict — unparsed
    lines come back with raw=line and parsed=False, never a crash."""
    line = line.rstrip("\n")
    entry = {"raw": line, "parsed": False, "ip": None, "ts": None,
             "method": None, "path": None, "status": None, "ua": None,
             "reasons": []}
    if not line.strip():
        return entry

    m = COMBINED_RE.match(line) or LOOSE_RE.match(line)
    if m:
        g = m.groupdict()
        entry["parsed"] = True
        entry["ip"] = g.get("ip")
        entry["method"] = g.get("method")
        entry["path"] = g.get("path")
        entry["ua"] = g.get("ua")
        status = g.get("status")
        entry["status"] = int(status) if status and status.isdigit() else None
        entry["ts"] = parse_apache_ts(g["ts"]) if g.get("ts") else None
    return entry


def find_payload_hits(entry):
    """Which payload keywords appear in this line? (case-insensitive for
    words, exact for the odd symbols). Returns list of matched keywords."""
    hay = " ".join([
        entry.get("path") or "",
        entry.get("ua") or "",
        entry.get("raw") or "",
    ])
    low = hay.lower()
    hits = []
    for kw in PAYLOAD_KEYWORDS:
        if kw.lower() in low:
            hits.append(kw)
    return hits


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def analyse(entries, aggressive=True):
    """Flag suspicious entries. Returns (suspicious, stats, iocs).

    Thresholds: MAX is more sensitive (flags sooner); --safe is gentler.
    """
    burst_bad = 5 if aggressive else 10   # 404/403/500 from one IP
    noisy_ip = 20 if aggressive else 50   # total requests from one IP

    ip_total = Counter()
    ip_bad = Counter()          # 404/403/500 per IP
    for e in entries:
        if e["ip"]:
            ip_total[e["ip"]] += 1
            if e["status"] in (404, 403, 500):
                ip_bad[e["ip"]] += 1

    suspicious = []
    ioc_ips, ioc_payloads, ioc_paths = set(), set(), set()

    for e in entries:
        reasons = []
        hits = find_payload_hits(e)
        if hits:
            reasons.append("payload keyword: " + ", ".join(sorted(set(hits))))
            ioc_payloads.update(hits)
        if e["ip"] and ip_bad[e["ip"]] >= burst_bad:
            reasons.append(
                f"404/403/500 burst: {e['ip']} got {ip_bad[e['ip']]} "
                f"404/403/500s")
        if e["ip"] and ip_total[e["ip"]] >= noisy_ip:
            reasons.append(
                f"noisy IP: {e['ip']} made {ip_total[e['ip']]} requests")
        if e["status"] in (404, 403, 500):
            reasons.append(f"error status {e['status']}")
        if e["ip"] and ip_bad[e["ip"]] >= burst_bad:
            ioc_ips.add(e["ip"])
        if reasons:
            e["reasons"] = reasons
            suspicious.append(e)
            if e["ip"]:
                ioc_ips.add(e["ip"])
            if e["path"]:
                ioc_paths.add(e["path"])

    # Timeline order: earliest first; unparsed / dateless lines go last.
    suspicious.sort(key=lambda e: (e["ts"] is None, e["ts"] or datetime.min))

    stats = {
        "total": len(entries),
        "parsed": sum(1 for e in entries if e["parsed"]),
        "suspicious": len(suspicious),
        "unique_ips": len({e["ip"] for e in entries if e["ip"]}),
        "top_ips": ip_total.most_common(5),
        "status_counts": Counter(e["status"] for e in entries if e["status"]),
    }
    iocs = {"ips": sorted(ioc_ips), "payloads": sorted(ioc_payloads),
            "paths": sorted(ioc_paths)}
    return suspicious, stats, iocs


def filter_time(entries, since, until):
    """Keep entries inside --since / --until. Dateless lines are kept
    (we cannot prove they are outside the window)."""
    out = []
    for e in entries:
        if e["ts"] is None:
            out.append(e)
            continue
        if since and e["ts"] < since:
            continue
        if until and e["ts"] > until:
            continue
        out.append(e)
    return out


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
def read_log_file(path, entries):
    """Read one log file into entries. Missing file = warning, not a crash."""
    p = Path(path)
    if not p.is_file():
        print(f"[!] WARNING: log file not found, skipping: {path}")
        return 0
    count = 0
    try:
        with open(p, "r", errors="replace") as f:
            for line in f:
                entries.append(parse_line(line))
                count += 1
    except OSError as e:
        print(f"[!] WARNING: could not read {path}: {e}")
        return 0
    print(f"  Read {count} line(s) from {path}")
    return count


def read_docker_logs(container):
    """Try `docker logs <container>`. Returns list of raw lines (may be
    empty if docker is missing or the container does not exist)."""
    try:
        proc = subprocess.run(
            ["docker", "logs", container],
            capture_output=True, text=True, timeout=30, errors="replace")
    except FileNotFoundError:
        print("[!] WARNING: `docker` command not found — is Docker installed?")
        return []
    except subprocess.TimeoutExpired:
        print(f"[!] WARNING: `docker logs {container}` timed out.")
        return []
    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()
        print(f"[!] WARNING: `docker logs {container}` failed: "
              f"{err[0] if err else 'unknown error'}")
        return []
    lines = (proc.stdout + proc.stderr).splitlines()
    print(f"  Read {len(lines)} line(s) from docker container '{container}'")
    return lines


# ---------------------------------------------------------------------------
# Report writing
# ---------------------------------------------------------------------------
def write_report(out_dir, suspicious, stats, iocs, sources, since, until):
    """Save report.md (timeline) + iocs.txt in the evidence folder."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    lines = [
        "# log-hunter report — DFIR log triage",
        "",
        f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Sources: {', '.join(sources) if sources else '(none)'}",
    ]
    if since:
        lines.append(f"- Since: {since}")
    if until:
        lines.append(f"- Until: {until}")
    lines += [
        "",
        "## Summary",
        "",
        f"- Total lines: {stats['total']}",
        f"- Parsed (Apache/Nginx format): {stats['parsed']}",
        f"- Suspicious lines: {stats['suspicious']}",
        f"- Unique IPs: {stats['unique_ips']}",
        "- Status counts: "
        + (", ".join(f"{k}: {v}" for k, v in sorted(stats["status_counts"].items()))
           or "(none)"),
        "- Top IPs: "
        + (", ".join(f"{ip} ({n})" for ip, n in stats["top_ips"]) or "(none)"),
        "",
        "## Timeline (suspicious lines, earliest first)",
        "",
    ]
    if not suspicious:
        lines.append("Nothing suspicious found in the given window.")
    else:
        lines.append("| Time | IP | Method | Status | Path | Why flagged |")
        lines.append("|---|---|---|---|---|---|")
        for e in suspicious:
            ts = e["ts"].strftime("%Y-%m-%d %H:%M:%S") if e["ts"] else "(no time)"
            path = (e["path"] or "-").replace("|", "\\|")
            lines.append(f"| {ts} | {e['ip'] or '-'} | {e['method'] or '-'} "
                         f"| {e['status'] or '-'} | `{path}` "
                         f"| {'; '.join(e['reasons'])} |")
        lines += ["", "### Raw suspicious lines", ""]
        for e in suspicious:
            lines.append(f"```\n{e['raw']}\n```")

    (out_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    ioc_lines = ["# IOCs found by log-hunter", ""]
    ioc_lines.append("## IPs")
    ioc_lines += iocs["ips"] or ["(none)"]
    ioc_lines += ["", "## Payload strings"]
    ioc_lines += iocs["payloads"] or ["(none)"]
    ioc_lines += ["", "## Suspicious paths"]
    ioc_lines += iocs["paths"] or ["(none)"]
    (out_dir / "iocs.txt").write_text("\n".join(ioc_lines) + "\n", encoding="utf-8")
    return out_dir / "report.md", out_dir / "iocs.txt"


def print_summary(stats, iocs):
    """Short summary printed to the terminal after every run."""
    print()
    print("=" * 55)
    print("log-hunter summary")
    print("=" * 55)
    print(f"  Total lines:      {stats['total']}")
    print(f"  Parsed:           {stats['parsed']}")
    print(f"  Suspicious:       {stats['suspicious']}")
    print(f"  Unique IPs:       {stats['unique_ips']}")
    print(f"  Top IPs:          "
          + (", ".join(f"{ip} ({n})" for ip, n in stats["top_ips"]) or "(none)"))
    print(f"  IOC IPs:          {', '.join(iocs['ips']) or '(none)'}")
    print(f"  IOC payloads:     {', '.join(iocs['payloads']) or '(none)'}")
    print(f"  IOC paths:        {len(iocs['paths'])} unique suspicious path(s)")
    print("=" * 55)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def parse_window(text):
    """Parse --since / --until: '2026-11-26 18:00'. Exits with a clear
    message on bad input instead of crashing with a traceback."""
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M")
    except ValueError:
        print(f"[!] Bad time format: {text!r} — use 'YYYY-MM-DD HH:MM', "
              f"e.g. \"2026-11-26 18:00\"")
        sys.exit(2)


def main():
    # Line-buffered stdout so progress appears immediately when redirected.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    p = argparse.ArgumentParser(
        description="DFIR log triage for your own lab logs. "
                    "MAX aggressive by default (flags more, sooner).")
    p.add_argument("--log", action="append", default=[],
                   help="Log file to scan (repeatable)")
    p.add_argument("--log-dir",
                   help="Scan every *.log / *.txt file in this directory")
    p.add_argument("--docker",
                   help="Container name — tries `docker logs <name>`")
    p.add_argument("--since",
                   help='Only lines at/after this time, e.g. "2026-11-26 18:00"')
    p.add_argument("--until",
                   help='Only lines at/before this time, e.g. "2026-11-26 20:00"')
    p.add_argument("--out", default=None,
                   help="Base evidence folder (default: ./evidence/YYYY-MM-DD-log-hunter)")
    p.add_argument("--max", dest="mode_max", action="store_true",
                   help="MAX aggressive mode (default)")
    p.add_argument("--safe", dest="mode_safe", action="store_true",
                   help="Gentle mode: higher thresholds before flagging")
    p.add_argument("--dry-run", action="store_true",
                   help="Parse 3 built-in sample lines and show the output. "
                        "No real files needed, nothing written.")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI colors")
    p.add_argument("--no-fx", action="store_true",
                   help="Disable animations (banner/spinner/progress)")
    args = p.parse_args()

    fx.configure_fx(no_color=args.no_color, no_fx=args.no_fx)
    fx.banner("LOG-HUNTER", "DFIR log triage  //  lab only")

    # MAX is the default. --safe switches to gentle mode.
    aggressive = not args.mode_safe
    mode = "MAX" if aggressive else "SAFE"
    since = parse_window(args.since) if args.since else None
    until = parse_window(args.until) if args.until else None

    # ---- Dry run: built-in sample, printed only, nothing written. --------
    if args.dry_run:
        print(f"log-hunter [{mode}] --dry-run — parsing 3 built-in sample lines")
        print("(No real files read, no files written.)")
        entries = [parse_line(l) for l in SAMPLE_LINES]
        suspicious, stats, iocs = analyse(entries, aggressive=aggressive)
        print()
        print("Sample lines parsed:")
        for e in entries:
            print(f"  {e['ts']}  {e['ip']}  {e['method']} {e['path']}  "
                  f"status={e['status']}  ua={e['ua']}")
        print()
        print("Suspicious (timeline order):")
        for e in suspicious:
            print(f"  {e['ts']}  {e['ip']}  {e['path']}")
            print(f"    -> {'; '.join(e['reasons'])}")
        print_summary(stats, iocs)
        print("[dry-run] Done. In a real run this would save report.md + "
              "iocs.txt in the evidence folder.")
        return 0

    print(f"log-hunter [{mode}] — threads available: {auto_threads()}")
    if since or until:
        print(f"Time window: {since or '(start)'}  to  {until or '(end)'}")

    entries, sources = [], []

    # ---- Collect lines from every source given. Missing files warn only. --
    for log_path in args.log:
        read_log_file(log_path, entries)
        sources.append(log_path)

    if args.log_dir:
        d = Path(args.log_dir)
        if not d.is_dir():
            print(f"[!] WARNING: --log-dir not found, skipping: {args.log_dir}")
        else:
            files = sorted([f for f in d.rglob("*")
                            if f.is_file() and f.suffix.lower() in (".log", ".txt")])
            if not files:
                print(f"[!] WARNING: no *.log / *.txt files in {args.log_dir}")
            for f in files:
                read_log_file(str(f), entries)
                sources.append(str(f))

    if args.docker:
        for line in read_docker_logs(args.docker):
            entries.append(parse_line(line))
        sources.append(f"docker:{args.docker}")

    if not entries:
        print("[!] No log lines collected. Give --log, --log-dir or --docker,")
        print("    or run --dry-run to see a sample. (Missing files only warn,")
        print("    they never crash this tool.)")
        return 0

    entries = filter_time(entries, since, until)
    suspicious, stats, iocs = analyse(entries, aggressive=aggressive)

    # ---- Evidence: report.md + iocs.txt ----------------------------------
    if args.out:
        out_dir = Path(args.out) / f"{date.today().isoformat()}-{TOOL_NAME}"
    else:
        out_dir = evidence_dir(TOOL_NAME)
    report_path, iocs_path = write_report(
        out_dir, suspicious, stats, iocs, sources, since, until)

    print_summary(stats, iocs)
    print(f"Report: {report_path}")
    print(f"IOCs:   {iocs_path}")
    if stats['suspicious'] > 0:
        fx.hit_flash(f"{stats['suspicious']} suspicious log line(s) -- see the timeline")
        print(fx.paint("log-hunter VERDICT: SUSPICIOUS ACTIVITY FOUND", "red"))
    else:
        print(fx.paint("log-hunter VERDICT: NO VULN FOUND IN LAB", "green"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
