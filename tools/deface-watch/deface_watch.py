#!/usr/bin/env python3
"""
deface_watch.py — Defacement detector for Uzzy's Linux pentest lab.
=====================================================================
Watches your OWN lab website (localhost / 172.20.0.0/16 only) and shouts
the moment something changes — that is how you catch a defacement, like
real DFIR blue-team work.

What it watches:
  * The homepage URL — hashes the HTML it returns, every interval.
  * Every file under --watch-dir (your web root: templates, uploads,
    index.html...). Hashes each file, spots changed / new / deleted files.
  * NEW files appearing in the web root get a special alert — a new
    .php file nobody put there is the classic sign of a dropped shell.

Modes:
  * Default = MAX aggressive: checks every 1 second, loud alerts.
  * --safe  = gentle mode: checks every 5 seconds.
  * --once  = single check, then exit (good for testing).
  * --dry-run = print what WOULD be watched, hash local files once,
    do NO network request, exit 0. Scope is still checked first.

Lab proof only. HARD SCOPE LOCK: any URL that is not localhost /
127.0.0.1 / 172.20.0.0/16 is refused BEFORE any request is made.

Linux only. Python 3, stdlib only (urllib, hashlib, ctypes for inotify).
No pip installs, no GUI, CLI only.

Examples:
  python3 deface_watch.py --url http://localhost:5000 --once
  python3 deface_watch.py --url http://localhost:5000 --watch-dir ./shop --log ./shop/access.log
  python3 deface_watch.py --url http://localhost:5000 --watch-dir ./shop --safe
  python3 deface_watch.py --url http://localhost:5000 --dry-run
"""

import argparse
import ctypes
import hashlib
import os
import select
import sys
import time
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Scope lock — import the shared helper if it exists, else fall back to a
# small inline check with the EXACT same rules and the same message.
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from common.scope import check_url_or_exit, evidence_dir, auto_threads
except Exception:  # scope.py not built yet / import failed — inline fallback
    def check_url_or_exit(url, scope_file=None):
        """Allow ONLY localhost / 127.0.0.1 / 172.20.0.0/16. Exit 1 otherwise."""
        host = (urlparse(url).hostname or "").lower()
        allowed = False
        if host in ("localhost", "127.0.0.1", "::1"):
            allowed = True
        elif host.startswith("172.20."):
            try:
                third = int(host.split(".")[2])
                allowed = 0 <= third <= 255
            except (IndexError, ValueError):
                allowed = False
        if not allowed:
            print("OUT OF SCOPE — LAB ONLY")
            print(f"Refused URL: {url}")
            print("Lab targets only: localhost, 127.0.0.1, 172.20.0.0/16.")
            sys.exit(1)

    def evidence_dir(tool_name):
        """Evidence folder: ./evidence/YYYY-MM-DD-<tool>/ relative to cwd."""
        folder = Path.cwd() / "evidence" / f"{date.today().isoformat()}-{tool_name}"
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def auto_threads():
        """Sensible thread count for a small laptop (not used much here,
        but kept so every lab tool shares the same helper)."""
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

TOOL_NAME = "deface-watch"

# inotify event masks (from <sys/inotify.h>) — used only if libc has inotify.
IN_MODIFY = 0x00000002
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_file(path):
    """SHA-256 hash of a file, read in chunks (safe for big files)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    """SHA-256 hash of bytes (used for downloaded HTML)."""
    return hashlib.sha256(data).hexdigest()


def fetch_url(url, timeout=5):
    """Download a URL and return (status_code, body_bytes).

    Uses requests if it happens to be installed, else stdlib urllib.
    Called ONLY after the scope check has passed.
    """
    try:
        import requests  # noqa: F401  (optional, never installed by us)
        resp = requests.get(url, timeout=timeout)
        return resp.status_code, resp.content
    except ImportError:
        pass
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "deface-watch/lab"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def snapshot_dir(watch_dir):
    """Hash every file under watch_dir. Returns {relative_path: sha256}."""
    snap = {}
    for path in sorted(Path(watch_dir).rglob("*")):
        if path.is_file():
            try:
                snap[str(path.relative_to(watch_dir))] = sha256_file(path)
            except (OSError, PermissionError) as e:
                print(f"[!] Could not read {path}: {e}")
    return snap


def tail_lines(log_path, n=50):
    """Last n lines of a log file (empty list if the file is missing)."""
    try:
        with open(log_path, "r", errors="replace") as f:
            lines = f.readlines()
        return lines[-n:]
    except OSError:
        return []


# ---------------------------------------------------------------------------
# inotify watcher (Linux, via libc + ctypes). Optional: if anything about it
# fails, we simply fall back to polling with hashlib — nothing breaks.
# ---------------------------------------------------------------------------
class InotifyWatcher:
    """Watches a directory tree for create/modify/delete/move events."""

    def __init__(self, root):
        self.root = Path(root)
        self.libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self.fd = self.libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError("inotify_init1 failed")
        self.watches = {}  # wd -> directory path
        mask = IN_MODIFY | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO
        for d in [self.root] + [p for p in self.root.rglob("*") if p.is_dir()]:
            wd = self.libc.inotify_add_watch(self.fd, os.fsencode(str(d)), mask)
            if wd >= 0:
                self.watches[wd] = str(d)

    def wait(self, timeout):
        """Wait up to `timeout` seconds. Returns list of (kind, full_path)."""
        events = []
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return events
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            return events
        i = 0
        while i + 16 <= len(data):
            wd, mask, _cookie, name_len = (
                int.from_bytes(data[i:i + 4], "little"),
                int.from_bytes(data[i + 4:i + 8], "little"),
                int.from_bytes(data[i + 8:i + 12], "little"),
                int.from_bytes(data[i + 12:i + 16], "little"),
            )
            name = data[i + 16:i + 16 + name_len].split(b"\x00")[0].decode("utf-8", "replace")
            i += 16 + name_len
            base = self.watches.get(wd, str(self.root))
            full = os.path.join(base, name) if name else base
            if mask & IN_CREATE or mask & IN_MOVED_TO:
                events.append(("created", full))
            elif mask & IN_DELETE or mask & IN_MOVED_FROM:
                events.append(("deleted", full))
            elif mask & IN_MODIFY:
                events.append(("modified", full))
            # New sub-directory? Start watching it too.
            if (mask & IN_CREATE) and (mask & IN_ISDIR):
                try:
                    wd2 = self.libc.inotify_add_watch(
                        self.fd, os.fsencode(full),
                        IN_MODIFY | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)
                    if wd2 >= 0:
                        self.watches[wd2] = full
                except OSError:
                    pass
        return events

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Alert + evidence handling
# ---------------------------------------------------------------------------
class Watcher:
    def __init__(self, url, watch_dir, log_path, out_dir):
        self.url = url
        self.watch_dir = Path(watch_dir) if watch_dir else None
        self.log_path = log_path
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.report_path = self.out_dir / "report.md"
        self.log_file = self.out_dir / "deface-watch.log"
        self.alerts = []          # list of dicts, for the final report
        self.checks = 0
        self._log_fh = open(self.log_file, "a", encoding="utf-8")

    def log(self, msg):
        """Write one line to the run log AND print it."""
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line)
        self._log_fh.write(line + "\n")
        self._log_fh.flush()

    def alert(self, title, detail, before_html=None, after_html=None,
              changed_files=None):
        """Loud alert + save evidence (before/after HTML, changed files,
        last 50 log lines) + record it for report.md."""
        stamp = time.strftime("%H:%M:%S")
        self.alerts.append({"time": stamp, "title": title, "detail": detail})
        fx.hit_flash(title)
        print()
        print("=" * 60)
        print(f"!!! ALERT [{stamp}] — {title} !!!")
        print(detail)
        print("=" * 60)
        print()
        self._log_fh.write(f"ALERT [{stamp}] {title}: {detail}\n")
        self._log_fh.flush()

        # Save before/after homepage HTML, if we have both versions.
        if before_html is not None:
            (self.out_dir / "before.html").write_bytes(before_html)
        if after_html is not None:
            (self.out_dir / "after.html").write_bytes(after_html)

        # Save the list of changed files for this alert.
        if changed_files:
            with open(self.out_dir / "changed_files.txt", "a",
                      encoding="utf-8") as f:
                f.write(f"\n--- {stamp} — {title} ---\n")
                for item in changed_files:
                    f.write(f"{item}\n")

        # Grab the last 50 lines of the log file, if one was given.
        if self.log_path:
            lines = tail_lines(self.log_path, 50)
            if lines:
                with open(self.out_dir / "last_log_lines.txt", "a",
                          encoding="utf-8") as f:
                    f.write(f"\n--- {stamp} — {title} — last 50 lines of "
                            f"{self.log_path} ---\n")
                    f.writelines(lines)
                self.log(f"Saved last 50 log lines to last_log_lines.txt")
            else:
                self.log(f"[!] Log file not found / empty: {self.log_path}")

        self.write_report()

    def write_report(self):
        """(Re)write the Markdown report in the evidence folder."""
        lines = [
            "# deface-watch report",
            "",
            f"- Target URL: `{self.url}`",
            f"- Watch dir: `{self.watch_dir or '(none)'}`",
            f"- Log file: `{self.log_path or '(none)'}`",
            f"- Checks done: {self.checks}",
            f"- Alerts: {len(self.alerts)}",
            "",
        ]
        if not self.alerts:
            lines.append("No changes detected. Homepage and files are clean.")
        else:
            lines.append("## Alerts")
            lines.append("")
            for a in self.alerts:
                lines.append(f"### {a['time']} — {a['title']}")
                lines.append("")
                lines.append(a["detail"])
                lines.append("")
            lines.append("Evidence saved in this folder: `before.html` / "
                         "`after.html` (homepage versions), "
                         "`changed_files.txt`, `last_log_lines.txt`.")
        self.report_path.write_text("\n".join(lines), encoding="utf-8")

    def close(self):
        self.write_report()
        self._log_fh.close()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    # Line-buffered stdout: alerts appear immediately even when output is
    # redirected to a file (otherwise Python block-buffers and alerts look
    # "late" in the log).
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    p = argparse.ArgumentParser(
        description="Defacement detector for your own lab website "
                    "(localhost / 172.20.0.0/16 only). MAX aggressive by default.")
    p.add_argument("--url", required=True,
                   help="Lab homepage URL, e.g. http://localhost:5000")
    p.add_argument("--watch-dir",
                   help="Web root to watch, e.g. ./shop (templates, uploads, index.html)")
    p.add_argument("--log",
                   help="Log file to grab the last 50 lines from on alert, "
                        "e.g. /var/log/apache2/access.log")
    p.add_argument("--interval", type=float, default=None,
                   help="Seconds between checks (default: 1 in MAX, 5 in --safe)")
    p.add_argument("--once", action="store_true",
                   help="Single check, then exit (for testing)")
    p.add_argument("--max", dest="mode_max", action="store_true",
                   help="MAX aggressive mode (default)")
    p.add_argument("--safe", dest="mode_safe", action="store_true",
                   help="Gentle mode: slower checks")
    p.add_argument("--dry-run", action="store_true",
                   help="Print what WOULD be watched, hash local files once, "
                        "no network request, exit 0")
    p.add_argument("--scope-file",
                   help="Optional scope file passed to the scope checker")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI colors")
    p.add_argument("--no-fx", action="store_true",
                   help="Disable animations (banner/spinner/progress)")
    args = p.parse_args()

    # MAX is the default. --safe switches to gentle mode.
    aggressive = not args.mode_safe
    interval = args.interval
    if interval is None:
        interval = 1.0 if aggressive else 5.0

    # ---- HARD SCOPE LOCK: before ANY request, even in --dry-run. ----
    check_url_or_exit(args.url, args.scope_file)

    fx.configure_fx(no_color=args.no_color, no_fx=args.no_fx)
    fx.banner("DEFACE-WATCH", "homepage + web root watcher  //  lab only")

    out_dir = evidence_dir(TOOL_NAME)
    mode = "MAX" if aggressive else "SAFE"
    print(f"deface-watch [{mode}] — target: {args.url}")
    print(f"Evidence folder: {out_dir}")
    if args.watch_dir:
        print(f"Watch dir: {args.watch_dir}")
    if args.log:
        print(f"Log file on alert: {args.log}")
    print(f"Check interval: {interval}s   (threads available: {auto_threads()})")

    # ---- Dry run: describe the plan, hash local files once, no network. --
    if args.dry_run:
        print()
        print("[dry-run] WOULD watch:")
        print(f"  - Homepage URL content hash: {args.url} (NOT fetched in dry-run)")
        if args.watch_dir:
            if Path(args.watch_dir).is_dir():
                snap = snapshot_dir(args.watch_dir)
                print(f"  - {len(snap)} file(s) under {args.watch_dir}")
                for rel, h in list(snap.items())[:10]:
                    print(f"      {rel}  sha256={h[:16]}...")
                if len(snap) > 10:
                    print(f"      ... and {len(snap) - 10} more")
            else:
                print(f"  - watch-dir {args.watch_dir} does not exist "
                      "(would warn, not crash)")
        else:
            print("  - (no --watch-dir given, URL only)")
        if args.log:
            print(f"  - On alert, would grab last 50 lines of {args.log}")
        print(f"  - Interval {interval}s, mode {mode}, --once={args.once}")
        print("[dry-run] Done. No network request made, no files changed.")
        return 0

    watcher = Watcher(args.url, args.watch_dir, args.log, out_dir)

    # ---- Baseline: one homepage fetch + one full directory snapshot. ----
    try:
        status, body = fetch_url(args.url)
        prev_body, prev_hash = body, sha256_bytes(body)
        watcher.log(f"Baseline homepage: HTTP {status}, "
                    f"{len(body)} bytes, sha256={prev_hash[:16]}...")
    except Exception as e:
        watcher.log(f"[!] Could not fetch homepage for baseline: {e}")
        prev_body, prev_hash = None, None

    prev_snap = {}
    if watcher.watch_dir:
        if watcher.watch_dir.is_dir():
            prev_snap = snapshot_dir(watcher.watch_dir)
            watcher.log(f"Baseline watch-dir: {len(prev_snap)} file(s) hashed.")
        else:
            watcher.log(f"[!] Watch dir does not exist: {watcher.watch_dir}")

    # ---- Optional inotify (instant events) — polling still runs anyway. --
    inot = None
    if watcher.watch_dir and watcher.watch_dir.is_dir():
        try:
            inot = InotifyWatcher(watcher.watch_dir)
            watcher.log("inotify active: file events arrive instantly "
                        "(polling still runs as backup).")
        except Exception as e:
            watcher.log(f"inotify unavailable ({e}) — using polling only.")

    watcher.write_report()
    if args.once:
        watcher.log("Single check done (--once). No changes vs baseline "
                    "(baseline IS this check). Exiting.")
        watcher.close()
        _n_once = len(watcher.alerts)
        if _n_once > 0:
            print(fx.paint(f"deface-watch VERDICT: DEFACEMENT SIGNALS -- {_n_once} alert(s)", "red"))
        else:
            print(fx.paint("deface-watch VERDICT: CLEAN -- no changes detected", "green"))
        return 0

    print("Watching... press Ctrl+C to stop cleanly.")
    try:
        while True:
            # Wait `interval` seconds; inotify events (if any) wake us early.
            if inot is not None:
                events = inot.wait(interval)
                for kind, full in events:
                    watcher.log(f"inotify event: {kind}: {full}")
            else:
                time.sleep(interval)

            watcher.checks += 1

            # 1) Homepage hash — the fastest defacement signal.
            try:
                status, body = fetch_url(args.url)
                h = sha256_bytes(body)
                if prev_hash is not None and h != prev_hash:
                    watcher.alert(
                        "HOMEPAGE CHANGED — possible defacement",
                        f"Homepage hash changed!\n"
                        f"Before: sha256={prev_hash}\n"
                        f"After:  sha256={h}\n"
                        f"HTTP {status}, {len(body)} bytes. "
                        f"Compare before.html vs after.html in the evidence folder.",
                        before_html=prev_body, after_html=body)
                    prev_body, prev_hash = body, h
                else:
                    prev_hash = h
                    prev_body = body
            except Exception as e:
                watcher.log(f"[!] Homepage fetch failed this round: {e}")

            # 2) File hashes under the web root.
            if watcher.watch_dir and watcher.watch_dir.is_dir():
                snap = snapshot_dir(watcher.watch_dir)
                changed, added, deleted = [], [], []
                for rel, h in snap.items():
                    if rel not in prev_snap:
                        added.append(rel)
                    elif prev_snap[rel] != h:
                        changed.append(rel)
                for rel in prev_snap:
                    if rel not in snap:
                        deleted.append(rel)

                if added:
                    watcher.alert(
                        "NEW FILE(S) IN WEB ROOT — possible shell drop",
                        "Files appeared that were not in the baseline:\n"
                        + "\n".join(f"  + {a}" for a in added)
                        + "\nA new .php / script file in the web root is the "
                          "classic sign of an uploaded shell. Check it NOW.",
                        changed_files=[f"NEW: {a}" for a in added])
                if changed:
                    watcher.alert(
                        "FILE(S) MODIFIED IN WEB ROOT",
                        "Changed files:\n"
                        + "\n".join(f"  ~ {c}" for c in changed),
                        changed_files=[f"MODIFIED: {c}" for c in changed])
                if deleted:
                    watcher.alert(
                        "FILE(S) DELETED FROM WEB ROOT",
                        "Deleted files:\n"
                        + "\n".join(f"  - {d}" for d in deleted),
                        changed_files=[f"DELETED: {d}" for d in deleted])
                prev_snap = snap

    except KeyboardInterrupt:
        print()
        watcher.log("Stopped by Ctrl+C — writing final report.")
    finally:
        if inot is not None:
            inot.close()
        watcher.close()

    print(f"Done. {watcher.checks} checks, {len(watcher.alerts)} alert(s).")
    print(f"Report: {watcher.report_path}")
    _n = len(watcher.alerts)
    if _n > 0:
        print(fx.paint(f"deface-watch VERDICT: DEFACEMENT SIGNALS -- {_n} alert(s)", "red"))
    else:
        print(fx.paint("deface-watch VERDICT: CLEAN -- no changes detected", "green"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
