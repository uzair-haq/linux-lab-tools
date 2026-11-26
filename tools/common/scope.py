#!/usr/bin/env python3
"""
scope.py -- THE scope lock for every lab tool.
================================================
Linux only. Python 3 stdlib only. CLI only.

Every other tool in this repo MUST import this file and call
check_url_or_exit(url) BEFORE making any network request.

Rules (hard, no exceptions):
  * Allowed ONLY if the host is:
      - localhost
      - 127.0.0.1 / any 127.x.x.x (loopback)
      - any IP in 172.20.0.0/16 (the Docker labnet)
    OR the full URL / host:port appears in scope.txt
  * Everything else is OUT OF SCOPE -- LAB ONLY.
  * Empty host is NEVER allowed.
  * Missing scheme is treated as http:// (so "localhost:3000" works).

MAX aggressive is the DEFAULT for the tools that use this module.
--safe is the optional gentle mode. auto_threads() reflects that:
  * MAX  : 100 threads, but 20 if the machine has < 8 GB RAM
           (Uzzy's Kali laptop has ~7.4 GB, so it gets 20)
  * safe : 10 threads

Usage in another tool:
    import sys
    sys.path.insert(0, "tools/common")   # or wherever scope.py lives
    from scope import check_url_or_exit, evidence_dir, auto_threads

    check_url_or_exit(target_url)   # exits(1) if out of scope, before any request
"""

import ipaddress
import os
import sys
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

# Repo root = linux-lab-tools/  (scope.py is tools/common/scope.py)
REPO_ROOT = Path(__file__).resolve().parents[2]

# Docker lab network -- see docker/docker-compose.*.yml
LAB_NETWORK = ipaddress.ip_network("172.20.0.0/16")

# Where to look for scope.txt when no explicit file is given, in order.
# NOTE: the last entry is the shipped example, so a fresh checkout
# (no scope.txt yet) still allows the local lab targets by default.
_SCOPE_SEARCH_ORDER = [
    Path.cwd() / "scope.txt",
    Path.cwd().parent / "scope.txt",
    Path.cwd().parent.parent / "scope.txt",
    Path.home() / "lab" / "scope.txt",
    REPO_ROOT / "scope.example.txt",
]


def _find_scope_file(scope_file=None):
    """Return the scope file to read, or None if none exists."""
    if scope_file is not None:
        p = Path(scope_file)
        return p if p.is_file() else p  # caller handles a missing explicit file
    for candidate in _SCOPE_SEARCH_ORDER:
        if candidate.is_file():
            return candidate
    return None


def load_scope(scope_file=None):
    """Read scope.txt and return a set of entries.

    Strips whitespace and ignores blank lines and comment lines
    (lines starting with '#', and trailing ' # ...' comments).
    Returns an empty set if no scope file is found.
    """
    path = _find_scope_file(scope_file)
    if path is None or not path.is_file():
        return set()

    entries = set()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            continue
        # Trailing comment, e.g. "http://localhost:3000  # Juice Shop"
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if line:
            entries.add(line)
    return entries


def _host_port(parsed):
    """Return 'host' or 'host:port' for a parsed URL, port only if explicit."""
    host = parsed.hostname or ""
    if parsed.port:
        return f"{host}:{parsed.port}"
    return host


def is_allowed_url(url, scope_file=None):
    """True ONLY for lab targets. Everything else is False.

    Allowed:
      * hostname == localhost
      * hostname is 127.0.0.1 / any 127.x.x.x
      * hostname is an IP in 172.20.0.0/16 (Docker labnet)
      * the full URL, host:port, or host appears in the scope file
    Never allowed: empty / missing host, unparseable URL.
    Missing scheme is assumed to be http://.
    """
    if url is None:
        return False
    url_str = str(url).strip()
    if not url_str:
        return False

    # Handle missing scheme by assuming http://
    if "://" not in url_str:
        url_str = "http://" + url_str

    try:
        parsed = urlparse(url_str)
    except Exception:
        return False

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False  # Never allow empty host.

    # 1) localhost
    if hostname == "localhost":
        return True

    # 2) Loopback 127.x.x.x and Docker labnet 172.20.0.0/16
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_loopback:  # covers 127.0.0.0/8 and ::1
            return True
        if ip in LAB_NETWORK:
            return True
        # A numeric IP that is neither loopback nor labnet: not allowed
        # unless it is explicitly listed in scope.txt (checked below).
    except ValueError:
        # Not an IP address -- it is a hostname. Only "localhost"
        # (handled above) is allowed outright; anything else needs
        # an explicit scope.txt entry (checked below).
        pass

    # 3) Explicit scope.txt entry: full URL, host:port, or host.
    scope = load_scope(scope_file)
    if not scope:
        return False

    scope_lower = {entry.strip().lower() for entry in scope if entry.strip()}

    # Full URL as typed (with scheme added above if it was missing).
    if url_str.lower() in scope_lower:
        return True
    # Full URL without a trailing slash.
    if url_str.lower().rstrip("/") in scope_lower:
        return True

    # host:port and host, derived from both the URL and each scope entry.
    host_port = _host_port(parsed).lower()
    if host_port in scope_lower or hostname in scope_lower:
        return True

    for entry in scope_lower:
        entry_url = entry if "://" in entry else "http://" + entry
        try:
            entry_parsed = urlparse(entry_url)
        except Exception:
            continue
        entry_host = (entry_parsed.hostname or "").strip().lower()
        if not entry_host:
            continue
        if entry_host == hostname:
            return True
        if _host_port(entry_parsed).lower() == host_port:
            return True

    return False


def check_url_or_exit(url, scope_file=None):
    """Exit(1) BEFORE any network request if the URL is out of scope.

    Prints "OUT OF SCOPE -- LAB ONLY" to stderr. No exceptions.
    Call this as the very first thing after reading the target URL.
    """
    if not is_allowed_url(url, scope_file=scope_file):
        print("OUT OF SCOPE — LAB ONLY", file=sys.stderr)
        print(f"Refused target (not a lab host): {url}", file=sys.stderr)
        print("Lab targets only: localhost, 127.x.x.x, 172.20.0.0/16, "
              "or a host listed in scope.txt", file=sys.stderr)
        sys.exit(1)


def evidence_dir(tool_name, base=None):
    """Create and return ./evidence/YYYY-MM-DD-<tool_name>/.

    Relative to the current working directory by default.
    Falls back to ~/lab/evidence/... if the cwd location cannot
    be created (e.g. read-only directory).
    """
    today = date.today().isoformat()  # YYYY-MM-DD
    folder_name = f"{today}-{tool_name}"
    if base is not None:
        primary = Path(base) / folder_name
    else:
        primary = Path.cwd() / "evidence" / folder_name
    try:
        primary.mkdir(parents=True, exist_ok=True)
        return primary
    except OSError:
        fallback = Path.home() / "lab" / "evidence" / folder_name
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _mem_total_gb():
    """Total RAM in GB from /proc/meminfo, or None if unreadable."""
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    # e.g. "MemTotal:        8124896 kB"
                    parts = line.split()
                    kb = int(parts[1])
                    return kb / (1024 * 1024)
    except (OSError, ValueError, IndexError):
        return None
    return None


def is_safe_mode():
    """True if --safe was passed on the command line or LAB_SAFE=1."""
    if "--safe" in sys.argv:
        return True
    if os.environ.get("LAB_SAFE", "").strip() in ("1", "true", "yes"):
        return True
    return False


def auto_threads():
    """Thread count for this machine and mode.

    MAX (default): 100 threads, lowered to 20 if RAM is < 8 GB
                   (Uzzy's Kali laptop is ~7.4 GB, so MAX = 20 there).
    safe (--safe): 10 threads.
    """
    if is_safe_mode():
        return 10
    mem_gb = _mem_total_gb()
    if mem_gb is not None and mem_gb < 8:
        return 20
    return 100


if __name__ == "__main__":
    # Self-test: run with `python3 tools/common/scope.py`
    # Must show localhost allowed and example.com refused.
    # No network request is made here -- these are pure string/IP checks.
    tests = [
        ("http://localhost:3000", True),
        ("http://localhost:8080", True),
        ("http://127.0.0.1:5000", True),
        ("http://127.0.0.1", True),
        ("localhost:3000", True),              # missing scheme -> http://
        ("http://172.20.0.5:3000", True),     # Docker labnet
        ("http://172.20.10.20/", True),       # Docker labnet
        ("https://example.com", False),
        ("http://example.com", False),
        ("https://google.com", False),
        ("http://192.168.1.1/", False),       # not labnet, not loopback
        ("http://8.8.8.8/", False),
        ("", False),
        ("http://", False),                   # empty host
    ]
    failed = 0
    print("scope.py self-test")
    print(f"  repo root : {REPO_ROOT}")
    print(f"  scope file: {_find_scope_file()}")
    print(f"  scope entries: {sorted(load_scope())}")
    print(f"  auto_threads(): {auto_threads()} "
          f"({'safe' if is_safe_mode() else 'MAX'})")
    for target, expected in tests:
        got = is_allowed_url(target)
        status = "OK  " if got == expected else "FAIL"
        if got != expected:
            failed += 1
        print(f"  [{status}] {target!r:32} allowed={got} expected={expected}")

    # check_url_or_exit must refuse example.com (catch the SystemExit).
    try:
        check_url_or_exit("https://example.com")
        print("  [FAIL] check_url_or_exit did NOT exit for example.com")
        failed += 1
    except SystemExit as exc:
        if exc.code == 1:
            print("  [OK  ] check_url_or_exit('https://example.com') "
                  "exited 1 as required")
        else:
            print(f"  [FAIL] check_url_or_exit exited with {exc.code}, want 1")
            failed += 1

    if failed:
        print(f"SELF-TEST FAILED: {failed} check(s) failed")
        sys.exit(1)
    print("SELF-TEST PASSED: localhost allowed, example.com refused")
