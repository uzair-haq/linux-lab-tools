#!/usr/bin/env python3
"""fx.py -- the shared visual layer for the lab tools. sqlmap / nmap / hydra
vibe, lab only.

Linux only. Python 3 STDLIB ONLY -- no colorama, no rich, no tqdm, no pip
installs. CLI only.

What it gives every tool:
  * banner(title, subtitle) -- big ASCII block-letter banner with a
    green -> cyan gradient, plus an optional skull mark (dedsec).
    Printed in one go, no slow per-line sleeps.
  * typewriter(text) -- typewriter effect for short lines only
    (taglines, verdicts). Instant when animations are off.
  * Spinner -- threaded hacker spinner (braille + |/-\\ + clock faces),
    shows the live module name, e.g. "[lab-sqli-tester] testing...".
  * ProgressBar -- live in-place bar: `[xss] [####----] 45/212 (21%)`
    plus rate + ETA. One line, carriage return, never a line per request.
    When output is piped it prints a plain milestone line every 25%
    instead, so dedsec can stream it live.
  * ok() / hit() / warn() / info() / fail() -- classic hacking-tool tags:
    [+] green, [!] red, [~] yellow, [*] cyan, [x] red.
  * hit_flash(text) -- bold red >>> flash when a vuln is found.
  * section(title) -- bordered animated section header per module.
  * verdict_box(verdict) -- big bordered verdict at the end.
  * matrix_line() -- a very short (~1s) green-char rain intro, dedsec only.

Safety rules (the important part):
  * Colors are ON only on a real terminal, unless --no-color or the
    NO_COLOR env var says no. Piped output is always plain text.
  * Animations are ON only on a real terminal, unless --no-fx.
  * --no-fx means: no animations at all (spinner / bar / typewriter /
    matrix all silent), plain fast output. Colors stay unless --no-color.
  * Animations NEVER slow the attacks: no sleep() inside payload loops,
    progress redraws at most ~10x/second.
  * Every helper no-ops cleanly when disabled: plain text, no escape
    codes, no spinner threads left running.

Usage in a tool (after the scope import, AFTER check_url_or_exit):
    from common.fx import configure_fx, banner, ProgressBar, Spinner
    configure_fx(no_color=args.no_color, no_fx=args.no_fx)
    banner("LAB-XSS-TESTER", "reflected + stored XSS  //  lab only")

    bar = ProgressBar(total=len(jobs), label="xss")
    for fut in as_completed(futures):
        ... results.append(fut.result())
        bar.update(len(results))
    bar.finish()

If fx.py is missing, tools fall back to a tiny plain stub (defined in each
tool) so they still work exactly as before -- only the pretty output goes.
"""

import os
import random
import shutil
import sys
import threading
import time

# ---------------------------------------------------------------------------
# Global state -- set once per run by configure_fx().
# ---------------------------------------------------------------------------
_COLORS = False   # ANSI colors on?
_ANIM = False     # animations on? (spinner / bar / typewriter / matrix)
_NO_FX = False    # --no-fx was passed (kills animations even on a tty)
_CONFIGURED = False


def configure_fx(no_color=False, no_fx=False):
    """Call once after parsing args (and AFTER the scope check).

    Colors: on only on a real terminal, unless --no-color or NO_COLOR.
    Animations: on only on a real terminal, unless --no-fx.
    Safe to call twice; the last call wins.
    """
    global _COLORS, _ANIM, _NO_FX, _CONFIGURED
    try:
        tty = sys.stdout.isatty()
    except Exception:
        tty = False
    _NO_FX = bool(no_fx)
    _COLORS = bool(tty and not no_color and os.environ.get("NO_COLOR") is None)
    _ANIM = bool(tty and not no_fx)
    _CONFIGURED = True


def colors_enabled():
    """True when ANSI colors may be used right now."""
    if not _CONFIGURED:
        # Never configured (e.g. imported by a test): auto-detect, plain
        # when piped, colors only on a tty.
        try:
            return bool(sys.stdout.isatty()
                        and os.environ.get("NO_COLOR") is None)
        except Exception:
            return False
    return _COLORS


def fx_enabled():
    """True when animations may run right now (tty + no --no-fx)."""
    if not _CONFIGURED:
        try:
            return bool(sys.stdout.isatty())
        except Exception:
            return False
    return _ANIM


# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------
_CODES = {
    "green": "\033[32m",
    "red": "\033[31m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "magenta": "\033[35m",
    "blue": "\033[34m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "bold_red": "\033[1;31m",
    "bold_green": "\033[1;32m",
    "reset": "\033[0m",
}

# 256-color gradient stops, bright green -> cyan (for the banner rows).
_GRADIENT = [46, 47, 48, 49, 50, 51]


def paint(text, color):
    """Wrap text in an ANSI color, or return it unchanged when colors
    are off. The TEXT never changes -- only the wrapping does."""
    if not colors_enabled() or color not in _CODES:
        return text
    return f"{_CODES[color]}{text}{_CODES['reset']}"


def paint256(text, code):
    """Wrap text in a 256-color code (banner gradient). Plain when off."""
    if not colors_enabled():
        return text
    return f"\033[38;5;{code}m{text}\033[0m"


# ---------------------------------------------------------------------------
# Block-letter font (5 rows x 5 cols per glyph) for the banner.
# ---------------------------------------------------------------------------
_FONT = {
    "A": [" ### ", "#   #", "#####", "#   #", "#   #"],
    "B": ["#### ", "#   #", "#### ", "#   #", "#### "],
    "C": [" ####", "#    ", "#    ", "#    ", " ####"],
    "D": ["#### ", "#   #", "#   #", "#   #", "#### "],
    "E": ["#####", "#    ", "#### ", "#    ", "#####"],
    "F": ["#####", "#    ", "#### ", "#    ", "#    "],
    "G": [" ####", "#    ", "#  ##", "#   #", " ####"],
    "H": ["#   #", "#   #", "#####", "#   #", "#   #"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "#####"],
    "J": ["  ###", "   # ", "   # ", "#  # ", " ##  "],
    "K": ["#   #", "#  # ", "###  ", "#  # ", "#   #"],
    "L": ["#    ", "#    ", "#    ", "#    ", "#####"],
    "M": ["#   #", "## ##", "# # #", "#   #", "#   #"],
    "N": ["#   #", "##  #", "# # #", "#  ##", "#   #"],
    "O": [" ### ", "#   #", "#   #", "#   #", " ### "],
    "P": ["#### ", "#   #", "#### ", "#    ", "#    "],
    "Q": [" ### ", "#   #", "#   #", "#  ##", " ## #"],
    "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
    "S": [" ####", "#    ", " ### ", "    #", "#### "],
    "T": ["#####", "  #  ", "  #  ", "  #  ", "  #  "],
    "U": ["#   #", "#   #", "#   #", "#   #", " ### "],
    "V": ["#   #", "#   #", "#   #", "#   #", "  #  "],
    "W": ["#   #", "#   #", "# # #", "## ##", "#   #"],
    "X": ["#   #", " # # ", "  #  ", " # # ", "#   #"],
    "Y": ["#   #", " # # ", "  #  ", "  #  ", "  #  "],
    "Z": ["#####", "   # ", "  #  ", " #   ", "#####"],
    "0": [" ### ", "#  ##", "# # #", "##  #", " ### "],
    "1": ["  #  ", " ##  ", "  #  ", "  #  ", "#####"],
    "2": [" ### ", "#   #", "   # ", "  #  ", "#####"],
    "3": ["#### ", "    #", " ### ", "    #", "#### "],
    "4": ["   # ", "  ## ", " # # ", "#####", "   # "],
    "5": ["#####", "#    ", "#### ", "    #", "#### "],
    "6": [" ### ", "#    ", "#### ", "#   #", " ### "],
    "7": ["#####", "   # ", "  #  ", " #   ", " #   "],
    "8": [" ### ", "#   #", " ### ", "#   #", " ### "],
    "9": [" ### ", "#   #", " ####", "    #", " ### "],
    "-": ["     ", "     ", "#####", "     ", "     "],
    ".": ["     ", "     ", "     ", "     ", "  #  "],
    "_": ["     ", "     ", "     ", "     ", "#####"],
    "/": ["    #", "   # ", "  #  ", " #   ", "#    "],
    " ": ["     ", "     ", "     ", "     ", "     "],
    "?": [" ### ", "#   #", "  ## ", "     ", "  #  "],
}

_SKULL = [
    "   .--.   ",
    "  ( o)(o )",
    "   \\ -- / ",
    "    '--'  ",
]


def _render_block(title):
    """Render title in block letters. Returns (rows, width)."""
    title = (title or "?").upper()
    glyphs = [_FONT.get(ch, _FONT["?"]) for ch in title]
    try:
        term_w = shutil.get_terminal_size(fallback=(80, 24)).columns
    except Exception:
        term_w = 80
    # One space between glyphs when it fits, none when it doesn't.
    sep = " " if len(title) * 6 - 1 <= max(term_w, 40) else ""
    rows = []
    for r in range(5):
        rows.append(sep.join(g[r] for g in glyphs).rstrip())
    return rows, max((len(row) for row in rows), default=0)


def banner(title, subtitle=None, skull=False):
    """Big ASCII block-letter banner, green -> cyan gradient, printed in
    one go (fast, no per-line sleeps). Plain block letters when colors
    are off. `skull=True` adds the little DedSec skull mark."""
    rows, _width = _render_block(title)
    out = []
    n = max(len(rows) - 1, 1)
    for i, row in enumerate(rows):
        code = _GRADIENT[int(i * (len(_GRADIENT) - 1) / n)]
        out.append(paint256(row, code))
    if skull:
        for line in _SKULL:
            out.append(paint(line, "magenta"))
    if subtitle:
        out.append(paint(subtitle, "dim"))
    print("\n".join(out))
    sys.stdout.flush()


def typewriter(text, speed=0.02, color=None):
    """Typewriter effect for SHORT lines only (taglines, verdicts).
    Instant print when animations are off -- never slows a run."""
    if not fx_enabled():
        print(paint(text, color) if color else text)
        return
    for ch in text:
        sys.stdout.write(paint(ch, color) if color else ch)
        sys.stdout.flush()
        time.sleep(speed)
    sys.stdout.write("\n")
    sys.stdout.flush()


def matrix_line(chars="01<>/\\|#$%&@*+=~", width=60, frames=8, delay=0.12):
    """A very short (~1s) green-char rain intro. dedsec only.
    Skipped entirely when animations are off."""
    if not fx_enabled():
        return
    rng = random.Random()
    for _ in range(frames):
        line = "".join(rng.choice(chars) for _ in range(width))
        sys.stdout.write("\r" + paint(line, "green"))
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write("\r" + " " * width + "\r")
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# Status tags -- the classic hacking-tool style.
# ---------------------------------------------------------------------------
def _tag(tag, text, color):
    print(paint(f"[{tag}] {text}", color))
    sys.stdout.flush()


def ok(text):
    """[+] green -- clean / success."""
    _tag("+", text, "green")


def hit(text):
    """[!] red -- a finding / vulnerability."""
    _tag("!", text, "red")


def warn(text):
    """[~] yellow -- warning / partial."""
    _tag("~", text, "yellow")


def info(text):
    """[*] cyan -- info / running step."""
    _tag("*", text, "cyan")


def fail(text):
    """[x] red -- failed / error."""
    _tag("x", text, "red")


def hit_flash(text):
    """When a vuln is found: bold red >>> flash so it jumps out.
    Three short lines, plain text when colors are off."""
    bar = ">" * 24
    print(paint(bar, "red"))
    print(paint(f">>> {text} <<<", "bold_red"))
    print(paint(bar, "red"))
    sys.stdout.flush()


def section(title, subtitle=None):
    """Bordered section header for one module, e.g. section('lab-xss-tester')."""
    bar = "=" * 62
    print(paint(f"// {bar}", "magenta"))
    print(paint(f"//  {title}", "bold"))
    if subtitle:
        print(paint(f"//  {subtitle}", "dim"))
    print(paint(f"// {bar}", "magenta"))
    sys.stdout.flush()


def verdict_box(verdict):
    """Big bordered verdict at the end of a run."""
    bad = verdict in ("DEFACED-PROVEN", "VULNERABLE", "TARGET DOWN")
    color = "red" if bad else "green"
    inner = f"  VERDICT: {verdict}  "
    note = {
        "DEFACED-PROVEN": "defacement PROVEN in the lab -- the shop did not survive",
        "VULNERABLE": "vulnerability found -- fix the top finding and re-run",
        "TARGET DOWN": "target stopped responding -- restart it and re-run",
    }.get(verdict, "no vulnerability found in this lab run")
    width = max(len(inner) + 4, len(note) + 4, 40)
    top = "+" + "-" * (width - 2) + "+"
    mid = "|" + inner.center(width - 2) + "|"
    note_line = "| " + note.ljust(width - 4) + " |"
    print(paint(top, color))
    print(paint(mid, color))
    print(paint(note_line, color))
    print(paint(top, color))
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# Spinner -- threaded, hacker frames, shows the live module name.
# ---------------------------------------------------------------------------
class Spinner:
    """Threaded spinner. Use as a context manager or start()/stop().

    Animated (tty): braille + |/-\\ + clock frames next to the label,
    updated on one line. Anything else (piped / --no-fx): prints one
    plain "running..." line on start, nothing on stop. Never leaves a
    thread running: stop() always joins.
    """

    FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏",
              "|", "/", "-", "\\", "◐", "◓", "◑", "◒"]

    def __init__(self, label="working", message="running..."):
        self.label = label
        self.message = message
        self._stop = threading.Event()
        self._thread = None
        self._started = False

    def _spin(self):
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            sys.stdout.write(f"\r  {frame} [{self.label}] {self.message} ")
            sys.stdout.flush()
            self._stop.wait(0.1)
            i += 1
        sys.stdout.write("\r" + " " * 70 + "\r")
        sys.stdout.flush()

    def start(self):
        if self._started:
            return self
        self._started = True
        if fx_enabled():
            self._stop.clear()
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            print(f"  [{self.label}] {self.message}")
            sys.stdout.flush()
        return self

    def update(self, message):
        """Change the message shown next to the spinner."""
        self.message = message

    def stop(self, final=None):
        """Stop the spinner. If final is given, print it as the last line."""
        if not self._started:
            return
        self._started = False
        if self._thread is not None:
            self._stop.set()
            self._thread.join(timeout=2)
            self._thread = None
        if final:
            print(final)
            sys.stdout.flush()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False


# ---------------------------------------------------------------------------
# ProgressBar -- live in-place bar, throttled to ~10 redraws/second.
# ---------------------------------------------------------------------------
class ProgressBar:
    """Live progress bar for payload / request loops.

    On a terminal: one line, carriage return, e.g.
        [xss] [##########----------] 45/212 (21%) 3.2/s ETA 12s
    When piped: a plain milestone line every 25% (never a line per
    request), so dedsec can stream it live.
    With --no-fx: completely silent (the tool's own summary line at the
    end still prints). Never sleeps, never slows the loop.
    """

    def __init__(self, total, label="", width=24):
        self.total = max(int(total), 0)
        self.label = label
        self.width = width
        self.done = 0
        self.start = time.time()
        self._last_draw = 0.0
        self._last_milestone = -1
        self._finished = False

    def _rate_eta(self):
        elapsed = max(time.time() - self.start, 0.001)
        rate = self.done / elapsed
        eta = (self.total - self.done) / rate if rate > 0 and self.total else 0
        return rate, eta

    def update(self, done, extra=""):
        """Advance to `done` (count of finished items). Cheap: redraws at
        most ~10x/second on a terminal."""
        if self._finished or self.total <= 0:
            return
        self.done = min(int(done), self.total)
        now = time.time()
        if fx_enabled():
            if now - self._last_draw < 0.1 and self.done < self.total:
                return
            self._last_draw = now
            rate, eta = self._rate_eta()
            pct = (self.done / self.total) * 100 if self.total else 100
            filled = int(self.width * self.done / self.total) if self.total else self.width
            bar = "#" * filled + "-" * (self.width - filled)
            label = f"[{self.label}] " if self.label else ""
            line = (f"\r{label}[{bar}] {self.done}/{self.total} "
                    f"({pct:.0f}%) {rate:.1f}/s ETA {eta:.0f}s")
            if extra:
                line += f"  {extra}"
            sys.stdout.write(paint(line, "cyan"))
            sys.stdout.flush()
        elif not _NO_FX:
            # Piped (or --no-color): plain milestone lines only, every 25%.
            pct = int((self.done / self.total) * 100) if self.total else 100
            milestone = (pct // 25) * 25
            if milestone > self._last_milestone and milestone in (25, 50, 75, 100):
                self._last_milestone = milestone
                rate, _eta = self._rate_eta()
                label = f"[{self.label}] " if self.label else ""
                print(f"  {label}{self.done}/{self.total} ({pct}%) {rate:.1f}/s")
                sys.stdout.flush()

    def finish(self, final=None):
        """End the bar: newline on a terminal, 100% line when piped."""
        if self._finished:
            return
        self._finished = True
        if self.total <= 0:
            return
        if fx_enabled():
            rate, _eta = self._rate_eta()
            bar = "#" * self.width
            label = f"[{self.label}] " if self.label else ""
            line = (f"\r{label}[{bar}] {self.total}/{self.total} "
                    f"(100%) {rate:.1f}/s")
            sys.stdout.write(paint(line, "green") + "\n")
            sys.stdout.flush()
        elif not _NO_FX:
            if self._last_milestone < 100:
                rate, _eta = self._rate_eta()
                label = f"[{self.label}] " if self.label else ""
                print(f"  {label}{self.total}/{self.total} (100%) {rate:.1f}/s")
                sys.stdout.flush()
        if final:
            print(final)
            sys.stdout.flush()


if __name__ == "__main__":
    # Quick self-test: banner + spinner + bar + tags, plain when piped.
    configure_fx()
    banner("DEDSEC", "fx.py self-test  //  lab only", skull=True)
    matrix_line()
    typewriter("one command. full lab loop.", speed=0.01, color="dim")
    with Spinner("lab-sqli-tester", "testing payloads..."):
        time.sleep(1.2)
    bar = ProgressBar(total=212, label="xss")
    for i in range(1, 213):
        bar.update(i)
        time.sleep(0.005)
    bar.finish()
    ok("clean -- no XSS found")
    hit("VULNERABLE: form-field:q  [reflected]")
    warn("9 interesting paths found")
    info("target is up -- starting the loop")
    fail("target is not responding")
    hit_flash("2 vulnerable field(s) -- see the report")
    section("lab-xss-tester", "step 2/6")
    verdict_box("VULNERABLE")
    verdict_box("NO VULN FOUND IN LAB")
    print("SELF-TEST DONE")
