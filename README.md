# Uzzy's Linux Lab Tools — MAX Aggressive, Lab Only

8 tools for your own Kali pentest lab. Attack your own website, deface it,
detect it, fix it, attack it again. Linux only. Python 3 + Bash, CLI only.

> **LAB ONLY.** These tools refuse to run against anything except
> `localhost`, `127.x.x.x`, `172.20.0.0/16` (Docker labnet), or a host you
> listed in `scope.txt`. Anything else prints
> `OUT OF SCOPE — LAB ONLY` and exits before sending a single request.
> Never test a real website without written permission.

## Guides

- [Setup Guide](docs/SETUP.md) — Kali install, start a target, first dry-run
- [Usage Guide](docs/USAGE.md) — all 8 tools, with copy-paste commands
- [MAX Mode](docs/MAX-MODE.md) — what MAX does, and the attack → detect → fix loop
- [Security Policy](SECURITY.md) — lab-only rules, how to report a bug

## Install on Kali

```bash
# 1. Copy this folder to your Kali laptop, e.g. ~/lab
#    (this repo folder IS the lab folder -- keep its structure)

# 2. Copy the scope file and check it (it only lists localhost lab targets)
cp scope.example.txt scope.txt
cat scope.txt

# 3. Check what you have (no installs needed for the Python tools)
python3 --version        # needs Python 3.8+
docker --version         # needed for Juice Shop / DVWA / Shannon
npx --version            # needed for shannon-runner (Node.js)
docker compose version   # needed for the docker/ targets

# 4. Optional but recommended (Kali usually has these)
sudo apt update && sudo apt install -y docker.io docker-compose-plugin nodejs npm seclists ffuf
#    seclists = bigger wordlists if you want them later (tools work without it)
#    ffuf     = faster dir busting (lab-fuzz-brute falls back to pure Python)
```

No `pip install` is needed. The Python tools use only the standard library,
plus `requests` if it happens to be installed (they fall back to `urllib`).

## Start a lab target (ONE at a time — 7.4 GB RAM)

```bash
cd docker
docker compose -f docker-compose.juice.yml up -d    # Juice Shop on http://localhost:3000
# or
docker compose -f docker-compose.dvwa.yml up -d     # DVWA on http://localhost:8080
# your own Secure Shop will run on http://localhost:5000 when you build it

docker compose -f docker-compose.juice.yml down -v  # reset the target, fresh state
```

## MAX vs Safe — read this first

**MAX is the default. No flag = MAX.** That is the whole point of these tools.

| Mode | Threads | Payloads | Delay |
|---|---|---|---|
| MAX (default, `--max`) | 100 (auto-tuned to 20 on <8 GB RAM) | ALL payloads | 0 |
| Aggressive (`--aggressive`) | 20–50 | all payloads | 0 |
| Safe (`--safe`) | 10 | first 10 payloads | 0.2–0.5s |

- MAX never stops at the first hit. It tests everything, then tries to chain
  findings (XSS -> admin session -> upload -> deface).
- MAX only counts a win if it *proves* it in the lab: a defaced homepage,
  an admin login, or a reachable proof file. "Maybe vulnerable" is not a win.
- If the target crashes, `lab-nuke` restarts it with Docker and continues.
- `--dry-run` on every tool prints the plan, loads the payloads, scope-checks,
  and sends **zero** requests. Use it first, every time, on a new target.

## One command: dedsec

Don't want to run 8 tools one by one? `dedsec` runs the whole loop in a
single command — fuzz → XSS → SQLi → upload → deface-check → logs — and
writes ONE unified report with the verdict. Shannon is opt-in only.

```bash
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --dry-run
python3 tools/dedsec/dedsec.py --url http://localhost:5000
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --safe
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only xss,sqli
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --with-shannon
# Report: evidence/YYYY-MM-DD-dedsec/DEDSEC-REPORT.md (+ findings.json)
# Verdict: DEFACED-PROVEN / VULNERABLE / NO VULN FOUND IN LAB
# Details: tools/dedsec/README.md
```

Same scope lock, same MAX default, same harmless proof payloads — just one
command, a DedSec-style banner, colored per-module results, and one report.

Look & feel: every tool now has the hacking-tool look — gradient ASCII
banner, spinner with the live module name, live progress bar with payload
counter + rate + ETA, `[!]` red hit flashes, and a big verdict box at the
end. `--no-fx` turns all animations off (plain fast output), `--no-color`
turns colors off; both are automatic when output is piped.

## The 8 tools

All run from the repo root (so they find `payloads/` and `scope.txt`).
Every run saves a Markdown report + findings into
`./evidence/YYYY-MM-DD-<tool>/`.

### 1. deface-watch — defacement detector (build first, run first)
```bash
python3 tools/deface-watch/deface_watch.py --url http://localhost:5000 \
    --watch-dir /path/to/your/shop --once
python3 tools/deface-watch/deface_watch.py --url http://localhost:5000 \
    --watch-dir /path/to/your/shop
# MAX: checks every 1s (inotify if available, else hash polling).
# Alerts + saves before/after HTML when the homepage or any watched file changes,
# and shouts about NEW files in the web root (possible shell drop).
```

### 2. lab-xss-tester — aggressive XSS tester
```bash
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:5000/search?q=LABTEST"
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:5000/search?q=LABTEST" --safe
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:5000/search?q=LABTEST" --dry-run
# Tests URL params + every form field found on the page, 212 payloads in MAX.
# Reports vulnerable field + working payload + fix (escape output, CSP).
```

### 3. lab-sqli-tester — aggressive SQLi tester
```bash
python3 tools/lab-sqli-tester/sqli_tester.py --url "http://localhost:5000/login"
python3 tools/lab-sqli-tester/sqli_tester.py --url "http://localhost:5000/product?id=1"
# Tests login + search + product id. Error / union / boolean / time-based (SLEEP(1) only).
# Never sends DROP / DELETE / UPDATE. Fix: prepared statements.
```

### 4. upload-tester — file upload tester
```bash
python3 tools/upload-tester/upload_tester.py --url http://localhost:5000/upload
# Uploads a HARMLESS text proof file under 89 bypass filenames, tries to
# fetch it back to prove reachability, then tries to delete it.
# Fix: extension whitelist, magic-byte check, rename, store outside web root.
```

### 5. log-hunter — DFIR log triage
```bash
python3 tools/log-hunter/log_hunter.py --log /var/log/apache2/access.log \
    --since "2026-11-26 18:00" --until "2026-11-26 20:00"
python3 tools/log-hunter/log_hunter.py --log-dir /var/log/nginx/ --dry-run
python3 tools/log-hunter/log_hunter.py --docker juice-shop
# Builds a time-sorted attack timeline + IOC list (IPs, payloads, paths).
```

### 6. shannon-runner — AI pentest wrapper (Bash)
```bash
tools/shannon-runner/shannon-runner --url http://localhost:5000 --repo ~/lab/shop --dry-run
tools/shannon-runner/shannon-runner --url http://localhost:5000 --repo ~/lab/shop
# Checks Docker + scope first, then runs Shannon in deep mode and saves the
# report to reports/. Needs Docker running and npx installed. Never runs
# Shannon against a non-lab URL.
```

### 7. lab-fuzz-brute — fuzzer + brute forcer
```bash
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000 --mode dirs
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000 --mode params
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000/login --mode login
# dirs: 178 paths (ffuf/gobuster if installed, else pure Python).
# params: hidden ?id= ?debug= ?admin= params. login: lab wordlist only (35 passwords).
```

### 8. lab-nuke — MAX orchestrator, one command for everything
```bash
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000 --dry-run
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000 --compose docker/docker-compose.juice.yml
# Runs in order: fuzz-brute -> xss -> sqli -> upload -> shannon-runner,
# chains on success, restarts the Docker target once if it crashes,
# writes ONE report: evidence/YYYY-MM-DD-lab-nuke/MAX-REPORT-YYYY-MM-DD.md
# Verdict: DEFACED-PROVEN / VULNERABLE / NO VULN FOUND IN LAB / TARGET DOWN.
# If lab-nuke --max cannot deface your Secure Shop v2, nothing in the lab can.
```

## The loop (this is the portfolio)

1. **Attack** — `lab-nuke --url http://localhost:5000` on your vulnerable shop v1
2. **Deface** — it proves it: homepage changed, admin got in, proof file reachable
3. **Detect** — `deface-watch` alerts, `log-hunter` builds the timeline
4. **Investigate** — what was the entry point? What do the logs prove?
5. **Fix** — patch it in Secure Shop v2
6. **Retest** — same `lab-nuke` run must now FAIL to deface it
7. **Document** — one page per vuln: Before / Attack / Evidence / Fix / Retest

## Files

```
linux-lab-tools/
  README.md                  <- this file
  scope.example.txt          <- copy to scope.txt (lab targets only)
  docker/
    docker-compose.juice.yml
    docker-compose.dvwa.yml
  payloads/
    xss.txt                  208 payloads
    sqli.txt                 212 unique payloads
    upload_bypass.txt        89 filenames
    dirs.txt                 178 paths
    lab_passwords.txt        35 lab passwords
  tools/
    common/scope.py          <- HARD SCOPE LOCK, imported by every Python tool
    deface-watch/deface_watch.py
    lab-xss-tester/xss_tester.py
    lab-sqli-tester/sqli_tester.py
    upload-tester/upload_tester.py
    log-hunter/log_hunter.py
    shannon-runner/shannon-runner
    lab-fuzz-brute/fuzz_brute.py
    lab-nuke/lab_nuke.py
```

## What still needs Uzzy to do on his Kali laptop

- [ ] Install Docker + Node.js if not already there (see Install above)
- [ ] `docker compose -f docker/docker-compose.juice.yml up -d`, open http://localhost:3000
- [ ] Run every tool once with `--dry-run`, then `--safe`, then MAX on Juice Shop
- [ ] Build Secure Shop v1 (vulnerable) and v2 (secure) — not part of this pack
- [ ] Check the Shannon Groq API key is rotated (an old key was pasted in chat once)
- [ ] Optional: `sudo apt install seclists ffuf` for bigger wordlists / faster fuzzing

## Safety rules (non-negotiable)

- Lab only. The scope lock is in `tools/common/scope.py` — read it, it is short.
- Proof files are harmless text (`LAB PROOF`), auto-deleted after capture.
- No reverse shells, no real shells, no destructive SQL, no testing real sites.
- If a tool ever accepts a non-lab URL, stop and report it — that is a bug.
