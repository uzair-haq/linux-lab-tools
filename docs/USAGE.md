# Usage Guide — the 8 tools

Run everything from the repo root, so the tools find `payloads/` and
`scope.txt`. Every run saves a Markdown report + findings into
`./evidence/YYYY-MM-DD-<tool>/`.

Common flags on every Python tool: `--url <lab-url>` (required), `--max`
(default), `--safe`, `--dry-run` (sends zero requests), `--threads N`.

## 1. deface-watch — defacement detector

Watch your shop's files and catch a defacement in seconds.

```bash
# One check and exit
python3 tools/deface-watch/deface_watch.py --url http://localhost:5000 \
    --watch-dir /path/to/your/shop --once

# Keep watching (MAX: checks every 1s, inotify if available)
python3 tools/deface-watch/deface_watch.py --url http://localhost:5000 \
    --watch-dir /path/to/your/shop
```

On a change it saves before/after HTML, logs the time, and shouts about new
files in the web root (a possible shell drop). Run this **before** you start
attacking, in a second terminal.

## 2. lab-xss-tester — XSS tester

```bash
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:5000/search?q=LABTEST"
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:5000/search?q=LABTEST" --safe
```

Tests URL params + every form field found on the page. 212 payloads in MAX.
Reports the vulnerable field, the working payload, and the fix (escape
output, Content-Security-Policy).

## 3. lab-sqli-tester — SQL injection tester

```bash
python3 tools/lab-sqli-tester/sqli_tester.py --url http://localhost:5000/login
python3 tools/lab-sqli-tester/sqli_tester.py --url "http://localhost:5000/product?id=1"
```

Tests login, search and product ID. Error / union / boolean / time-based
(`SLEEP(1)` only). 212 unique payloads in MAX. Never sends `DROP` / `DELETE` /
`UPDATE`. Fix: prepared statements.

## 4. upload-tester — file upload tester

```bash
python3 tools/upload-tester/upload_tester.py --url http://localhost:5000/upload
```

Tries 89 bypass filenames (double extension, MIME spoof, case tricks,
`.htaccess`, SVG with script) with a **harmless text proof file**, tries to
fetch it back to prove reachability, then tries to delete it.
Fix: extension whitelist, magic-byte check, rename, store outside web root.

## 5. log-hunter — DFIR log triage

```bash
python3 tools/log-hunter/log_hunter.py --log /var/log/apache2/access.log \
    --since "2026-11-26 18:00" --until "2026-11-26 20:00"
python3 tools/log-hunter/log_hunter.py --log-dir /var/log/nginx/ --dry-run
python3 tools/log-hunter/log_hunter.py --docker juice-shop
```

Reads Apache / Nginx / Docker logs and builds a time-sorted attack timeline
plus an IOC list (IPs, payloads, paths). Use it **after** an attack, with the
time window of the attack.

## 6. shannon-runner — AI pentest wrapper (Bash)

```bash
tools/shannon-runner/shannon-runner --url http://localhost:5000 --repo ~/lab/shop --dry-run
tools/shannon-runner/shannon-runner --url http://localhost:5000 --repo ~/lab/shop
```

Checks Docker + scope first, then runs Shannon in deep mode and saves the
report to `reports/`. Needs Docker running and `npx` installed. Shannon
needs your own API key (Groq) — set it in Shannon's own config, never in
this repo, never commit a key.

## 7. lab-fuzz-brute — fuzzer + brute forcer

```bash
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000 --mode dirs
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000 --mode params
python3 tools/lab-fuzz-brute/fuzz_brute.py --url http://localhost:5000/login --mode login
```

- `dirs`: 178 paths (ffuf/gobuster if installed, else pure Python).
- `params`: hidden `?id=`, `?debug=`, `?admin=` params.
- `login`: lab wordlist only (35 passwords). Rate-controlled so it does not
  DoS your own Docker target.

## 8. lab-nuke — MAX orchestrator, one command

```bash
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000 --dry-run
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:5000 --compose docker/docker-compose.juice.yml
```

Runs in order: fuzz-brute → XSS → SQLi → upload → Shannon. Chains on
success, restarts the Docker target once if it crashes, and writes ONE
report: `evidence/YYYY-MM-DD-lab-nuke/MAX-REPORT-YYYY-MM-DD.md`.

Verdict: `DEFACED-PROVEN` / `VULNERABLE` / `NO VULN FOUND IN LAB` /
`TARGET DOWN`. If `lab-nuke --max` cannot deface your Secure Shop v2,
nothing in the lab can.
