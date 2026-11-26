# Setup Guide — Kali Linux

Linux only. Tested on Kali. No Windows, no GUI, no paid tools.

## 1. What you need

| Need | Check | Install if missing |
|---|---|---|
| Python 3.8+ | `python3 --version` | preinstalled on Kali |
| Docker + Compose | `docker --version` and `docker compose version` | `sudo apt install -y docker.io docker-compose-plugin` |
| Node.js + npx | `npx --version` | `sudo apt install -y nodejs npm` (only for Shannon) |
| ffuf (optional) | `ffuf -h` | `sudo apt install -y ffuf` — faster dir busting; the tools fall back to pure Python without it |
| SecLists (optional) | `ls /usr/share/seclists` | `sudo apt install -y seclists` — bigger wordlists; the built-in payloads work without it |

No `pip install` is needed. The Python tools use only the standard library,
plus `requests` if it happens to be installed (they fall back to `urllib`).

## 2. Get the lab

```bash
git clone https://github.com/uzair-haq/linux-lab-tools.git
cd linux-lab-tools
cp scope.example.txt scope.txt
cat scope.txt   # must list ONLY localhost lab targets — check this
```

`scope.txt` is git-ignored on purpose: your scope is yours, it never gets
published.

## 3. Start ONE target (7.4 GB RAM — never run two at once)

```bash
# Juice Shop — a deliberately vulnerable shop, http://localhost:3000
docker compose -f docker/docker-compose.juice.yml up -d

# OR DVWA — smaller, good for learning, http://localhost:8080
docker compose -f docker/docker-compose.dvwa.yml up -d
```

Check it is up before attacking it:

```bash
docker ps
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3000
```

Reset a target to a fresh state any time:

```bash
docker compose -f docker/docker-compose.juice.yml down -v
docker compose -f docker/docker-compose.juice.yml up -d
```

## 4. First run — always dry-run first

```bash
python3 tools/lab-nuke/lab_nuke.py --url http://localhost:3000 --dry-run
```

Dry-run prints the plan, loads the payloads, runs the scope check, and sends
**zero** requests. If dry-run refuses your URL, the URL is out of scope —
do not work around it.

## 5. Then safe, then MAX

```bash
# Safe: 10 payloads, 10 threads — learn what the tool does
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:3000/search?q=LABTEST" --safe

# MAX (default): all payloads, 100 threads auto-tuned to 20 on <8 GB RAM, no delay
python3 tools/lab-xss-tester/xss_tester.py --url "http://localhost:3000/search?q=LABTEST"
```

## 6. Troubleshooting

- **Docker permission denied:** `sudo usermod -aG docker $USER`, then log out and back in. Or run docker commands with `sudo`.
- **Target returns 500 / crashes under MAX:** that is a result, not a failure. `lab-nuke` restarts it once and continues. Reset it yourself with the `down -v` / `up -d` commands above.
- **Tool says `OUT OF SCOPE — LAB ONLY`:** the URL is not localhost, `127.x.x.x`, `172.20.0.0/16`, or in `scope.txt`. That is the safety lock working. Add lab hosts to `scope.txt` only — never a real site.
- **Shannon fails:** check Docker is running and `npx --version` works. Shannon needs a Groq/API key — see `docs/USAGE.md`. Never commit a key.
