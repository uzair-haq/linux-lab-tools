# dedsec — Full Guide (poori detail)

Ye guide `dedsec` ke liye hai — wo ek tool jo tumhare saare lab tools ko
**ek hi command** me chala deta hai, DedSec vibe ke sath: ASCII banner,
colors, aur har tool ke naam ke sath spinner.

---

## 1. dedsec kya hai?

Pehle tumhe har tool alag alag chalana parta tha — fuzz, phir XSS, phir
SQLi, phir upload, phir deface-watch, phir log-hunter. Ab ek command:

```bash
python3 tools/dedsec/dedsec.py --url http://localhost:5000
```

Ye ek hi run me, is order me, sab kuch chalata hai:

| # | Module | Kya karta hai |
|---|--------|---------------|
| 1 | lab-fuzz-brute (dirs) | Chhupe hue pages dhoondta hai — /admin, /upload, /user |
| 2 | lab-xss-tester | XSS test karta hai (reflected + stored) |
| 3 | lab-sqli-tester | Login pe SQL injection test karta hai |
| 4 | upload-tester | Upload bypass — sirf harmless text proof file |
| 5 | deface-watch (--once) | Homepage change hui ya nahi, ek dafa check |
| 6 | log-hunter | Attack timeline + IOCs — sirf agar --log diya ho |
| 7 | shannon-runner | AI pentest — SIRF --with-shannon se |

End me ek hi report banti hai, verdict ke sath.

**Lab only.** Wahi scope lock hai jo baaki tools me hai: sirf `localhost`,
`127.x.x.x`, `172.20.0.0/16`, ya `scope.txt` me likha host. Koi real site
kabhi nahi. Harmless proofs only — no DROP/DELETE, no reverse shell.

---

## 2. Kali pe lena (install / update)

```bash
# Pehli dafa (agar repo clone nahi hai):
cd ~/Desktop/lab
git clone https://github.com/uzair-haq/linux-lab-tools.git
cd linux-lab-tools

# Update (agar pehle se clone hai — dedsec ke liye ye karo):
cd ~/Desktop/lab/linux-lab-tools
git pull
ls tools/dedsec/
# dedsec.py aur README.md dikhne chahiye
```

Kuch install karne ki zaroorat nahi — dedsec sirf Python 3 stdlib use
karta hai, koi pip package nahi chahiye.

Check karo ke ye kaam karta hai:

```bash
python3 tools/dedsec/dedsec.py --help
```

---

## 3. Pehle ye 2 cheezein ready karo

dedsec chalane se pehle ye dono zaroori hain:

### A. Shop chal rahi ho

```bash
# Docker se:
cd ~/Desktop/lab/secure-shop/shop-v1-vulnerable
docker compose up -d

# Ya Python se:
python3 app.py

# Check:
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:5000
# 200 aana chahiye. Agar shop down hai, dedsec pehle hi ruk jayega.
```

### B. Scope me shop ho

```bash
cd ~/Desktop/lab/linux-lab-tools
cat scope.txt
# Isme ye line honi chahiye:
# http://localhost:5000
```

Agar nahi hai to:

```bash
echo "http://localhost:5000" >> scope.txt
```

---

## 4. Pehla run — dry-run (zero requests)

Hamesha pehle dry-run karo — plan dekho, kuch bhejta nahi:

```bash
cd ~/Desktop/lab/linux-lab-tools
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --dry-run
```

Tumhe dikhega: ASCII DEDSEC banner, `Scope: OK`, aur 6 steps ka plan.
Isse ek skeleton report bhi banti hai:

```
evidence/2026-11-26-dedsec/DEDSEC-REPORT.md
```

---

## 5. Asli run — full MAX

```bash
cd ~/Desktop/lab/linux-lab-tools
python3 tools/dedsec/dedsec.py --url http://localhost:5000
```

MAX default hai — har module full aggressive mode me chalta hai (threads
20, tumhare laptop ki RAM ke hisaab se auto-tune).

Chalte waqt tumhe dikhega:

- Har module ka naam, bordered header me: `[lab-xss-tester]` waghera
- Uske sath spinner chalta rahega jab tak wo kaam kar raha ho
- Khatam hote hi ek line me result, color ke sath

---

## 6. Saare flags (full list)

```bash
# Safe mode — halka, pehli dafa ke liye acha
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --safe

# Sirf kuch modules chalane hon
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only xss,sqli
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only fuzz
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only upload,deface

# Shannon (AI pentester) bhi sath me — Groq key + Docker + npx chahiye
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --with-shannon

# Logs bhi check karwane hon — deface ke baad timeline banegi
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --log /var/log/apache2/access.log
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --log-dir ~/lab/logs

# Shop ka folder watch karwana ho (deface-check ke liye)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --watch-dir ~/Desktop/lab/secure-shop/shop-v1-vulnerable

# Kisi khaas page pe test karna ho (default: login pe SQLi, /upload pe upload)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --xss-url "http://localhost:5000/search?q=LABTEST"
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --sqli-url http://localhost:5000/login
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --upload-url http://localhost:5000/upload

# Threads badalna ho (default 20, <8GB RAM pe auto-tune hota hai)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --threads 10

# Bina colors ke — log file me save karne ke liye
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-color > run.log
```

`--only` me ye naam chalte hain: `fuzz,xss,sqli,upload,deface,logs,shannon`

---

## 7. Colors kya matlab rakhte hain

| Color | Matlab |
|---|---|
| **Hara (green)** | Clean / theek / success — kuch vulnerable nahi mila |
| **Laal (red)** | Vulnerable mila / defaced / fail |
| **Peela (yellow)** | Warning / partial — jaise hidden paths mil gaye |
| **Neela (cyan)** | Info / ye step chal raha hai |
| **Magenta (purple)** | DedSec headers / banner |

Colors khud band ho jate hain jab output file me ja raha ho. `--no-color`
ya `NO_COLOR=1` se bhi band kar sakte ho.

---

## 8. Results kahan dekhne hain

```bash
cd ~/Desktop/lab/linux-lab-tools

# Sab se pehle ye dekho — unified report, sab modules + verdict ek file me
cat evidence/2026-11-26-dedsec/DEDSEC-REPORT.md

# Machine-readable summary
cat evidence/2026-11-26-dedsec/findings.json

# Saari reports ki list
ls -lt evidence/
find evidence -type f | sort
```

Har module ki apni report bhi banti hai, jaise pehle banti thi:

```
evidence/2026-11-26-lab-xss-tester/report.md
evidence/2026-11-26-lab-sqli-tester/report.md
evidence/2026-11-26-upload-tester/report.md
evidence/2026-11-26-fuzz-brute/report.md
```

### Verdict kya hota hai

Report ke end me ek line hoti hai:

- `DEFACED-PROVEN` (laal) — homepage change ho gayi ya proof file drop ho
  gayi, defacement prove ho gaya
- `VULNERABLE` (laal) — koi kamzori mili, deface prove nahi hua
- `NO VULN FOUND IN LAB` (hara) — is run me kuch nahi mila

Shop v1 pe tumhe `VULNERABLE` ya `DEFACED-PROVEN` milna chahiye — wo
jaan ke vulnerable banayi gayi hai. Shop v2 (fixed) pe `NO VULN FOUND IN
LAB` milna chahiye — wahi prove karega ke fix kaam kar gaya.

---

## 9. Poora workflow (v1 → fix → v2)

```bash
# 1. Shop v1 start karo
cd ~/Desktop/lab/secure-shop/shop-v1-vulnerable
docker compose up -d

# 2. deface-watch dusri terminal me chalao (optional, live dekhne ke liye)
python3 ~/Desktop/lab/linux-lab-tools/tools/deface-watch/deface_watch.py \
    --url http://localhost:5000 \
    --watch-dir ~/Desktop/lab/secure-shop/shop-v1-vulnerable

# 3. dedsec full run
cd ~/Desktop/lab/linux-lab-tools
python3 tools/dedsec/dedsec.py --url http://localhost:5000

# 4. Report parho
cat evidence/2026-11-26-dedsec/DEDSEC-REPORT.md

# 5. Fixes lagao (Shop v2) — phir wahi run dobara:
python3 tools/dedsec/dedsec.py --url http://localhost:5000
# Ab verdict NO VULN FOUND IN LAB hona chahiye

# 6. Har vuln pe 1-page report likho — ye tumhara portfolio hai
```

---

## 10. Agar kuch fail ho to

| Problem | Kya karo |
|---|---|
| `OUT OF SCOPE — LAB ONLY` | `cat scope.txt` — kya `http://localhost:5000` line hai? URL `localhost` ka hi use karo, apne laptop ka IP ya hostname mat use karo |
| `shop down hai / connection refused` | Pehle shop start karo (Section 3A), `curl` se 200 check karo, phir dedsec chalao |
| `evidence/` khali hai | dedsec repo root se chalao — `cd ~/Desktop/lab/linux-lab-tools` phir command. Evidence usi folder me banta hai jahan se chalaya tha |
| Logs step `SKIPPED` likhta hai | Ye normal hai — logs tabhi chalte hain jab `--log` ya `--log-dir` do. Fake timeline nahi banayi jati |
| Shannon step nahi chala | Normal hai — Shannon default OFF hai, sirf `--with-shannon` se chalta hai, aur uske liye Groq key chahiye |
| Colors nahi dikh rahe | Terminal colors support karta hai ya nahi check karo. `--no-color` to nahi lagaya? Output file me redirect kiya to colors khud band ho jate hain |
| `ModuleNotFoundError` ya import error | `git pull` karo — purana code ho sakta hai. Phir bhi ho to mujhe batao |
| Run beech me ruk gaya | Kis step pe ruka, wo dekho. Shop abhi bhi chal rahi hai ya nahi check karo (`curl`). Phir `--only` se bacha hua step alag se chalao |
| Port 5000 busy | `docker compose down` karke dobara `up` karo, ya `ss -ltnp \| grep 5000` se dekho kaun use kar raha hai |

---

## 11. Rozana checklist

- [ ] Shop chal rahi hai (`curl` 200)
- [ ] `scope.txt` me `http://localhost:5000` hai
- [ ] Pehle `--dry-run` — plan dekha, Scope: OK
- [ ] Full run — `python3 tools/dedsec/dedsec.py --url http://localhost:5000`
- [ ] Report parhi — `cat evidence/*/DEDSEC-REPORT.md`
- [ ] Verdict note kiya — DEFACED-PROVEN / VULNERABLE / NO VULN FOUND IN LAB
- [ ] Fix kiya, phir dobara run karke retest kiya
