# dedsec — one command, full lab loop

`dedsec` runs the whole lab attack loop in ONE command. Fuzz → XSS → SQLi →
upload → deface-check → logs. Shannon (AI) is opt-in only.

> **LAB ONLY.** Same scope lock as every other tool: `localhost`,
> `127.x.x.x`, `172.20.0.0/16`, or a host in `scope.txt`. Anything else
> prints `OUT OF SCOPE — LAB ONLY` and exits before sending a single
> request. Harmless proof payloads only — no DROP/DELETE, no reverse shell.

## One command

```bash
cd ~/lab/linux-lab-tools   # repo root — run from here

python3 tools/dedsec/dedsec.py --url http://localhost:5000
```

Ye chalata hai, is order me:

| # | Module | Kya karta hai |
|---|--------|---------------|
| 1 | lab-fuzz-brute (dirs) | Hidden paths dhoondta hai — /admin, /upload, /user |
| 2 | lab-xss-tester | XSS test karta hai (reflected + stored) |
| 3 | lab-sqli-tester | Login pe SQL injection test karta hai |
| 4 | upload-tester | Upload bypass — harmless text proof file |
| 5 | deface-watch (--once) | Homepage change hui ya nahi? |
| 6 | log-hunter | Attack timeline + IOCs (sirf agar --log diya ho) |
| 7 | shannon-runner | AI pentest — SIRF --with-shannon se (Groq key chahiye) |

## Commands

```bash
# Pehle dry-run — plan dekho, zero requests
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --dry-run

# Safe mode (halka — pehli dafa ke liye acha)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --safe

# Sirf kuch modules
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only xss,sqli
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --only fuzz

# Shannon bhi sath me (Groq key + Docker + npx chahiye)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --with-shannon

# Logs bhi check karwana ho (deface ke baad timeline)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --log /var/log/apache2/access.log

# Shop ka folder bhi watch karwana ho (deface-check ke liye)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --watch-dir ~/lab/secure-shop/shop-v1-vulnerable

# Shop ke search page pe XSS test karna ho
python3 tools/dedsec/dedsec.py --url http://localhost:5000 \
    --xss-url "http://localhost:5000/search?q=LABTEST"

# Bina colors ke (log file me save karne ke liye)
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-color > run.log
```

## Results kahan milte hain

```bash
# Unified report (sab modules + verdict, ek file me)
cat evidence/2026-11-26-dedsec/DEDSEC-REPORT.md

# Machine-readable summary
cat evidence/2026-11-26-dedsec/findings.json

# Har module ki apni report bhi waisi hi banti hai jaise pehle banti thi
ls evidence/
```

Verdict ek line me hota hai:

- `DEFACED-PROVEN` — homepage change ho gayi ya proof file drop ho gayi (laal)
- `VULNERABLE` — koi kamzori mili, deface prove nahi hua (laal)
- `NO VULN FOUND IN LAB` — kuch nahi mila (hara)

## Colors kya matlab rakhte hain

- **Hara (green)** — clean / theek / success
- **Laal (red)** — vulnerable / defaced / fail
- **Peela (yellow)** — warning / partial (jaise hidden paths mil gaye)
- **Neela (cyan)** — info / chal raha hai
- **Magenta (purple)** — DedSec headers / banner

Colors tab band ho jate hain jab output file me ja raha ho, ya `--no-color`
se, ya `NO_COLOR=1` env se.

## Look & feel (animations kya hain)

Har tool ab sqlmap / nmap jaisa lagta hai — sab kuch `tools/common/fx.py`
se aata hai (sirf Python stdlib, koi pip install nahi):

- **Gradient banner** — har tool shuru me apne naam ka bara ASCII banner
  dikhata hai (hara se neela gradient), dedsec ke sath skull mark bhi.
- **Matrix intro** — dedsec shuru me ~1 second ki green-char rain
  dikhata hai (sirf dedsec, sirf terminal pe).
- **Typewriter tagline** — dedsec ki tagline harf-ba-harf likhi jati hai.
- **Spinner** — har module ke naam ke sath spinner chalta hai, jaise
  `[lab-sqli-tester] testing payloads...` — pata chalta hai kaun sa tool
  kya kar raha hai.
- **Progress bar** — payload loops me live bar: `[xss] [####----] 45/212
  (21%) 3.2/s ETA 12s` — kitne payloads ho gaye, kitni speed, kitna time
  baki. Terminal pe ek hi line update hoti hai, flood nahi hota.
- **Hit flash** — jab koi vuln milti hai to bold laal `>>>` flash aata hai,
  taake nazar se na chhote.
- **Verdict box** — end me bara box: `DEFACED-PROVEN` / `VULNERABLE` /
  `NO VULN FOUND IN LAB`.

Band karna ho to:

```bash
# Sirf animations band (colors rehte hain) — plain fast output
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-fx

# Sirf colors band
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-color

# Dono band — bilkul plain output, jaise pehle tha
python3 tools/dedsec/dedsec.py --url http://localhost:5000 --no-fx --no-color
```

Har tool ke apne `--no-fx` / `--no-color` flags bhi hain, aur output file
me ja raha ho to colors aur animations khud band ho jate hain. Animations
kabhi attacks ko slow nahi karte — payload loops me koi sleep nahi hai,
bar zyada se zyada 10 dafa per second update hota hai.

## Notes

- Target pehle se chal raha hona chahiye — agar shop down hai to dedsec
  pehle hi ruk jayega aur bolega ke shop start karo.
- `--only` me ye naam chalte hain: `fuzz,xss,sqli,upload,deface,logs,shannon`
- Logs step tabhi chalta hai jab `--log` ya `--log-dir` diya ho, warna
  SKIPPED likha aata hai — fake timeline nahi banayi jati.
- Shannon default OFF hai — uske liye Groq key chahiye, aur wo lamba chalta hai.
- Har module waisi hi `--safe` / `--dry-run` flags support karta hai, dedsec
  tumhara mode sab ko pass kar deta hai.
