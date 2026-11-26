# MAX Mode — as aggressive as it can be (lab only)

## The three levels

| Level | Flag | Threads | Payloads | Delay |
|---|---|---|---|---|
| Normal | `--safe` is NOT this — see below | 10 | first 10 | 0.2–0.5s |
| Aggressive | `--aggressive` | 20–50 | all | 0 |
| **MAX (default)** | `--max` or no flag | 100, auto-tuned to 20 on <8 GB RAM | all | 0 |

`--safe` is the gentle mode: first 10 payloads, 10 threads, small delay.
Use it when you are learning what a tool does. Everything else defaults to
MAX — that is the point of these tools.

## What MAX actually does

- **No stop at first hit.** It tests everything, then tries to chain findings:
  XSS → steal a lab admin session → SQLi → dump lab users → brute-force
  admin → upload a proof file → replace the homepage.
- **Proof, not hints.** A finding only counts as a win if it is proven in
  the lab: a defaced homepage, an admin login, or a reachable proof file.
  "Maybe vulnerable" is not a win.
- **Zero delay, max threads.** 100 threads requested, auto-tuned to 20 on
  machines with under 8 GB RAM (your Kali has 7.4 GB). Pass
  `--threads 100` to override the auto-tune — at your own risk, it can
  crash the Docker target.
- **Auto-reset and re-attack.** If the target crashes, `lab-nuke` restarts
  it with Docker and continues from where it stopped. A crash is evidence,
  not a failure — log it.
- **Stress in lab only.** MAX hammers login, search and cart concurrently
  to see if the shop falls over, and whether `deface-watch` still catches
  the change under load.

## What MAX does NOT do

- It never touches a non-lab target. The scope lock in
  `tools/common/scope.py` runs before any request, in every mode. MAX on a
  real site is impossible with these tools — they refuse before sending
  anything.
- It never sends destructive SQL (`DROP` / `DELETE` / `UPDATE` are filtered),
  never drops a real shell, and never exfiltrates data. Proof files are
  harmless text and are auto-deleted after capture.
- It never hides what it did: every run writes a full evidence pack
  (requests, responses, payloads, screenshots/HTML, timeline) under
  `evidence/`, so the DFIR side can replay the whole attack.

## The loop (this is the portfolio)

1. **Attack** — `lab-nuke --url http://localhost:5000` on vulnerable shop v1
2. **Deface** — it proves it: homepage changed, admin got in, proof file reachable
3. **Detect** — `deface-watch` alerts, `log-hunter` builds the timeline
4. **Investigate** — what was the entry point? What do the logs prove?
5. **Fix** — patch it in Secure Shop v2
6. **Retest** — the same `lab-nuke` run must now FAIL to deface it
7. **Document** — one page per vuln: Before / Attack / Evidence / Fix / Retest
