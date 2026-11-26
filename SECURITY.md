# Security Policy

## Lab only — this is the whole point

These tools are built for one purpose: testing websites **you own, in your
own isolated lab** (localhost / Docker on your own Kali laptop).

- Every network tool refuses any target that is not `localhost`, `127.x.x.x`,
  `172.20.0.0/16` (the Docker lab network), or a host listed in your own
  `scope.txt`. It prints `OUT OF SCOPE — LAB ONLY` and exits before sending
  a single request.
- Proof payloads are harmless test strings (`LAB PROOF` text files, `alert('LAB')`).
  There are no reverse shells, no real shells, and no destructive SQL
  (`DROP` / `DELETE` / `UPDATE` are filtered out and never sent).

## If you find a bug

If any tool ever accepts a non-lab URL, or sends a destructive payload,
that is a bug — stop using it and open an issue with the exact command you
ran (with any real target removed).

## Reporting

Do not use these tools against a real website, a client system, or any
target you do not own without explicit written permission. That is not
what this project is for, and no scope file or flag in this repo makes it
authorised.
