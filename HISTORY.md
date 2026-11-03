# History: letsencrypt

Append-only: add entries at the end, never edit or remove one (CI enforces it). One line each:
`- <YYYY-MM-DD> <who: looper|agent|jody> <kind: issue|decision|release|deploy> <one line> (<links>)`

- 2026-10-28 looper issue Vulnerable dependencies: grpc v1.79.1, x/net v0.51.0, x/text v0.34.0 (10 reachable advisories, incl. GO-2026-4762 auth bypass) (#7, fb12c18)
- 2026-11-03 looper issue Once-and-done DNS-01 mode: obtain and check, stateless, run by the deployment pipeline; certificate to a Secret Manager version (#9)
