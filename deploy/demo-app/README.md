# GuardPolicy demo shop

Run `npm ci && npm test && npm start` with Node 24. The shop is on port 3000,
and `/health` reports the installed versions as JSON. The test exercises the
shop's lodash cart calculation and checks that the health response matches the lockfile.

The baseline deliberately pins lodash 4.17.20. OSV lists 4.17.21 as the fix for
[GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm).
Other advisories can still affect 4.17.21. GuardPolicy checks the whole candidate
inventory before promotion. Keep the baseline private and reachable only over a tunnel.

This directory is a standalone npm repository. Publish its contents, including
`.github/dependabot.yml` and `package-lock.json`, to enable GitHub Dependabot alerts.

`native/` contains a C helper that sums cart prices in cents. The **GuardPolicy
LineVul** workflow builds and tests it with GCC, scores changed C/C++ files on
GitHub Actions, and uploads `guardpolicy-source-review`. The Node app uses its
existing cart calculation at runtime. See the [measured safe baseline](native-demo/README.md).
