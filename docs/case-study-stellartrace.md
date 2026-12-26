# Case study: SgrA* on StellarTrace

[StellarTrace](https://github.com/fromearth03/StellarTrace) is a full-text search engine for
arXiv papers, live at [stellar-trace.tech](https://stellar-trace.tech/). It has two parts:

- a React frontend ([StellarTrace-Front-end](https://github.com/fromearth03/StellarTrace-Front-end)),
  built by Vite and served as static files
- a C++ backend with its own lexicon, forward index and inverted index

This page records a read-only run of SgrA* on both parts on 26 December 2026. Nothing was
changed in either repository or on any server.

## Frontend packages

Command, from the SgrA* repository root:

```bash
python3 -m agent scan path/to/StellarTrace-Front-end --exposed
```

`--exposed` tells the policy that the site is reachable from the internet.

Input: commit `1f3c6b6` of StellarTrace-Front-end and its `package-lock.json`.

| Result | Value |
|---|---|
| Packages resolved from the lockfile | 302 |
| Advisory lookup complete | yes, no feed errors |
| Known advisories | 51, in 20 package versions |
| In packages that the lockfile marks as development only | 46 |
| In packages that the lockfile does not mark as development only | 5 (`cross-spawn` 7.0.6 and `fflate` 0.6.10 and 0.8.2) |
| On the CISA list of exploited vulnerabilities (KEV) | 1, in `vite` 7.2.7 |

### What the policy decided

Every advisory goes through the 20 rules in `core/deployment.guard`.

| Actions | Advisories |
|---|---|
| prepare a fix, alert | 19 |
| prepare a fix, ask a person (no severity score) | 18 |
| prepare a fix | 10 |
| prepare a fix, alert, ask a person (no exploit probability) | 2 |
| prepare a fix, ask a person (no score and no exploit probability) | 1 |
| block deployment, urgent review, prepare a fix, ask a person | 1 |

The blocked case is the Vite advisory on the KEV list, which also has the highest exploit
probability in the scan (EPSS 0.59). It concerns the Vite development server. StellarTrace
serves the output of `vite build` through nginx or Vercel and does not run the development
server in production, so this advisory cannot be reached on the live site. It still matters on
a developer machine that runs `vite --host`. The rules cannot know how a package is used, so
they block and ask a person, which is the intended behaviour.

### Recommended follow-up for StellarTrace

1. Update `vite` to 7.3.8 or later. That version is past the fix for all 11 `vite`
   advisories, including the one on the KEV list.
2. Run `npm audit fix` for the remaining development tools.
3. Check whether the app passes untrusted ZIP data to `fflate`. If it does not, the
   `fflate` advisory cannot be reached.

## C++ backend

Command, with the LineVul setup from [linevul.md](linevul.md):

```bash
python3 -m agent review-scan path/to/own-code --out linevul-stellartrace.json
```

Input: commit `b643a5d` of StellarTrace. Only the project's own code was scanned: `main.cpp`
and the 10 headers in `include/`, 1,796 lines in all. The bundled libraries in
`include/external` were left out, because they are not StellarTrace code.

| Result | Value |
|---|---|
| Functions found | 55 |
| Files skipped | 0 |
| Functions at or above the 0.5 threshold | 5 |
| Time on a laptop CPU | 40 seconds |

The flagged functions, highest score first:

| Function | Score | Line ranked first by LineVul |
|---|---|---|
| `astronomicalunitc.hpp` `createIndexFile` (lines 22 to 61) | 0.999 | 51, writes one row of the document index |
| `ForwardIndex.hpp` lines 65 to 173 | 0.999 | 86, reads a JSON field as a string |
| `Lexiconfolder.hpp` lines 25 to 76 | 0.999 | 40, prints an open-file error |
| `ForwardIndex.hpp` `lexiconCreater` (lines 42 to 55) | 0.999 | 50, removes commas from a word ID |
| `Lexicon.hpp` `readfile_createmap` (lines 58 to 142) | 0.776 | 66, reads the input file line by line |

### What a person found when checking these

LineVul only points at code. A person must decide what is real. Reading the five functions:

- `lexiconCreater` calls `std::stoul` on each ID without a `try` block. A damaged lexicon line
  throws an exception and stops the program at startup.
- `createIndexFile` reads `obj["id"]` into a `std::string` outside the `try` block. A dataset
  line without a string `id` throws an exception.
- The other three functions read local files with checks on each step. No defect was found in
  them.

All five functions read files that the indexer itself writes. The `/adddoc` route sets the
`id` field before it saves a document, so web input does not reach the two weak spots. These
are robustness issues, not security holes. This matches the LineVul limits in
[linevul.md](linevul.md): the scores are hints for a reviewer, not verdicts.

## What this run shows and what it does not

- SgrA* read a real project's lockfile, matched it against the live OSV, EPSS and KEV feeds,
  and applied the same policy that runs on the demo shop.
- LineVul ran offline on real C++ that was not written for this project, and a person checked
  every function it flagged.
- This was a scan only. SgrA* did not update or deploy StellarTrace. Live updates need the
  project's tests and a release hook, and StellarTrace's frontend is deployed by Vercel.
- The backend's bundled libraries (`cpp-httplib` and `nlohmann/json`) are copied into
  `include/external` rather than installed by a package manager, so the package scan cannot see
  them.
