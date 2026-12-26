# SgrA* (GuardPolicy)

A security agent that finds packages with known security holes, updates them, tests the result
and puts the safe version live. When an update breaks the app, an LLM writes the repair and a
person must approve it.

**[Live dashboard](https://sgra.stellar-trace.tech)** ·
[Demo shop](https://sgra.stellar-trace.tech/shop) ·
[Guide](https://sgra.stellar-trace.tech/docs) ·
[Commands](docs/usage.md)

[![The live dashboard: 6 advisories before the update and 0 after](docs/screenshots/overview.jpg)](https://sgra.stellar-trace.tech)

## A real run

On 8 December 2026 the agent worked on the live demo shop, which had 6 known advisories.

1. It updated `lodash` from 4.17.20 to 4.18.1 and `marked` from 2.1.3 to 4.0.10.
2. The new `marked` broke the shop page, so the tests failed and nothing went live.
3. Gemini wrote a patch, and the tests passed in a container without network or secrets.
4. A person reviewed and merged the pull request.
5. The agent tested and scanned again, then switched the shop to the new version. The scan
   showed 0 advisories.

## How it works

| Step | What happens |
|---|---|
| Scan | Reads the lockfiles and checks OSV, EPSS, CISA KEV and Exploit-DB |
| Decide | 20 rules in our own policy language choose the action |
| Update | Builds the new version next to the live one and runs the tests |
| Repair | Asks the LLM for a patch if the tests fail, at most 3 times |
| Deploy | Switches traffic only after the health checks pass |
| Roll back | Returns to the old version if the new one fails |

If a score or a package list is missing, the agent asks a person. It never guesses.

## Built with

- **Java 21:** the policy language (ANTLR 4), immutable data types, and one worker thread for
  each project.
- **Python, standard library only:** scanning, updates, releases and the dashboard server.
- **Docker and GitHub Actions:** isolated tests, two-version deployment and automatic delivery.
- **LineVul, cppcheck and flawfinder:** hints about risky C and C++ code for a human reviewer.

## Run it

You need Python 3.11 or later, Java 21 and Bash. No API key is needed.

```bash
bash scripts/build-core.sh
python3 -m agent scan fixtures/multi-ecosystem
python3 -m agent dashboard
```

Open http://127.0.0.1:8765. The example project has old packages on purpose, so the scan
reports findings.

Run all tests:

```bash
bash scripts/test-core.sh
python3 -m unittest discover -s tests
```

## Limits

- Scans cover npm, Python, Go, Rust, Java, .NET, PHP and Ruby. Live deployment and LLM repair
  cover npm only. A local demo also updates the other languages.
- LineVul found 22% of the vulnerable functions in our test, so its results are only hints.
- The agent calculates CVSS v3 scores. An advisory with only a v4 score goes to a person.

## Documentation

[Commands](docs/usage.md) · [Architecture](docs/architecture.md) · [LLM repair](docs/llm-repair.md) ·
[C/C++ review](docs/linevul.md) · [Research papers](docs/papers/README.md) ·
[Deployment](deploy/README.md) · [Bug log](docs/bug-log.md) ·
[Course concepts](docs/concept-mapping.md) · [Case study: StellarTrace](docs/case-study-stellartrace.md)

## Team

Semester project for SE-314 Software Construction:
[Ali Akbar](https://github.com/fromearth03), [Danyal Khalid](https://github.com/d-khalid),
[Shahzaib Ahmad](https://github.com/ShahzaibAhmad05) and
[Muhammad Safiullah](https://github.com/MSafiullah02).

The third-party licenses are in `core/lib`.
