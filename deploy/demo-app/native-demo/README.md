# Safe C baseline for the LineVul demo

`cart_total.safe.txt` is a copy of `native/cart_total.c` for reference. The
workflow reads the compiled helper and its test in `native/`.

Measured locally using CPU inference and the official checkpoint recorded in
`linevul/provenance.json` before the line eligibility filter. Neither function
crossed the 0.5 review threshold.

| Function | Vulnerable-class probability | Ranked source lines |
| --- | ---: | --- |
| `cart_total` in `native/cart_total.c` | 0.00004794418782694265 | 3, 5, 11, 10, 14 |
| `main` in `native/cart_total_test.c` | 0.00005413541293819435 | 7, 11, 12, 13, 14 |

To reproduce from the GuardPolicy worktree with the local LineVul setup:

```bash
linevul/.venv/bin/python -m linevul.infer deploy/demo-app \
  --commit "$(git rev-parse HEAD)" --out /tmp/guardpolicy-source-review.json
```

The fake GitHub server in `tests/test_source_workflow.py` supplies a synthetic
high score with analyzer evidence to verify that alert and urgent review commands
are recorded.
