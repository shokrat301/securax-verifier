# SecuraX Report Verifier

An open, standalone verifier for [SecuraX](https://www.securax.io) security
reports. SecuraX is a local-first security health check: your scan runs on your
own machine and every exported report is bound to a **SHA-256 integrity proof**.

This repo lets **anyone** — a client, an auditor, an insurer — independently
confirm that a `SecuraX_Report.json` file has not been altered since it was
generated. You don't need SecuraX or an account to run it.

## Verify a report

```bash
node verify-securax-report.cjs SecuraX_Report.json
```

- `Result: VALID` — the report matches its integrity proof, unchanged.
- `Result: MISMATCH` — the report or its scan data was modified after export.

## How it works

The verifier recomputes SHA-256 over the canonical (stable-key-order) JSON of the
report's scan scope and compares it to the embedded `integrity.hash`. It also
recomputes the export-artifact hash over the full payload (excluding the integrity
block itself). No network calls, no telemetry — read the source, it's short.

## The rules behind the findings

SecuraX findings are produced by **deterministic rules**, not AI. The full catalog
of every rule and severity is published in [`RULES.md`](RULES.md). Same scan in →
same findings out, every time.

## License

MIT — see [LICENSE](LICENSE).
