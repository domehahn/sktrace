# sktrace

[![CI](https://github.com/domehahn/sktrace/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/sktrace/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/sktrace)](https://goreportcard.com/report/github.com/domehahn/sktrace)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/sktrace.svg)](https://pkg.go.dev/github.com/domehahn/sktrace)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/sktrace)](https://github.com/domehahn/sktrace/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/sktrace/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototype-orange.svg)](https://github.com/domehahn/sktrace#maturity)

`sktrace` records **evidence-backed traces of the skill lifecycle**: it ingests signed skrun execution receipts (v2 DSSE and legacy v1), signed skgate decisions/authorizations/consumptions and skgate's signed revocation feed, stores them in a tamper-evident hash-chained file, answers "which decision allowed this run, and what was revoked since?" (`decision -> authorization -> consumption -> run -> receipt -> revocation`) and exports spans as OTLP/HTTP JSON. Spans are **derived** from verified evidence, never reported by the caller.

## Maturity

**Prototype, not production-ready.** It is a CLI over one local file. It has not been deployed, load-tested or integrated with skrun/skgate/ADP.

| Capability | State |
| --- | --- |
| Correlation keys `decision_id`, `authorization_id`, `run_id`, `attempt_id` on every receipt span; trace id derived from them or taken from a W3C `traceparent` | implemented ([docs/TRACE_CONTRACT.md](docs/TRACE_CONTRACT.md)) |
| Receipt v2 ingest (DSSE `application/vnd.skrun.receipt.v2+json`): verified exactly like skrun `VerifyV2` (one signature, key by keyid, `key_id == keyid`, key window at `finished_at`, strict parse) plus the vendored skillspec schema (commit and sha256 pinned); the skillspec example envelope verifies; span joins the receipt's signed `trace_parent`; evaluation receipts refused | implemented |
| Receipt v1 ingest (format pinned to skrun, golden receipt produced by skrun's own code), optional v2 cut-over (`--v1-not-after`) | implemented (deprecated format) |
| Receipt vs. decision correlation: decision id, tree and package digest, environment, tenant and run must match the recorded decision/authorization (refused at ingest, flagged by `chain`) | implemented |
| skgate decision, execution authorization and consumption ingest (DSSE Ed25519, pinned keys or JSON key set with windows/revocation) | implemented |
| skgate revocation feed ingest (`ingest revocations` from a file, `sync revocations` from skgate), verified with skgate's `pkg/revfeed` (signature, gate, production, nonce, freshness, rollback/gap/fork); refused pages record nothing | implemented; not run against a deployed skgate |
| Receipt spool directory ingest (`ingest spool`) | implemented (one-shot, no watcher) |
| Duration is the measured/signed time difference; it can no longer be supplied (`record --duration` removed) | implemented |
| Tamper-evident store: SHA-256 hash chain, 0600, verified on every open and append, `sktrace verify [--head-seq --head-hash]` | implemented; tail truncation needs an externally pinned head |
| Redaction (no prompts, content or credential-like values; receipt stdout/stderr/denied values never copied) | implemented as deny-by-pattern, heuristic |
| OTLP/HTTP JSON export (file or collector, bearer only over https/loopback, no redirects) | implemented; tested against a stub collector only, not a real OpenTelemetry collector |
| Chain query with consistency checks across links; exit 2 on a missing or inconsistent link | implemented |
| Other skgate audit records (unsigned `GET /api/v1/decisions`, `complete` records), skvault audit-head anchors, skpm/skil/skeval/ADP spans | **not implemented** |
| Ingest service / retention / rotation / multi-node store | **not implemented** (single file, O(n) append) |
| Key rotation windows and revocation in key files (JSON key set) | implemented |
| Keys from the skgate trust registry (root-signed, versioned) | **not implemented** (key files are distributed by the operator) |
| Metrics and logs (E14-R007/R020), Grafana dashboards | **not implemented** |

`sktrace record` still exists as a local stopwatch around a command; its spans are stored with `unverified: true`, are excluded by `--verified-only`, can never complete a chain, and are marked in the OTLP export.

## Usage

```bash
go install github.com/domehahn/sktrace/cmd/sktrace@latest

# evidence (verified before it is stored; key files hold hex Ed25519 public keys, one per line, or a JSON key set
# {"keys":[{"key_id":"sha256:..","public_key_hex":"..","not_before":"..","not_after":"..","revoked":false}]})
sktrace ingest decision      --file decision.json      --keys skgate.keys
sktrace ingest authorization --file authorization.json --keys skgate.keys
sktrace ingest consumption   --file consumption.json   --keys skgate.keys
sktrace ingest receipt       --file receipt.json       --keys skrun-receipt.keys [--v1-not-after 2027-01-01T00:00:00Z]
sktrace ingest spool         --dir /var/spool/skrun    --keys skrun-receipt.keys
sktrace ingest revocations   --file feed.json          --keys skgate.keys --gate-id gate-prod-1 --require-production
sktrace sync revocations     --url https://skgate.example --token-env SKGATE_TOKEN --keys skgate.keys --gate-id gate-prod-1 --require-production

# questions
sktrace chain  --authorization-id <id> [--require-consumption]   # exit 2 if a link is missing or the links disagree
sktrace query  --run-id <id> --verified-only
sktrace verify [--head-seq N --head-hash H]   # exit 2 if the hash chain is broken
sktrace export --otlp-endpoint https://collector:4318/v1/traces --token-env OTLP_TOKEN
sktrace export --out spans.otlp.json

# local stopwatch, NOT evidence
sktrace record --name build --skill sha256:<digest> -- ./run.sh

sktrace cost --model gpt-4o --prompt-tokens 2500 --completion-tokens 800
```

The default store is `~/.sktrace/traces.jsonl` (directory 0700, file 0600); use `--db` to choose another. `decision.json` / `authorization.json` / `consumption.json` are the DSSE envelopes skgate returns (`signed_decision`, `signed_authorization`, the signed consume answer), `receipt.json` is the signed receipt skrun writes (v2 DSSE envelope, or a v1 receipt), `feed.json` is a signed page of `GET /api/v1/revocations/feed` (bare envelope or the whole answer). See [docs/TRACE_CONTRACT.md](docs/TRACE_CONTRACT.md) and [CHANGELOG.md](CHANGELOG.md).

Building needs Go 1.25 (`golang.org/x/text` v0.39.0, a dependency of the JSON Schema validator, requires it). skgate's `pkg/revfeed` is a module dependency pinned to skgate commit `c6fcb7d3`; fetch it with `GOPRIVATE=github.com/domehahn/skgate`.

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each security guard in turn; every mutant must be killed
```
