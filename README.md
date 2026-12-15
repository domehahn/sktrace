# sktrace

[![CI](https://github.com/domehahn/sktrace/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/sktrace/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/sktrace)](https://goreportcard.com/report/github.com/domehahn/sktrace)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/sktrace.svg)](https://pkg.go.dev/github.com/domehahn/sktrace)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/sktrace)](https://github.com/domehahn/sktrace/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/sktrace/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototype-orange.svg)](https://github.com/domehahn/sktrace#maturity)

`sktrace` records **evidence-backed traces of the skill lifecycle**: it ingests signed skrun execution receipts and signed skgate decisions/authorizations, stores them in a tamper-evident hash-chained file, answers "which decision allowed this run?" (`decision -> authorization -> run -> receipt`) and exports spans as OTLP/HTTP JSON. Spans are **derived** from verified evidence, never reported by the caller.

## Maturity

**Prototype, not production-ready.** It is a CLI over one local file. It has not been deployed, load-tested or integrated with skrun/skgate/ADP.

| Capability | State |
| --- | --- |
| Correlation keys `decision_id`, `authorization_id`, `run_id`, `attempt_id` on every receipt span; trace id derived from them or taken from a W3C `traceparent` | implemented ([docs/TRACE_CONTRACT.md](docs/TRACE_CONTRACT.md)) |
| Receipt ingest: Ed25519 signature verified against pinned keys (format pinned to skrun main, golden receipt produced by skrun's own code), unsigned/wrongly signed/uncorrelated receipts refused | implemented |
| skgate decision and execution authorization ingest (DSSE Ed25519, pinned keys) | implemented |
| Duration is the measured/signed time difference; it can no longer be supplied (`record --duration` removed) | implemented |
| Tamper-evident store: SHA-256 hash chain, 0600, verified on every open and append, `sktrace verify [--head-seq --head-hash]` | implemented; tail truncation needs an externally pinned head |
| Redaction (no prompts, content or credential-like values; receipt stdout/stderr/denied values never copied) | implemented as deny-by-pattern, heuristic |
| OTLP/HTTP JSON export (file or collector, bearer only over https/loopback, no redirects) | implemented; tested against a stub collector only, not a real OpenTelemetry collector |
| Chain query with consistency checks across links; exit 2 on a missing or inconsistent link | implemented |
| skgate audit-event ingest, skrun `--trace-parent` and receipt spooling (M-T4), skpm/skil/skeval/ADP spans | **not implemented** |
| Ingest service / retention / rotation / multi-node store | **not implemented** (single file, O(n) append) |
| Receipt-key and skgate-key distribution, key rotation windows | **not implemented** (plain public key list) |
| Metrics and logs (E14-R007/R020), Grafana dashboards | **not implemented** |

`sktrace record` still exists as a local stopwatch around a command; its spans are stored with `unverified: true`, are excluded by `--verified-only`, can never complete a chain, and are marked in the OTLP export.

## Usage

```bash
go install github.com/domehahn/sktrace/cmd/sktrace@latest

# evidence (verified before it is stored; keys files hold hex Ed25519 public keys, one per line)
sktrace ingest decision      --file decision.json      --keys skgate.keys
sktrace ingest authorization --file authorization.json --keys skgate.keys
sktrace ingest receipt       --file receipt.json       --keys skrun-receipt.keys [--trace-parent 00-<trace>-<span>-01]

# questions
sktrace chain  --authorization-id <id>        # exit 2 if a link is missing or the links disagree
sktrace query  --run-id <id> --verified-only
sktrace verify [--head-seq N --head-hash H]   # exit 2 if the hash chain is broken
sktrace export --otlp-endpoint https://collector:4318/v1/traces --token-env OTLP_TOKEN
sktrace export --out spans.otlp.json

# local stopwatch, NOT evidence
sktrace record --name build --skill sha256:<digest> -- ./run.sh

sktrace cost --model gpt-4o --prompt-tokens 2500 --completion-tokens 800
```

The default store is `~/.sktrace/traces.jsonl` (directory 0700, file 0600); use `--db` to choose another. `decision.json` / `authorization.json` are the DSSE envelopes skgate returns (`signed_decision`, `signed_authorization`), `receipt.json` is the signed receipt skrun writes.

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each security guard in turn; every mutant must be killed
```
