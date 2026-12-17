# Trace contract (v1, prototype)

Goal: for any skill execution, answer from verified evidence which admission decision allowed it, under which execution authorization, in which run and attempt, with which signed receipt, how long it took and how it ended.

## Principles

1. **Spans are derived, not reported.** A span with `source: skrun-receipt` is built only from a skrun receipt whose Ed25519 signature verified against a pinned key. Times, outcome and ids come from the signed receipt. There is no caller-supplied duration anywhere: `duration_ms` must equal `end_time - start_time` or the store refuses the span.
2. **Unsigned or uncorrelated receipts are refused.** A receipt without `decision_id`, `authorization_id`, `run_id` and `attempt_id` is not evidence of an authorized execution and is rejected even when signed.
3. **Self-measured spans are labelled.** `sktrace record` spans have `source: record`, `unverified: true`; they never count as receipts in a chain, `--verified-only` excludes them, and the OTLP export carries `sktrace.unverified=true`.
4. **No content.** Prompts, completions, source, stdout/stderr, denied-action values and error text are never copied from a receipt. Attributes are limited to identifiers, digests and outcome facts and pass the redaction filter (`pkg/redact`) when stored.

## Correlation keys (mandatory on a receipt span)

| Key | Source | OTLP attribute |
| --- | --- | --- |
| `decision_id` | receipt (signed) | `skgate.decision_id` |
| `authorization_id` | receipt (signed) | `skgate.authorization_id` |
| `run_id` | receipt (signed) | `skrun.run_id` |
| `attempt_id` | receipt (signed) | `skrun.attempt_id` |
| `artifact_digest` (tree digest of what ran) | receipt | `skill.artifact_digest` |
| `policy_digest` | receipt | `skrun.policy_digest` |
| `receipt_digest` = sha256 of the receipt's canonical bytes (signature excluded) | computed | `skrun.receipt_digest` |
| `aborted` | receipt | `skrun.aborted` |
| `environment`, `tenant` | **not in the receipt**; reported by `sktrace chain` from the signed skgate authorization, never taken from the caller | `deployment.environment`, `tenant.id` (only when known) |

`trace_id`: the one from a W3C `traceparent` given to `ingest receipt --trace-parent`; otherwise `sha256("sktrace.trace.v1\0" + authorization_id + "\0" + run_id + "\0" + attempt_id)[:16]` (hex), so re-ingesting cannot fork a trace and two attempts never share one. `span_id`: first 8 bytes of sha256 of the receipt digest. The same receipt ingested twice is refused (`already recorded`).

## Evidence accepted

| Kind | Format | Verification |
| --- | --- | --- |
| skrun receipt | JSON, schema `1.0.0` (skrun `internal/receipt`), `signature` = hex Ed25519 over `json.Marshal(receipt without signature, signature_algorithm)`, `signature_algorithm: "ed25519"` | pinned public keys (`--keys`); unknown JSON members are refused because the signed bytes are the re-marshalled struct; golden test uses a receipt produced by skrun's own code |
| skgate decision | DSSE, payload type `application/vnd.skgate.decision.v1+json` | Ed25519 over `PAE(type, payload)`, canonical base64, no duplicate members, `key_id` names the signing key, `decision` must be `ALLOW` |
| skgate execution authorization | DSSE, payload type `application/vnd.skgate.execution-authorization.v1+json` | same; needs `authorization_id`, `run_id`, `decision_id`, sha256 `artifact_digest` |

Expired authorizations are valid evidence of the past; a run is, however, checked to start inside the authorization's validity window.

## Chain query

`sktrace chain --authorization-id A` (or `--decision-id`, `--run-id`) returns, in order, `decision -> authorization -> run -> receipt` (one run/receipt pair per attempt). It fails (exit 2) when:

- a link is missing (no recorded decision, no authorization, no receipt);
- the authorization names another decision, another artifact digest, another environment or tenant than the decision;
- a receipt carries another run id, decision id or artifact digest than the authorization (a receipt for a different tree than the one authorized);
- the run started before the authorization was issued or after it expired.

## Store

JSON lines, one entry per line: `seq, recorded_at, kind (span|link), span|link, prev_hash, hash`; `hash = SHA-256("sktrace.chain.v1\n" || JSON of the entry with empty hash)`. Mode 0600 (directory 0700); verified completely when opened and before every append (so a tampered chain is never extended); appends from several processes are serialised with a file lock. Editing, deleting, inserting or re-ordering is detected. Tail truncation or a consistent rewrite is detected only against a head (`seq`, `hash`) pinned elsewhere: `sktrace verify --head-seq N --head-hash H`.

## Not part of v1

skgate audit events as a source, skrun `--trace-parent` and receipt spool (M-T4), retention, redaction of free-form skill-authored spans beyond pattern matching, metrics/logs, sampling, a network ingest endpoint.
