# Trace contract (v1.1, prototype)

Goal: for any skill execution, answer from verified evidence which admission decision allowed it, under which execution authorization, in which run and attempt (and skgate's signed consumption of that attempt), with which signed receipt, how long it took, how it ended, and what skgate later revoked or quarantined (admission -> execution -> revocation).

## Principles

1. **Spans are derived, not reported.** A span with `source: skrun-receipt` is built only from a skrun receipt whose Ed25519 signature verified against a pinned key (v2: the key named by the DSSE `keyid`, valid at `finished_at`). Times, outcome and ids come from the signed receipt. There is no caller-supplied duration anywhere: `duration_ms` must equal `end_time - start_time` or the store refuses the span.
2. **Unsigned or uncorrelated receipts are refused.** A receipt without `decision_id`, `authorization_id`, `run_id` and `attempt_id` is not evidence of an authorized execution and is rejected even when signed. A v2 receipt with a `mode` (`skrun exec --evaluation`) is refused: it is never evidence of a production execution.
3. **Self-measured spans are labelled.** `sktrace record` spans have `source: record`, `unverified: true`; they never count as receipts in a chain, `--verified-only` excludes them, and the OTLP export carries `sktrace.unverified=true`.
4. **No content.** Prompts, completions, source, stdout/stderr, denied-action values and error text are never copied from a receipt. Attributes are limited to identifiers, digests and outcome facts and pass the redaction filter (`pkg/redact`) when stored.

## Correlation keys (mandatory on a receipt span)

| Key | Source | OTLP attribute |
| --- | --- | --- |
| `decision_id` | receipt (signed) | `skgate.decision_id` |
| `authorization_id` | receipt (signed) | `skgate.authorization_id` |
| `run_id` | receipt (signed) | `skrun.run_id` |
| `attempt_id` | receipt (signed) | `skrun.attempt_id` |
| `artifact_digest` (tree digest of what ran) | receipt (v1 `artifact_digest`, v2 `tree_digest`) | `skill.artifact_digest` |
| `package_digest` (admission digest) | v2 receipt (signed); absent for v1 | `skill.package_digest` |
| `policy_digest` | receipt | `skrun.policy_digest` |
| `receipt_digest` = sha256 of the receipt's canonical bytes (v1, signature excluded) or of the signed DSSE payload bytes (v2) | computed | `skrun.receipt_digest` |
| `aborted` | receipt (v1 `aborted`, v2 `abort_reason`; v2 adds an `aborted` event at the signed `aborted_at`) | `skrun.aborted` |
| `environment`, `tenant` | v2 receipt (signed). Not in a v1 receipt: then reported by `sktrace chain` from the signed skgate authorization, never taken from the caller | `deployment.environment`, `tenant.id` (only when known) |

v2 attributes also carry `receipt.schema` (`skrun.receipt/v2`), `receipt.key_id` and `receipt.file_digest` (sha256 of the receipt file as ingested: the value skrun reports to skgate `.../complete` as `receipt_digest` when the file is unchanged).

`trace_id`: v2: the trace id of the receipt's **signed** `trace_parent`, and the span's parent is its parent id; a `--trace-parent` that differs from the signed one is refused. v1: the one from a W3C `traceparent` given to `ingest receipt --trace-parent`; otherwise `sha256("sktrace.trace.v1\0" + authorization_id + "\0" + run_id + "\0" + attempt_id)[:16]` (hex), so re-ingesting cannot fork a trace and two attempts never share one. `span_id`: first 8 bytes of sha256 of the receipt digest. The same receipt ingested twice is refused (`already recorded`).

## Evidence accepted

| Kind | Format | Verification |
| --- | --- | --- |
| skrun receipt v2 | DSSE, payload type `application/vnd.skrun.receipt.v2+json`, payload `skrun.receipt/v2` (skillspec `schemas/skrun-receipt-v2.schema.json`) | exactly like skrun `receipt.VerifyV2`: payloadType first, exactly one signature, key selected by `keyid` among the trusted keys (never by trying every key), Ed25519 over `PAE(type, payload bytes)`, strict parse (unknown and duplicate members refused), `key_id == keyid`, every schema relation, key not revoked and inside `not_before`/`not_after` at `finished_at`; additionally the payload is validated against the vendored skillspec schema (commit `6713047`, sha256 pinned in `pkg/receipt/skillspec/PIN`). The skillspec example envelope verifies (test) |
| skrun receipt v1 | JSON, schema `1.0.0` (skrun `internal/receipt`), `signature` = hex Ed25519 over `json.Marshal(receipt without signature, signature_algorithm)`, `signature_algorithm: "ed25519"` | pinned public keys (`--keys`; keys revoked or outside their window at `finished_at` are left out); unknown JSON members are refused because the signed bytes are the re-marshalled struct; golden test uses a receipt produced by skrun's own code. Deprecated: `--v1-not-after <cut-over>` refuses v1 receipts that finished after the v2 cut-over |
| skgate decision | DSSE, payload type `application/vnd.skgate.decision.v1+json` | Ed25519 over `PAE(type, payload)`, canonical base64, no duplicate members, `key_id` names the signing key, `decision` must be `ALLOW` |
| skgate execution authorization | DSSE, payload type `application/vnd.skgate.execution-authorization.v1+json` | same; needs `authorization_id`, `run_id`, `decision_id`, sha256 `artifact_digest` |
| skgate consumption | DSSE, payload type `application/vnd.skgate.consumption.v1+json` (`skgate.consumption/v1`) | same; needs `authorization_id`, `run_id`, `attempt_id`, `1 <= use_number <= max_uses`, RFC 3339 `consumed_at`. A replayed consumption of the same attempt and use (`replay: true`) is the same fact |
| skgate revocation feed page | DSSE, payload type `application/vnd.skgate.revocation-feed.v1+json`, the bare envelope or the whole `GET /api/v1/revocations/feed` answer | skgate's own verifier `pkg/revfeed.Verify` (module pinned to skgate commit `c6fcb7d3`): signed by an active skgate decision key, the expected `gate_id`, production when `--require-production`, the nonce when given, at most 5 minutes valid and not expired, and it must continue exactly the history already recorded for that gate (rollback, replay, gap and fork are refused). The consumer state is rebuilt from the recorded events; a refused page records nothing; a page's events are recorded in one append under the store lock, and only if the recorded head is still the one the page was verified against |

Key files: one hex Ed25519 public key per line (key id `sha256:<hex(sha256(key))>`, no window), or the JSON key set of skrun/skgate `{"keys":[{"key_id","public_key_hex","not_before","not_after","revoked"}]}` (`key_id` must be the id of its key). Windows are applied at the time of the statement: a v2 receipt at `finished_at`, a v1 receipt at its `finished_at`, a skgate decision/authorization/consumption at `issued_at` (by the key that verified it), a revocation feed page at verification time. A revoked key verifies nothing.

A receipt whose `decision_id`, tree digest, package digest, environment, tenant (`default` when the decision has none) or run differs from a **recorded** decision or authorization it names is refused at ingest (exit 2); if the statements are recorded later, `sktrace chain` reports the disagreement.

Expired authorizations are valid evidence of the past; a run is, however, checked to start inside the authorization's validity window.

## Chain query

`sktrace chain --authorization-id A` (or `--decision-id`, `--run-id`) returns, in order, `decision -> authorization -> [consumption] -> run -> receipt` (one consumption/run/receipt group per attempt), followed by every recorded revocation-feed event that concerns the decision (its artifact and package digests and `evidence:<evidence_digest>`, in the decision's environment and tenant with skgate's scoping rule; an unquarantine is shown after the quarantine it lifts). `blocked: true` says a revocation or quarantine is in force. It fails (exit 2) when:

- a link is missing (no recorded decision, no authorization, no receipt; with `--require-consumption` also no consumption for an attempt);
- the authorization names another decision, another artifact digest, another environment or tenant than the decision;
- a receipt carries another run id, decision id or artifact digest than the authorization (a receipt for a different tree than the one authorized);
- the run started before the authorization was issued or after it expired;
- a receipt ran another tree than the decision admitted, or (v2) signs another package digest, environment or tenant than the decision or authorization;
- a consumption names another run, decision, environment or admitted digest, or was made after the run started (more than one minute of clock skew);
- a run started while a revocation or quarantine of the decision's artifact or evidence was in force (by the event's `at`).

## Store

JSON lines, one entry per line: `seq, recorded_at, kind (span|link|revocation), span|link|revocation, prev_hash, hash`; `hash = SHA-256("sktrace.chain.v1\n" || JSON of the entry with empty hash)`. Mode 0600 (directory 0700); verified completely when opened and before every append (so a tampered chain is never extended); appends from several processes are serialised with a file lock. Editing, deleting, inserting or re-ordering is detected. Tail truncation or a consistent rewrite is detected only against a head (`seq`, `hash`) pinned elsewhere: `sktrace verify --head-seq N --head-hash H`.

## Spool

`sktrace ingest spool --dir D --keys K` ingests every regular `*.json` file of D (not recursive, name order) like `ingest receipt`; receipts already recorded are skipped, files are never moved or deleted, and the exit status is 2 when any receipt was refused.

## Not part of v1.1

Keys from the skgate trust registry (root-signed, versioned; key files are still distributed by the operator), skgate decision v1.1 (`production`, `gate_id`) as a source, skvault audit-head anchors, retention, redaction of free-form skill-authored spans beyond pattern matching, metrics/logs, sampling, a network ingest endpoint.
