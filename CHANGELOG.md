# Changelog

## 0.3.0 (WP9: receipt v2 and skgate audit ingest)

### Added

- `pkg/receipt`: receipt v2 (`application/vnd.skrun.receipt.v2+json`, `skrun.receipt/v2`). `VerifyV2` refuses what skrun's `VerifyV2`
  refuses, in the same order: wrong payloadType, not exactly one signature, unknown or empty keyid (the key is selected by keyid, never by
  trying every key), bad signature, duplicate or unknown members, `key_id != keyid`, any schema relation, and a key that is revoked or outside
  `not_before`/`not_after` at `finished_at`. In addition, the payload is validated against the skillspec schema vendored from skillspec
  commit `6713047` (embedded; sha256 checked before use and by `TestVendoredSkillspecPin`). Trailing data after the envelope or payload is
  refused as well.
- JSON key sets (`{"keys":[{key_id, public_key_hex, not_before, not_after, revoked}]}`, as in skrun and skgate) for every `--keys` option;
  the hex-per-line format still works.
- `pkg/ingest`: `ReceiptV2` and `AnyReceipt`. A v2 span takes its trace from the receipt's signed `trace_parent` (a different
  `--trace-parent` is refused) and carries package digest, environment and tenant from the signed receipt. Evaluation-mode receipts are refused.
  `--v1-not-after` refuses v1 receipts that finished after the v2 cut-over.
- `pkg/gateenv`: skgate consumption envelopes (`application/vnd.skgate.consumption.v1+json`); `evidence_digest` of a decision is recorded.
- `pkg/revocations`: skgate's signed revocation feed, verified with skgate's own `pkg/revfeed` (module
  `github.com/domehahn/skgate` pinned to commit `c6fcb7d3`). The consumer state is rebuilt from the recorded events. A refused page (bad
  signature, other gate or mode, nonce, stale, rollback/replay, gap, fork) records nothing. A page is recorded in one append under the store
  lock, and only if the recorded head is still the one the page was verified against.
- `pkg/store`: `revocation` entries, `consumption` links, `AppendRevocations`, `Revocations`, `RevocationHead`. Existing store files stay
  valid (the entry hash covers only members that are present).
- `pkg/chain`: `decision -> authorization -> [consumption] -> run -> receipt -> revocation`. New problems: the receipt tree digest differs from
  the decision's, the v2 package digest, environment or tenant differs from the decision or authorization, a consumption contradicts the
  receipt or authorization or came after the run started, a run started while a revocation or quarantine was in force. `--require-consumption`
  makes the consume link required. `CheckAgainstStore` is used at ingest.
- CLI: `ingest consumption`, `ingest revocations`, `sync revocations`, `ingest spool`, `chain --require-consumption`, `ingest receipt
  --v1-not-after`.
- OTLP: `skill.package_digest`.

### Changed

- `ingest receipt` accepts v2 and v1, and refuses (exit 2) a receipt that contradicts a recorded decision or authorization it names. Before,
  such a v1 receipt was stored and only `chain` reported it.
- Go 1.25 is required (`golang.org/x/text` v0.39.0 via `github.com/santhosh-tekuri/jsonschema/v6`). CI uses the version from `go.mod`.
- `scripts/mutation_check.py`: 26 new mutants for the v2, consumption, revocation and correlation guards (91 in total, all killed).

## 0.2.0

- Derived spans from signed receipts, hash-chained store, chain query, OTLP export (M-T1..T3).
