# Security Policy

## Reporting Security Issues
Please report vulnerabilities privately via GitHub Security Advisories.

## Status
Prototype. See the README maturity table.

## What the code enforces (each item is covered by a test and a mutation check)
- Receipt-derived spans require a valid Ed25519 receipt signature from a pinned key and the four correlation ids; unsigned, foreign-signed, modified or uncorrelated receipts are refused.
- Durations cannot be supplied: the store refuses any span whose `duration_ms` differs from `end - start`; `record --duration` no longer exists.
- Locally recorded spans are always `unverified` and never complete an evidence chain.
- skgate decisions and authorizations are only recorded after DSSE verification against pinned keys.
- The store is a SHA-256 hash chain, 0600, verified before every append; a tampered file is refused by every command.
- Receipt content (stdout, stderr, denied-action values, error text) is never copied into spans; attributes and free text pass a deny-by-pattern filter for prompts, content and credentials.
- Exports: bearer tokens only over https or loopback, no redirects, no credentials in URLs.

## What it does not protect against
- Someone who can write the store file *and* recompute hashes, or truncate its tail, unless the head is pinned elsewhere.
- A compromised receipt or skgate signing key (there is no revocation or rotation window handling for these keys yet: keys are a plain list).
- Content that evades the pattern filter; the filter is a safety net, not a classifier.
- A receipt that skrun signed but that lies (the receipt is trusted as far as skrun is).
- Denial of service through very large stores (append is O(n)) or concurrent writers.
