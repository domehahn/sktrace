#!/usr/bin/env python3
"""Mutation check: break each security-relevant guard, require that the tests notice, restore the file.

usage: scripts/mutation_check.py
Exit status 0 only if every mutation was killed (a test failed). Files are restored byte for byte, also on SIGINT/SIGTERM.
"""
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (name, file, old, new, test selector); old must occur exactly once in file
M = [
    # spans: measured durations only
    ("trace: supplied duration accepted", "pkg/trace/trace.go", "case s.DurationMs != MeasuredMs(s.StartTime, s.EndTime):", "case false:", "./pkg/trace"),
    ("trace: tracer does not measure", "pkg/trace/trace.go", "s.DurationMs = s.EndTime.Sub(s.StartTime).Milliseconds()", "s.DurationMs = 100", "./pkg/trace"),
    ("trace: manual span may claim to be verified", "pkg/trace/trace.go", "case s.Source == SourceManual && !s.Unverified:", "case false:", "./pkg/trace"),
    ("trace: receipt span without receipt digest", "pkg/trace/trace.go", 'case s.Source == SourceReceipt && (s.Unverified || s.ReceiptDigest == ""):', "case false:", "./pkg/trace"),
    ("trace: new spans start verified", "pkg/trace/trace.go", "Source: SourceManual, Unverified: true,", "Source: SourceManual, Unverified: false,", "./pkg/trace"),
    ("trace: all-zero ids accepted", "pkg/trace/trace.go", "return !zero", "return zero || !zero", "./pkg/trace"),
    # receipt
    ("receipt: other signature algorithm accepted", "pkg/receipt/receipt.go", 'if r.SignatureAlgorithm != "ed25519" {', "if false {", "./pkg/receipt"),
    ("receipt: signature not verified against the keys", "pkg/receipt/receipt.go", "if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, data, sig) {", "if len(k) == ed25519.PublicKeySize && (ed25519.Verify(k, data, sig) || true) {", "./pkg/receipt"),
    ("receipt: unknown members accepted", "pkg/receipt/receipt.go", "dec.DisallowUnknownFields()", "", "./pkg/receipt"),
    ("receipt: trailing data accepted", "pkg/receipt/receipt.go", "if dec.More() {", "if false {", "./pkg/receipt"),
    ("receipt: digest covers the signature", "pkg/receipt/receipt.go", 'clone.Signature = ""\n\tclone.SignatureAlgorithm = ""', 'clone.SignatureAlgorithm = ""', "./pkg/receipt"),
    # ingest
    ("ingest: correlation keys optional", "pkg/ingest/ingest.go", 'if v == "" {', 'if v == "" && false {', "./pkg/ingest"),
    ("ingest: receipt schema not checked", "pkg/ingest/ingest.go", "if r.SchemaVersion != receipt.SchemaVersion {", "if false {", "./pkg/ingest"),
    ("ingest: signature not verified", "pkg/ingest/ingest.go", "if err := r.Verify(keys); err != nil {", "if err := r.Verify(keys); err != nil && false {", "./pkg/ingest"),
    ("ingest: duration supplied instead of derived", "pkg/ingest/ingest.go", "DurationMs: trace.MeasuredMs(r.StartedAt, r.FinishedAt)", "DurationMs: 5", "./pkg/ingest"),
    ("ingest: failures reported as OK", "pkg/ingest/ingest.go", 'if r.Result != "SUCCESS" || r.ExitCode != 0 ||', "if false ||", "./pkg/ingest"),
    ("ingest: stderr copied into the span", "pkg/ingest/ingest.go", '"denied_actions":    fmt.Sprint(len(r.DeniedActions)),', '"denied_actions":    fmt.Sprint(len(r.DeniedActions)), "note": r.Stderr,', "./pkg/ingest"),
    ("ingest: random trace ids", "pkg/ingest/ingest.go", 'traceID, parent := derivedTraceID(r), ""', 'traceID, parent := trace.GenerateID(16), ""', "./pkg/ingest"),
    ("ingest: digests not validated", "pkg/ingest/ingest.go", "if !isDigest(r.ArtifactDigest) || !isDigest(r.PolicyDigest) {", "if false {", "./pkg/ingest"),
    ("ingest: time order not validated", "pkg/ingest/ingest.go", "if r.FinishedAt.Before(r.StartedAt) || r.StartedAt.IsZero() {", "if false {", "./pkg/ingest"),
    # store
    ("store: prev_hash not checked", "pkg/store/store.go", "case e.PrevHash != prev:", "case e.PrevHash != prev && false:", "./pkg/store"),
    ("store: sequence not checked", "pkg/store/store.go", "case e.Seq != n+1:", "case e.Seq != n+1 && false:", "./pkg/store"),
    ("store: hash not recomputed", "pkg/store/store.go", "case hashOf(e) != e.Hash:", "case hashOf(e) != e.Hash && false:", "./pkg/store"),
    ("store: unterminated record accepted", "pkg/store/store.go", "if line[len(line)-1] != '\\n' {", "if false {", "./pkg/store"),
    ("store: file mode not checked", "pkg/store/store.go", "if fi.Mode().Perm()&0o077 != 0 {", "if fi.Mode().Perm()&0o077 != 0 && false {", "./pkg/store"),
    ("store: directory mode widened", "pkg/store/store.go", "os.MkdirAll(filepath.Dir(path), 0o700)", "os.MkdirAll(filepath.Dir(path), 0o755)", "./pkg/store"),
    ("store: file created world-readable", "pkg/store/store.go", "os.O_CREATE|os.O_RDONLY, 0o600", "os.O_CREATE|os.O_RDONLY, 0o644", "./pkg/store"),
    ("store: chain not re-verified before append", "pkg/store/store.go", "if err := s.refresh(); err != nil { // another process may have appended; also re-verifies the chain before extending it", "if false { // x", "./pkg/store"),
    ("store: duplicate receipts accepted", "pkg/store/store.go", 'if n.Span.ReceiptDigest != "" && e.Span.ReceiptDigest == n.Span.ReceiptDigest {', "if false {", "./pkg/store"),
    ("store: conflicting statements accepted", "pkg/store/store.go", '			if same {\n				return fmt.Errorf("%w: a different', '			if false {\n				return fmt.Errorf("%w: a different', "./pkg/store"),
    ("store: redaction not applied to attributes", "pkg/store/store.go", "if err := redact.Check(sp.Attributes); err != nil {", "if err := redact.Check(sp.Attributes); err != nil && false {", "./pkg/store"),
    ("store: spans not validated", "pkg/store/store.go", "if err := sp.Validate(); err != nil {", "if err := sp.Validate(); err != nil && false {", "./pkg/store"),
    ("store: link fields not validated", "pkg/store/store.go", 'case l.DecisionID == "" || !ValidDigest(l.ArtifactDigest) || !ValidDigest(l.PayloadDigest) || l.SignerKeyID == "":', "case false:", "./pkg/store"),
    ("store: span id reuse accepted", "pkg/store/store.go", "if e.Span.TraceID == n.Span.TraceID && e.Span.SpanID == n.Span.SpanID {", "if false {", "./pkg/store"),
    ("store: pinned head not compared", "pkg/store/store.go", "if n != seq || head != hash {", "if false {", "./pkg/store"),
    # redaction
    ("redact: forbidden keys accepted", "pkg/redact/redact.go", "if forbiddenKey.MatchString(k) {", "if false {", "./pkg/redact"),
    ("redact: credential-looking values accepted", "pkg/redact/redact.go", "if forbiddenValue.MatchString(v) {\n\t\t\treturn fmt.Errorf(\"attribute %q looks like", "if false {\n\t\t\treturn fmt.Errorf(\"attribute %q looks like", "./pkg/redact"),
    ("redact: free text not checked", "pkg/redact/redact.go", "func CheckText(field, v string) error {\n\tif len(v) > MaxValueLen {", "func CheckText(field, v string) error {\n\tif false {", "./pkg/redact"),
    # skgate envelopes
    ("gateenv: signature not verified", "pkg/gateenv/gateenv.go", "if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {", "if len(k) == ed25519.PublicKeySize && (ed25519.Verify(k, msg, sig) || true) {", "./pkg/gateenv"),
    ("gateenv: payload key id not bound", "pkg/gateenv/gateenv.go", 'if p.KeyID != "sha256:"+hex.EncodeToString(kid[:]) {', 'if p.KeyID != "sha256:"+hex.EncodeToString(kid[:]) && false {', "./pkg/gateenv"),
    ("gateenv: non-ALLOW decision accepted", "pkg/gateenv/gateenv.go", 'if p.SchemaVersion != "skgate.decision/v1" || p.Decision != "ALLOW" {', "if false {", "./pkg/gateenv"),
    ("gateenv: duplicate members accepted", "pkg/gateenv/gateenv.go", "if err := noDuplicates(body); err != nil {", "if err := noDuplicates(body); err != nil && false {", "./pkg/gateenv"),
    ("gateenv: future issuance accepted", "pkg/gateenv/gateenv.go", "if err != nil || issued.After(now.Add(time.Minute)) {", "if err != nil || (issued.After(now.Add(time.Minute)) && false) {", "./pkg/gateenv"),
    ("gateenv: unknown envelope members accepted", "pkg/gateenv/gateenv.go", "dec.DisallowUnknownFields()", "", "./pkg/gateenv"),
    ("gateenv: CR/LF in base64 accepted", "pkg/gateenv/gateenv.go", 'if strings.ContainsAny(s, "\\r\\n") {', 'if strings.ContainsAny(s, "\\r\\n") && false {', "./pkg/gateenv"),
    # chain
    ("chain: missing links ignored", "pkg/chain/chain.go", "r.Complete = len(r.Missing) == 0 && len(r.Problems) == 0", "r.Complete = len(r.Problems) == 0", "./pkg/chain"),
    ("chain: problems ignored", "pkg/chain/chain.go", "r.Complete = len(r.Missing) == 0 && len(r.Problems) == 0", "r.Complete = len(r.Missing) == 0", "./pkg/chain"),
    ("chain: receipt for another artifact", "pkg/chain/chain.go", "case sp.ArtifactDigest != auth.ArtifactDigest:", "case false:", "./pkg/chain"),
    ("chain: receipt for another run", "pkg/chain/chain.go", "case sp.RunID != auth.RunID:", "case false:", "./pkg/chain"),
    ("chain: receipt for another decision", "pkg/chain/chain.go", "case sp.DecisionID != auth.DecisionID:", "case false:", "./pkg/chain"),
    ("chain: run after authorization expiry", "pkg/chain/chain.go", "err == nil && sp.StartTime.After(exp)", "err == nil && sp.StartTime.After(exp) && false", "./pkg/chain"),
    ("chain: run before authorization", "pkg/chain/chain.go", "err == nil && sp.StartTime.Before(iss)", "err == nil && sp.StartTime.Before(iss) && false", "./pkg/chain"),
    ("chain: decision/authorization artifact mismatch", "pkg/chain/chain.go", "if auth.ArtifactDigest != dec.ArtifactDigest {", "if false {", "./pkg/chain"),
    ("chain: environment mismatch", "pkg/chain/chain.go", "if auth.Environment != dec.Environment {", "if false {", "./pkg/chain"),
    ("chain: self-reported spans count as receipts", "pkg/chain/chain.go", "		if sp.Source == trace.SourceReceipt {\n			receipts = append(receipts, sp)", "		if true {\n			receipts = append(receipts, sp)", "./pkg/chain"),
    # receipt v2 (skrun VerifyV2 parity + skillspec schema)
    ("receipt v2: payloadType not checked", "pkg/receipt/v2.go", "if env.PayloadType != PayloadTypeV2 {", "if false {", "./pkg/receipt"),
    ("receipt v2: more than one signature accepted", "pkg/receipt/v2.go", "if len(env.Signatures) != 1 {", "if len(env.Signatures) < 1 {", "./pkg/receipt"),
    ("receipt v2: key not selected by keyid", "pkg/receipt/v2.go", "if keys[i].KeyID == s.KeyID {", "if true {", "./pkg/receipt"),
    ("receipt v2: signature not verified", "pkg/receipt/v2.go", "if !ed25519.Verify(key.Public, PAEV2(raw), sig) {", "if false {", "./pkg/receipt"),
    ("receipt v2: key_id not bound to keyid", "pkg/receipt/v2.go", "if r.KeyID != s.KeyID {", "if false {", "./pkg/receipt"),
    ("receipt v2: duplicate payload members accepted", "pkg/receipt/v2.go", "if err := rejectDuplicateMembers(raw); err != nil {", "if err := rejectDuplicateMembers(raw); err != nil && false {", "./pkg/receipt"),
    ("receipt v2: skillspec schema not applied", "pkg/receipt/v2.go", "if err := ValidateV2Schema(raw); err != nil {", "if err := ValidateV2Schema(raw); err != nil && false {", "./pkg/receipt"),
    ("receipt v2: key window ignored", "pkg/receipt/v2.go", "if !key.ActiveAt(fin) {", "if !key.ActiveAt(fin) && false {", "./pkg/receipt"),
    ("receipt: revoked keys vouch for v1", "pkg/receipt/v2.go", "		if k.ActiveAt(t) {\n			out = append(out, k.Public)", "		if true {\n			out = append(out, k.Public)", "./pkg/receipt"),
    ("receipt: key set key_id not bound", "pkg/receipt/v2.go", "if want := KeyIDOf(vk.Public); k.KeyID != want {", "if want := KeyIDOf(vk.Public); false && k.KeyID != want {", "./pkg/receipt"),
    # ingest v2
    ("ingest v2: evaluation receipts accepted", "pkg/ingest/ingest.go", "	if r.Mode != \"\" {\n		return nil, fmt.Errorf(\"receipt mode", "	if false {\n		return nil, fmt.Errorf(\"receipt mode", "./pkg/ingest"),
    ("ingest v2: caller replaces the signed traceparent", "pkg/ingest/ingest.go", "if o.TraceParent != \"\" && o.TraceParent != r.TraceParent {", "if false {", "./pkg/ingest"),
    ("ingest v1: cut-over ignored", "pkg/ingest/ingest.go", "if !o.V1NotAfter.IsZero() && r.FinishedAt.After(o.V1NotAfter) {", "if false {", "./pkg/ingest"),
    # chain v2 / consumption / revocation
    ("chain: receipt package digest not compared", "pkg/chain/chain.go", "if sp.PackageDigest != \"\" && sp.PackageDigest != admission(l) {", "if false {", "./pkg/chain"),
    ("chain: receipt tenant not compared", "pkg/chain/chain.go", "if sp.Tenant != \"\" && sp.Tenant != want {", "if false {", "./pkg/chain"),
    ("chain: receipt environment not compared", "pkg/chain/chain.go", "if sp.Environment != \"\" && sp.Environment != l.Environment {", "if false {", "./pkg/chain"),
    ("chain: missing consumption ignored", "pkg/chain/chain.go", "if missingConsumption && requireConsumption {", "if missingConsumption && requireConsumption && false {", "./pkg/chain"),
    ("chain: consumption after run start accepted", "pkg/chain/chain.go", "} else if sp.StartTime.Add(ClockSkew).Before(at) {", "} else if sp.StartTime.Add(ClockSkew).Before(at) && false {", "./pkg/chain"),
    ("chain: run after revocation not flagged", "pkg/chain/chain.go", "m := inForce(sp.StartTime, false)", "m := map[string]rec{}", "./pkg/chain"),
    ("chain: revocation scope ignored", "pkg/chain/chain.go", "if ids[ev.Identifier] && applies(ev.Environment, env) && applies(ev.Tenant, tenant) {", "if ids[ev.Identifier] && (applies(ev.Environment, env) && applies(ev.Tenant, tenant) || true) {", "./pkg/chain"),
    # revocation feed
    ("revocations: refused page recorded", "pkg/revocations/revocations.go", "		if err != nil {\n			return zero, zero, revfeed.Feed{}, \"\", \"\", err\n		}\n		raw, _ :=", "		if false {\n			return zero, zero, revfeed.Feed{}, \"\", \"\", err\n		}\n		raw, _ :=", "./pkg/revocations"),
    ("revocations: inactive decision key used", "pkg/revocations/revocations.go", "if !k.ActiveAt(now) {", "if false {", "./pkg/revocations"),
    ("revocations: token over plain http", "pkg/revocations/revocations.go", "if c.Token != \"\" && u.Scheme != \"https\" && !loopback(u.Hostname()) {", "if false {", "./pkg/revocations"),
    ("store: stale feed state extended", "pkg/store/store.go", "if hs, hh := s.revocationHead(gateID); hs != fromSeq || hh != fromHash {", "if hs, hh := s.revocationHead(gateID); false && (hs != fromSeq || hh != fromHash) {", "./pkg/revocations"),
    # OTLP
    ("otlp: redirects followed", "pkg/otlp/otlp.go", "return http.ErrUseLastResponse", "return nil", "./pkg/otlp"),
    ("otlp: bearer over plain http", "pkg/otlp/otlp.go", 'if bearer != "" && !loopback(u.Hostname()) {', "if false {", "./pkg/otlp"),
    ("otlp: error status accepted", "pkg/otlp/otlp.go", "if resp.StatusCode < 200 || resp.StatusCode > 299 {", "if false {", "./pkg/otlp"),
    ("otlp: invalid spans exported", "pkg/otlp/otlp.go", "if err := s.Validate(); err != nil {", "if err := s.Validate(); err != nil && false {", "./pkg/otlp"),
    ("otlp: unverified marker dropped", "pkg/otlp/otlp.go", 'boolKV("sktrace.unverified", s.Unverified)', 'boolKV("sktrace.unverified", false)', "./pkg/otlp"),
    # CLI
    ("cmd: verified-only ignored", "cmd/sktrace/main.go", "if q.verifiedOnly && sp.Unverified {", "if false {", "./cmd/sktrace"),
    ("cmd: incomplete chain exits 0", "cmd/sktrace/main.go", "if !r.Complete {", "if false {", "./cmd/sktrace"),
    ("cmd: failing command reported as success", "cmd/sktrace/main.go", "	if exit != 0 {\n		return exit, nil\n	}", "	if false {\n		return exit, nil\n	}", "./cmd/sktrace"),
    ("cmd: empty token env accepted", "cmd/sktrace/main.go", 'if token = os.Getenv(*tokenEnv); token == "" {', "if token = os.Getenv(*tokenEnv); false {", "./cmd/sktrace"),
    ("cmd: receipt contradicting the decision stored", "cmd/sktrace/main.go", "if p := chain.CheckAgainstStore(s, span); len(p) > 0 {", "if p := chain.CheckAgainstStore(s, span); len(p) > 0 && false {", "./cmd/sktrace"),
    ("cmd: spool refusals exit 0", "cmd/sktrace/main.go", "if refused > 0 {", "if false {", "./cmd/sktrace"),
    ("cmd: half a pinned head accepted", "cmd/sktrace/main.go", 'if (*seq == "") != (*hash == "") {', "if false {", "./cmd/sktrace"),
]

_saved = {}


def restore():
    for f, b in _saved.items():
        (ROOT / f).write_bytes(b)
    _saved.clear()


def on_signal(signum, frame):
    restore()
    sys.exit(130)


def main():
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    killed = bad = 0
    for name, f, old, new, sel in M:
        path = ROOT / f
        orig = path.read_bytes()
        src = orig.decode()
        if src.count(old) != 1:
            print(f"BROKEN   {name}: pattern occurs {src.count(old)} times in {f}")
            bad += 1
            continue
        _saved[f] = orig
        try:
            path.write_text(src.replace(old, new))
            p = subprocess.run(["go", "test", "-count=1", "-timeout", "120s", sel], cwd=ROOT, capture_output=True, text=True)
            out = p.stdout + p.stderr
        finally:
            restore()
        if p.returncode != 0 and "[build failed]" not in out and "FAIL" in out:
            print(f"KILLED   {name}")
            killed += 1
        elif p.returncode != 0:
            print(f"BUILDERR {name} (mutant does not compile; fix the mutation)\n{out[-300:]}")
            bad += 1
        else:
            print(f"SURVIVED {name}")
            bad += 1
    print(f"{killed} killed, {bad} survived/broken, {len(M)} total")
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
