package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/domehahn/sktrace/pkg/chain"
	"github.com/domehahn/sktrace/pkg/cost"
	"github.com/domehahn/sktrace/pkg/gateenv"
	"github.com/domehahn/sktrace/pkg/ingest"
	"github.com/domehahn/sktrace/pkg/otlp"
	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/revocations"
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

const version = "0.3.0"

// Exit codes: 0 ok, 1 error, 2 the answer is "no" (incomplete or broken chain, verification failed).
const (
	exitOK   = 0
	exitErr  = 1
	exitNo   = 2
	maxInput = 4 << 20
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprintln(w, `sktrace - trace store for the skill lifecycle (prototype; see README for maturity)

Evidence (verified before it is stored; key files: hex public keys, one per line, or a JSON key set {"keys":[{key_id,public_key_hex,not_before,not_after,revoked}]}):
  sktrace ingest receipt       --file <receipt.json (v2 DSSE or v1)> --keys <skrun receipt keys> [--trace-parent <w3c>] [--v1-not-after <RFC3339>] [--db <file>]
  sktrace ingest spool         --dir <receipt spool directory>       --keys <skrun receipt keys> [--v1-not-after <RFC3339>] [--db <file>]
  sktrace ingest decision      --file <skgate decision envelope.json>      --keys <skgate public keys> [--db <file>]
  sktrace ingest authorization --file <skgate authorization envelope.json> --keys <skgate public keys> [--db <file>]
  sktrace ingest consumption   --file <skgate consumption envelope.json>   --keys <skgate public keys> [--db <file>]
  sktrace ingest revocations   --file <signed feed page or feed answer>    --keys <skgate decision keys> --gate-id <id> [--require-production] [--nonce n] [--db <file>]
  sktrace sync revocations     --url <skgate base URL> [--token-env VAR]   --keys <skgate decision keys> --gate-id <id> [--require-production] [--db <file>]

Query:
  sktrace query  [--skill d] [--decision-id i] [--authorization-id i] [--run-id i] [--attempt-id i] [--package-digest d] [--verified-only] [--db <file>]
  sktrace chain  (--authorization-id i | --decision-id i | --run-id i) [--require-consumption] [--db <file>]   exit 2 when a link is missing or inconsistent
  sktrace verify [--db <file>] [--head-seq N --head-hash H]                              exit 2 when the hash chain is broken
  sktrace export (--otlp-endpoint <url> [--token-env VAR] | --out <file>) [query filters] [--verified-only] [--db <file>]

Local measurement (NOT evidence; stored as unverified, duration is measured, never supplied):
  sktrace record --name <span> --skill <digest> [--kind TOOL|MODEL|SANDBOX|INTERNAL] [--attr k=v ...] [--db <file>] -- <command> [args...]

Other:
  sktrace cost --model <m> --prompt-tokens <n> --completion-tokens <n>
  sktrace version`)
}

func defaultDB() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".sktrace", "traces.jsonl")
}

func fset(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitErr
	}
	var code int
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "sktrace version %s\n", version)
	case "record":
		code, err = cmdRecord(args[1:], stdout, stderr)
	case "ingest":
		code, err = cmdIngest(args[1:], stdout)
	case "sync":
		code, err = cmdSync(args[1:], stdout)
	case "query":
		code, err = cmdQuery(args[1:], stdout)
	case "chain":
		code, err = cmdChain(args[1:], stdout)
	case "verify":
		code, err = cmdVerify(args[1:], stdout)
	case "export":
		code, err = cmdExport(args[1:], stdout)
	case "cost":
		code, err = cmdCost(args[1:], stdout)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		usage(stderr)
		return exitErr
	}
	if err != nil {
		fmt.Fprintf(stderr, "sktrace: %v\n", err)
		if code == 0 {
			code = exitErr
		}
	}
	return code
}

type attrFlag map[string]string

func (a attrFlag) String() string { return "" }
func (a attrFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return errors.New("--attr wants key=value")
	}
	a[k] = val
	return nil
}

func cmdRecord(args []string, stdout, stderr io.Writer) (int, error) {
	f := fset("record")
	name := f.String("name", "skill_execution", "span name")
	skill := f.String("skill", "", "skill digest sha256:...")
	kind := f.String("kind", "TOOL", "INTERNAL|TOOL|MODEL|SANDBOX")
	db := f.String("db", defaultDB(), "trace store")
	attrs := attrFlag{}
	f.Var(attrs, "attr", "attribute key=value (repeatable; content and credential-like values are refused)")
	if err := f.Parse(args); err != nil {
		return exitErr, fmt.Errorf("%w (note: --duration was removed, the duration is measured)", err)
	}
	cmdline := f.Args()
	if len(cmdline) == 0 {
		return exitErr, errors.New("give the command to measure after --, e.g. sktrace record --name n --skill d -- ./run.sh")
	}
	if *skill != "" && !store.ValidDigest(*skill) {
		return exitErr, errors.New("--skill must be sha256:<64 hex>")
	}
	switch trace.SpanKind(*kind) {
	case trace.SpanKindInternal, trace.SpanKindTool, trace.SpanKindModel, trace.SpanKindSandbox:
	default:
		return exitErr, errors.New("unknown --kind")
	}
	s, err := store.Open(*db)
	if err != nil {
		return exitErr, err
	}
	tr := trace.NewTracer()
	span := tr.StartSpan("", "", *skill, *name, trace.SpanKind(*kind))
	cmd := exec.Command(cmdline[0], cmdline[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	runErr := cmd.Run()
	exit := 0
	var ee *exec.ExitError
	switch {
	case errors.As(runErr, &ee):
		exit = ee.ExitCode()
	case runErr != nil:
		exit = 127
	}
	status, msg := "OK", ""
	if exit != 0 {
		status, msg = "ERROR", "command exited with a non-zero status"
	}
	for k, v := range attrs {
		span.Attributes[k] = v
	}
	span.Attributes["exit_code"] = strconv.Itoa(exit)
	ended, err := tr.EndSpan(span.SpanID, status, msg)
	if err != nil {
		return exitErr, err
	}
	if err := s.AppendSpan(ended); err != nil {
		return exitErr, fmt.Errorf("span not stored: %w", err)
	}
	fmt.Fprintf(stderr, "sktrace: recorded unverified span %s (measured %d ms, command exit %d)\n", ended.SpanID, ended.DurationMs, exit)
	if exit != 0 {
		return exit, nil
	}
	return exitOK, nil
}

func readInput(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxInput {
		return nil, errors.New("input must be a regular file of at most 4 MiB")
	}
	return os.ReadFile(path)
}

func cmdIngest(args []string, stdout io.Writer) (int, error) {
	if len(args) == 0 {
		return exitErr, errors.New("usage: sktrace ingest receipt|spool|decision|authorization|consumption|revocations --file F --keys K")
	}
	kind := args[0]
	f := fset("ingest " + kind)
	file := f.String("file", "", "input file")
	dir := f.String("dir", "", "receipt spool directory (ingest spool)")
	keysFile := f.String("keys", "", "trusted public keys (hex, one per line, or a JSON key set)")
	tp := f.String("trace-parent", "", "W3C traceparent of the run (v1; a v2 receipt signs its own)")
	v1NotAfter := f.String("v1-not-after", "", "v2 cut-over (RFC 3339): refuse v1 receipts that finished after it")
	gateID := f.String("gate-id", "", "skgate gate id (revocations)")
	requireProd := f.Bool("require-production", false, "refuse a revocation feed of a non-production gate")
	nonce := f.String("nonce", "", "nonce the feed page must answer (revocations)")
	db := f.String("db", defaultDB(), "trace store")
	if err := f.Parse(args[1:]); err != nil {
		return exitErr, err
	}
	if kind == "spool" {
		if *dir == "" || *keysFile == "" {
			return exitErr, errors.New("--dir and --keys are required: nothing is ingested without a trusted key")
		}
	} else if *file == "" || *keysFile == "" {
		return exitErr, errors.New("--file and --keys are required: nothing is ingested without a trusted key")
	}
	keySet, err := receipt.LoadKeySet(*keysFile)
	if err != nil {
		return exitErr, err
	}
	opts := ingest.Options{TraceParent: *tp}
	if *v1NotAfter != "" {
		if opts.V1NotAfter, err = time.Parse(time.RFC3339, *v1NotAfter); err != nil {
			return exitErr, errors.New("--v1-not-after must be RFC 3339")
		}
	}
	var raw []byte
	if kind != "spool" {
		if raw, err = readInput(*file); err != nil {
			return exitErr, err
		}
	}
	s, err := store.Open(*db)
	if err != nil {
		return exitErr, err
	}
	switch kind {
	case "receipt":
		span, err := ingestReceipt(s, raw, keySet, opts)
		if err != nil {
			return exitNo, err
		}
		out, _ := json.MarshalIndent(map[string]any{"ingested": "receipt", "schema": span.Attributes["receipt.schema"], "trace_id": span.TraceID, "span_id": span.SpanID, "receipt_digest": span.ReceiptDigest, "duration_ms": span.DurationMs}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	case "spool":
		return ingestSpool(s, *dir, keySet, opts, stdout)
	case "revocations":
		if *gateID == "" {
			return exitErr, errors.New("--gate-id is required")
		}
		res, err := revocations.IngestPage(s, raw, revocations.Options{GateID: *gateID, Keys: keySet, RequireProduction: *requireProd, Nonce: *nonce})
		if err != nil {
			return exitNo, fmt.Errorf("revocation feed page refused (nothing recorded): %w", err)
		}
		out, _ := json.MarshalIndent(map[string]any{"ingested": "revocations", "result": res}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	case "decision", "authorization", "consumption":
		pt := gateenv.DecisionPayloadType
		switch kind {
		case "authorization":
			pt = gateenv.AuthorizationPayloadType
		case "consumption":
			pt = gateenv.ConsumptionPayloadType
		}
		// a past statement is checked against the keys that were valid when it was issued (rotation windows), revoked keys never count
		var pubs []ed25519.PublicKey
		for _, k := range keySet {
			if !k.Revoked {
				pubs = append(pubs, k.Public)
			}
		}
		link, err := gateenv.Verify(raw, pt, pubs, time.Now())
		if err != nil {
			return exitNo, fmt.Errorf("%s refused: %w", kind, err)
		}
		if err := signerActiveAt(keySet, link.SignerKeyID, link.IssuedAt); err != nil {
			return exitNo, fmt.Errorf("%s refused: %w", kind, err)
		}
		if err := s.AppendLink(link); err != nil {
			return exitNo, fmt.Errorf("%s not stored: %w", kind, err)
		}
		out, _ := json.MarshalIndent(map[string]any{"ingested": kind, "decision_id": link.DecisionID, "authorization_id": link.AuthorizationID, "attempt_id": link.AttemptID, "payload_digest": link.PayloadDigest}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	default:
		return exitErr, fmt.Errorf("unknown ingest kind %q", kind)
	}
	return exitOK, nil
}

// signerActiveAt requires the key that signed a skgate statement to be inside its validity window when the statement was issued.
func signerActiveAt(keys []receipt.VerifyKey, keyID, issuedAt string) error {
	at, err := time.Parse(time.RFC3339, issuedAt)
	if err != nil {
		return errors.New("issued_at is invalid")
	}
	for _, k := range keys {
		if k.KeyID == keyID {
			if !k.ActiveAt(at) {
				return errors.New("the signing key was revoked or outside its validity window when the statement was issued")
			}
			return nil
		}
	}
	return errors.New("the signing key is not in the key set")
}

// ingestReceipt verifies a receipt (v2 or v1), refuses one that contradicts a recorded decision or authorization it names (decision id, tree
// and package digest, environment, tenant, run), and stores its span.
func ingestReceipt(s *store.Store, raw []byte, keys []receipt.VerifyKey, o ingest.Options) (*trace.Span, error) {
	span, err := ingest.AnyReceipt(raw, keys, o)
	if err != nil {
		return nil, fmt.Errorf("receipt refused: %w", err)
	}
	if p := chain.CheckAgainstStore(s, span); len(p) > 0 {
		return nil, fmt.Errorf("receipt refused: it contradicts recorded skgate statements: %s", strings.Join(p, "; "))
	}
	if err := s.AppendSpan(span); err != nil {
		return nil, fmt.Errorf("receipt not stored: %w", err)
	}
	return span, nil
}

// ingestSpool ingests every regular *.json file of a receipt spool directory (not recursive, in name order). Receipts already recorded are
// skipped; files are never moved or deleted. Exit 2 when any receipt was refused.
func ingestSpool(s *store.Store, dir string, keys []receipt.VerifyKey, o ingest.Options, stdout io.Writer) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return exitErr, err
	}
	type item struct {
		File   string `json:"file"`
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
		Digest string `json:"receipt_digest,omitempty"`
	}
	var items []item
	refused := 0
	for _, de := range entries {
		if !de.Type().IsRegular() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		it := item{File: de.Name()}
		raw, err := readInput(filepath.Join(dir, de.Name()))
		var span *trace.Span
		if err == nil {
			span, err = ingestReceipt(s, raw, keys, o)
		}
		switch {
		case err == nil:
			it.Status, it.Digest = "ingested", span.ReceiptDigest
		case errors.Is(err, store.ErrDuplicate):
			it.Status = "already recorded"
		default:
			it.Status, it.Error = "refused", err.Error()
			refused++
		}
		items = append(items, it)
	}
	if items == nil {
		items = []item{}
	}
	out, _ := json.MarshalIndent(map[string]any{"spool": dir, "receipts": items, "refused": refused}, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if refused > 0 {
		return exitNo, fmt.Errorf("%d receipt(s) in the spool were refused", refused)
	}
	return exitOK, nil
}

func cmdSync(args []string, stdout io.Writer) (int, error) {
	if len(args) == 0 || args[0] != "revocations" {
		return exitErr, errors.New("usage: sktrace sync revocations --url U --keys K --gate-id G [--token-env VAR] [--require-production]")
	}
	f := fset("sync revocations")
	base := f.String("url", "", "skgate base URL")
	tokenEnv := f.String("token-env", "", "env var holding the skgate bearer token")
	keysFile := f.String("keys", "", "skgate decision public keys")
	gateID := f.String("gate-id", "", "skgate gate id")
	requireProd := f.Bool("require-production", false, "refuse the feed of a non-production gate")
	db := f.String("db", defaultDB(), "trace store")
	if err := f.Parse(args[1:]); err != nil {
		return exitErr, err
	}
	if *base == "" || *keysFile == "" || *gateID == "" {
		return exitErr, errors.New("--url, --keys and --gate-id are required")
	}
	keys, err := receipt.LoadKeySet(*keysFile)
	if err != nil {
		return exitErr, err
	}
	token := ""
	if *tokenEnv != "" {
		token = os.Getenv(*tokenEnv)
		if token == "" {
			return exitErr, fmt.Errorf("environment variable %s is empty", *tokenEnv)
		}
	}
	s, err := store.Open(*db)
	if err != nil {
		return exitErr, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := revocations.Client{BaseURL: *base, Token: token}.Sync(ctx, s, revocations.Options{GateID: *gateID, Keys: keys, RequireProduction: *requireProd})
	out, _ := json.MarshalIndent(map[string]any{"synced": "revocations", "pages": res}, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if err != nil {
		return exitNo, fmt.Errorf("revocation feed sync stopped (pages recorded before the error were verified): %w", err)
	}
	return exitOK, nil
}

type queryFlags struct {
	f            store.Filter
	verifiedOnly bool
	db           string
}

func addQuery(fs *flag.FlagSet) *queryFlags {
	q := &queryFlags{}
	fs.StringVar(&q.f.SkillDigest, "skill", "", "skill or artifact digest")
	fs.StringVar(&q.f.DecisionID, "decision-id", "", "")
	fs.StringVar(&q.f.AuthorizationID, "authorization-id", "", "")
	fs.StringVar(&q.f.RunID, "run-id", "", "")
	fs.StringVar(&q.f.AttemptID, "attempt-id", "", "")
	fs.StringVar(&q.f.PackageDigest, "package-digest", "", "package archive digest (resolved through recorded skgate links)")
	fs.BoolVar(&q.verifiedOnly, "verified-only", false, "only spans derived from verified receipts")
	fs.StringVar(&q.db, "db", defaultDB(), "trace store")
	return q
}

func (q *queryFlags) spans() ([]*trace.Span, error) {
	s, err := store.Open(q.db)
	if err != nil {
		return nil, err
	}
	var out []*trace.Span
	for _, sp := range s.Spans(q.f) {
		if q.verifiedOnly && sp.Unverified {
			continue
		}
		out = append(out, sp)
	}
	return out, nil
}

func cmdQuery(args []string, stdout io.Writer) (int, error) {
	f := fset("query")
	q := addQuery(f)
	if err := f.Parse(args); err != nil {
		return exitErr, err
	}
	spans, err := q.spans()
	if err != nil {
		return exitErr, err
	}
	if spans == nil {
		spans = []*trace.Span{}
	}
	out, _ := json.MarshalIndent(spans, "", "  ")
	fmt.Fprintln(stdout, string(out))
	return exitOK, nil
}

func cmdChain(args []string, stdout io.Writer) (int, error) {
	f := fset("chain")
	var sel chain.Selector
	f.StringVar(&sel.AuthorizationID, "authorization-id", "", "")
	f.StringVar(&sel.DecisionID, "decision-id", "", "")
	f.StringVar(&sel.RunID, "run-id", "", "")
	f.BoolVar(&sel.RequireConsumption, "require-consumption", false, "require skgate's signed consumption of every attempt")
	db := f.String("db", defaultDB(), "trace store")
	if err := f.Parse(args); err != nil {
		return exitErr, err
	}
	s, err := store.Open(*db)
	if err != nil {
		return exitErr, err
	}
	res, err := chain.Build(s, sel)
	if err != nil {
		return exitNo, err
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(out))
	for _, r := range res {
		if !r.Complete {
			return exitNo, fmt.Errorf("chain for authorization %s is not complete (missing: %v, problems: %d)", r.AuthorizationID, r.Missing, len(r.Problems))
		}
	}
	return exitOK, nil
}

func cmdVerify(args []string, stdout io.Writer) (int, error) {
	f := fset("verify")
	db := f.String("db", defaultDB(), "trace store")
	seq := f.String("head-seq", "", "pinned head sequence")
	hash := f.String("head-hash", "", "pinned head hash")
	if err := f.Parse(args); err != nil {
		return exitErr, err
	}
	if (*seq == "") != (*hash == "") {
		return exitErr, errors.New("--head-seq and --head-hash go together")
	}
	if *seq != "" {
		n, err := strconv.ParseUint(*seq, 10, 64)
		if err != nil {
			return exitErr, errors.New("--head-seq must be a number")
		}
		if err := store.VerifyHead(*db, n, *hash); err != nil {
			return exitNo, err
		}
		fmt.Fprintf(stdout, "ok: chain intact and ends at the pinned head (seq %d)\n", n)
		return exitOK, nil
	}
	n, head, err := store.Verify(*db)
	if err != nil {
		return exitNo, err
	}
	fmt.Fprintf(stdout, "ok: %d entries, head %s\n", n, head)
	return exitOK, nil
}

func cmdExport(args []string, stdout io.Writer) (int, error) {
	f := fset("export")
	q := addQuery(f)
	endpoint := f.String("otlp-endpoint", "", "OTLP/HTTP traces endpoint, e.g. https://collector:4318/v1/traces")
	tokenEnv := f.String("token-env", "", "env var holding a bearer token for the collector")
	outFile := f.String("out", "", "write the OTLP JSON to this file instead")
	if err := f.Parse(args); err != nil {
		return exitErr, err
	}
	if (*endpoint == "") == (*outFile == "") {
		return exitErr, errors.New("give exactly one of --otlp-endpoint and --out")
	}
	spans, err := q.spans()
	if err != nil {
		return exitErr, err
	}
	if len(spans) == 0 {
		return exitErr, errors.New("no spans match; nothing exported")
	}
	body, err := otlp.Marshal(spans, version)
	if err != nil {
		return exitErr, err
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, body, 0o600); err != nil {
			return exitErr, err
		}
		fmt.Fprintf(stdout, "wrote %d span(s) to %s\n", len(spans), *outFile)
		return exitOK, nil
	}
	token := ""
	if *tokenEnv != "" {
		if token = os.Getenv(*tokenEnv); token == "" {
			return exitErr, fmt.Errorf("environment variable %s is empty", *tokenEnv)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := otlp.Post(ctx, *endpoint, token, body, nil); err != nil {
		return exitErr, err
	}
	fmt.Fprintf(stdout, "exported %d span(s)\n", len(spans))
	return exitOK, nil
}

func cmdCost(args []string, stdout io.Writer) (int, error) {
	f := fset("cost")
	model := f.String("model", "gpt-4o", "model name")
	pt := f.Int64("prompt-tokens", 0, "prompt tokens")
	ct := f.Int64("completion-tokens", 0, "completion tokens")
	if err := f.Parse(args); err != nil {
		return exitErr, err
	}
	out, _ := json.MarshalIndent(cost.Calculate(*model, *pt, *ct), "", "  ")
	fmt.Fprintln(stdout, string(out))
	return exitOK, nil
}
