package main

import (
	"context"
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
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

const version = "0.2.0"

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

Evidence (verified before it is stored):
  sktrace ingest receipt       --file <receipt.json> --keys <skrun receipt public keys> [--trace-parent <w3c>] [--db <file>]
  sktrace ingest decision      --file <skgate decision envelope.json>      --keys <skgate public keys> [--db <file>]
  sktrace ingest authorization --file <skgate authorization envelope.json> --keys <skgate public keys> [--db <file>]

Query:
  sktrace query  [--skill d] [--decision-id i] [--authorization-id i] [--run-id i] [--attempt-id i] [--package-digest d] [--verified-only] [--db <file>]
  sktrace chain  (--authorization-id i | --decision-id i | --run-id i) [--db <file>]     exit 2 when a link is missing or inconsistent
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
		return exitErr, errors.New("usage: sktrace ingest receipt|decision|authorization --file F --keys K")
	}
	kind := args[0]
	f := fset("ingest " + kind)
	file := f.String("file", "", "input file")
	keysFile := f.String("keys", "", "trusted public keys (hex, one per line)")
	tp := f.String("trace-parent", "", "W3C traceparent of the run")
	db := f.String("db", defaultDB(), "trace store")
	if err := f.Parse(args[1:]); err != nil {
		return exitErr, err
	}
	if *file == "" || *keysFile == "" {
		return exitErr, errors.New("--file and --keys are required: nothing is ingested without a trusted key")
	}
	keys, err := receipt.LoadKeys(*keysFile)
	if err != nil {
		return exitErr, err
	}
	raw, err := readInput(*file)
	if err != nil {
		return exitErr, err
	}
	s, err := store.Open(*db)
	if err != nil {
		return exitErr, err
	}
	switch kind {
	case "receipt":
		span, err := ingest.Receipt(raw, keys, ingest.Options{TraceParent: *tp})
		if err != nil {
			return exitNo, fmt.Errorf("receipt refused: %w", err)
		}
		if err := s.AppendSpan(span); err != nil {
			return exitNo, fmt.Errorf("receipt not stored: %w", err)
		}
		out, _ := json.MarshalIndent(map[string]any{"ingested": "receipt", "trace_id": span.TraceID, "span_id": span.SpanID, "receipt_digest": span.ReceiptDigest, "duration_ms": span.DurationMs}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	case "decision", "authorization":
		pt := gateenv.DecisionPayloadType
		if kind == "authorization" {
			pt = gateenv.AuthorizationPayloadType
		}
		link, err := gateenv.Verify(raw, pt, keys, time.Now())
		if err != nil {
			return exitNo, fmt.Errorf("%s refused: %w", kind, err)
		}
		if err := s.AppendLink(link); err != nil {
			return exitNo, fmt.Errorf("%s not stored: %w", kind, err)
		}
		out, _ := json.MarshalIndent(map[string]any{"ingested": kind, "decision_id": link.DecisionID, "authorization_id": link.AuthorizationID, "payload_digest": link.PayloadDigest}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	default:
		return exitErr, fmt.Errorf("unknown ingest kind %q", kind)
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
