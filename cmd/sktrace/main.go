package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/domehahn/sktrace/pkg/cost"
	"github.com/domehahn/sktrace/pkg/store"
	"github.com/domehahn/sktrace/pkg/trace"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Printf("sktrace version %s\n", version)
	case "record":
		handleRecord(os.Args[2:])
	case "query":
		handleQuery(os.Args[2:])
	case "cost":
		handleCost(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`sktrace — Observability, OpenTelemetry Tracing & Metrics for AI Agent Skills

Usage:
  sktrace record --name <span_name> --skill <digest> [--model <name>] [--duration <ms>]
  sktrace query [--skill <digest>]
  sktrace cost --model <model> --prompt-tokens <n> --completion-tokens <n>
  sktrace version`)
}

func getDefaultDB() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".sktrace", "traces.jsonl")
}

func handleRecord(args []string) {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	name := fs.String("name", "skill_execution", "Span name")
	skill := fs.String("skill", "", "Skill digest (e.g. sha256:...)")
	kindStr := fs.String("kind", "TOOL", "Span kind (INTERNAL, TOOL, MODEL, SANDBOX)")
	durationMs := fs.Int64("duration", 100, "Duration in milliseconds")
	dbPath := fs.String("db", getDefaultDB(), "Database JSONL file path")
	_ = fs.Parse(args)

	s, err := store.NewStore(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error initializing store: %v\n", err)
		os.Exit(1)
	}

	tracer := trace.NewTracer()
	span := tracer.StartSpan("", "", *skill, *name, trace.SpanKind(*kindStr))
	time.Sleep(1 * time.Millisecond)
	ended, _ := tracer.EndSpan(span.SpanID, "OK", "")
	if *durationMs > 0 {
		ended.DurationMs = *durationMs
	}

	if err := s.Save(ended); err != nil {
		fmt.Fprintf(os.Stderr, "error saving span: %v\n", err)
		os.Exit(1)
	}

	out, _ := json.MarshalIndent(ended, "", "  ")
	fmt.Println(string(out))
}

func handleQuery(args []string) {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	skill := fs.String("skill", "", "Skill digest filter")
	dbPath := fs.String("db", getDefaultDB(), "Database JSONL file path")
	_ = fs.Parse(args)

	s, err := store.NewStore(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error initializing store: %v\n", err)
		os.Exit(1)
	}

	spans := s.List(*skill)
	out, _ := json.MarshalIndent(spans, "", "  ")
	fmt.Println(string(out))
}

func handleCost(args []string) {
	fs := flag.NewFlagSet("cost", flag.ExitOnError)
	model := fs.String("model", "gpt-4o", "Model name")
	promptTokens := fs.Int64("prompt-tokens", 0, "Prompt tokens")
	completionTokens := fs.Int64("completion-tokens", 0, "Completion tokens")
	_ = fs.Parse(args)

	est := cost.Calculate(*model, *promptTokens, *completionTokens)
	out, _ := json.MarshalIndent(est, "", "  ")
	fmt.Println(string(out))
}
