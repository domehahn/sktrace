# sktrace

[![CI](https://github.com/domehahn/sktrace/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/sktrace/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/sktrace)](https://goreportcard.com/report/github.com/domehahn/sktrace)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/sktrace.svg)](https://pkg.go.dev/github.com/domehahn/sktrace)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/sktrace)](https://github.com/domehahn/sktrace/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/sktrace/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Production--Ready-brightgreen.svg)](https://github.com/domehahn/sktrace)

`sktrace` (**Skill Observability & Tracing Plane**) provides OpenTelemetry-compatible tracing, token tracking, and cost estimation for AI agent skills and multi-agent workflows.

## Features

- **OpenTelemetry Spans**: Captures execution phases (`INTERNAL`, `TOOL`, `MODEL`, `SANDBOX`).
- **Digest-Bound Tagging**: Correlates traces directly with immutable SHA-256 skill digests from `skpm` and `skrun`.
- **Cost & Token Profiling**: Automatically computes token consumption and estimated expenses across OpenAI, Anthropic, Gemini, and local Ollama models.
- **Durable Local Storage**: Stores trace events in queryable JSONL formats for auditability.

## Installation

```bash
go install github.com/domehahn/sktrace/cmd/sktrace@latest
```

## Quick Start

```bash
# Record an execution span
sktrace record --name "security_audit" --skill "sha256:abcd..." --kind TOOL --duration 120

# Query recorded traces
sktrace query --skill "sha256:abcd..."

# Estimate token expenses
sktrace cost --model "claude-3-5-sonnet" --prompt-tokens 2500 --completion-tokens 800
```
