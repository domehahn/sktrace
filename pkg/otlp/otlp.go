// Package otlp exports spans as OTLP/HTTP JSON (ExportTraceServiceRequest, https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding):
// lowerCamelCase field names, trace and span ids as lowercase hex, 64-bit nanosecond timestamps as decimal strings, enums as integers.
//
// Note: skil's internal/telemetry exporter is not OTLP (snake_case batch, non-hex ids); this one is meant for a real OTLP collector.
//
// Spans are exported as they are stored: attributes already passed the redaction filter. Unverified spans carry the attribute
// sktrace.unverified=true so a backend can tell receipt-derived evidence from locally measured spans.
package otlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/domehahn/sktrace/pkg/trace"
)

type anyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type event struct {
	TimeUnixNano string     `json:"timeUnixNano"`
	Name         string     `json:"name"`
	Attributes   []keyValue `json:"attributes,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type span struct {
	TraceID           string     `json:"traceId"`
	SpanID            string     `json:"spanId"`
	ParentSpanID      string     `json:"parentSpanId,omitempty"`
	Name              string     `json:"name"`
	Kind              int        `json:"kind"`
	StartTimeUnixNano string     `json:"startTimeUnixNano"`
	EndTimeUnixNano   string     `json:"endTimeUnixNano"`
	Attributes        []keyValue `json:"attributes,omitempty"`
	Events            []event    `json:"events,omitempty"`
	Status            status     `json:"status"`
}

type scopeSpans struct {
	Scope struct {
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
	} `json:"scope"`
	Spans []span `json:"spans"`
}

type resourceSpans struct {
	Resource struct {
		Attributes []keyValue `json:"attributes"`
	} `json:"resource"`
	ScopeSpans []scopeSpans `json:"scopeSpans"`
}

// Request is the ExportTraceServiceRequest.
type Request struct {
	ResourceSpans []resourceSpans `json:"resourceSpans"`
}

func str(k, v string) keyValue { return keyValue{Key: k, Value: anyValue{StringValue: &v}} }

func boolKV(k string, v bool) keyValue { return keyValue{Key: k, Value: anyValue{BoolValue: &v}} }

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

// SpanKind mapping: OTLP SPAN_KIND_INTERNAL=1, SERVER=2, CLIENT=3. All sktrace spans are internal operations.
func kind(k trace.SpanKind) int { return 1 }

// Build converts spans to a request. Output is deterministic (attributes sorted).
func Build(spans []*trace.Span, version string) (*Request, error) {
	var rs resourceSpans
	rs.Resource.Attributes = []keyValue{str("service.name", "sktrace"), str("service.version", version)}
	var ss scopeSpans
	ss.Scope.Name, ss.Scope.Version = "github.com/domehahn/sktrace", version
	for _, s := range spans {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("span %s: %w", s.SpanID, err)
		}
		o := span{TraceID: s.TraceID, SpanID: s.SpanID, ParentSpanID: s.ParentSpanID, Name: s.Name, Kind: kind(s.Kind),
			StartTimeUnixNano: nanos(s.StartTime), EndTimeUnixNano: nanos(s.EndTime)}
		o.Status = status{Code: 1}
		if s.Status == "ERROR" {
			o.Status = status{Code: 2, Message: s.ErrorMessage}
		}
		attrs := map[string]string{"sktrace.span.kind": string(s.Kind), "sktrace.source": s.Source}
		for k, v := range s.Attributes {
			attrs["sktrace.attr."+k] = v
		}
		for k, v := range map[string]string{"skill.digest": s.SkillDigest, "skill.artifact_digest": s.ArtifactDigest, "skill.package_digest": s.PackageDigest, "skgate.decision_id": s.DecisionID,
			"skgate.authorization_id": s.AuthorizationID, "skrun.run_id": s.RunID, "skrun.attempt_id": s.AttemptID, "skrun.policy_digest": s.PolicyDigest,
			"skrun.receipt_digest": s.ReceiptDigest, "skrun.aborted": s.Aborted, "deployment.environment": s.Environment, "tenant.id": s.Tenant} {
			if v != "" {
				attrs[k] = v
			}
		}
		keys := make([]string, 0, len(attrs))
		for k := range attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			o.Attributes = append(o.Attributes, str(k, attrs[k]))
		}
		o.Attributes = append(o.Attributes, boolKV("sktrace.unverified", s.Unverified))
		for _, e := range s.Events {
			ev := event{TimeUnixNano: nanos(e.Timestamp), Name: e.Name}
			ek := make([]string, 0, len(e.Attributes))
			for k := range e.Attributes {
				ek = append(ek, k)
			}
			sort.Strings(ek)
			for _, k := range ek {
				ev.Attributes = append(ev.Attributes, str(k, e.Attributes[k]))
			}
			o.Events = append(o.Events, ev)
		}
		ss.Spans = append(ss.Spans, o)
	}
	rs.ScopeSpans = []scopeSpans{ss}
	return &Request{ResourceSpans: []resourceSpans{rs}}, nil
}

// Marshal returns the JSON body.
func Marshal(spans []*trace.Span, version string) ([]byte, error) {
	r, err := Build(spans, version)
	if err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// Post sends the body to an OTLP/HTTP traces endpoint (e.g. https://collector:4318/v1/traces). A bearer token is only sent over
// https or to a loopback host; redirects are not followed; a non-2xx answer is an error.
func Post(ctx context.Context, endpoint, bearer string, body []byte, hc *http.Client) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("invalid OTLP endpoint")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if bearer != "" && !loopback(u.Hostname()) {
			return errors.New("a bearer token is never sent over plain http to a non-loopback host")
		}
	default:
		return errors.New("OTLP endpoint scheme must be http or https")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("OTLP export failed: %w", ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("OTLP collector answered HTTP %d", resp.StatusCode)
	}
	return nil
}

func loopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
