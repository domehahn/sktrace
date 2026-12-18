// Package revocations ingests skgate's signed revocation feed (GET /api/v1/revocations/feed; skgate pkg/revfeed, payload type
// application/vnd.skgate.revocation-feed.v1+json) into the trace store, so that a trace shows admission -> execution -> revocation.
//
// The consumer state of a gate (sequence and hash it holds, records in force) is not kept in a side file: it is rebuilt from the revocation
// events already in the tamper-evident store. A page is verified with skgate's own verifier (revfeed.Verify: decision-key signature, gate id,
// production mode, nonce, freshness, rollback, gap and fork) against that state, and its events are recorded in one append only when it
// verified and still continues the recorded history under the store lock. A refused page records nothing.
package revocations

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/sktrace/pkg/receipt"
	"github.com/domehahn/sktrace/pkg/store"
)

// Options say which gate is followed and how.
type Options struct {
	// GateID is the gate whose feed this is (skgate --gate-id). Required.
	GateID string
	// Keys are the gate's decision keys (the feed is signed with the decision key). A key is used only when active at Now.
	Keys []receipt.VerifyKey
	// RequireProduction refuses a page of a gate not running with --production.
	RequireProduction bool
	// Nonce, when set, must be the nonce the page answers.
	Nonce string
	// Now is the verification time (default time.Now).
	Now time.Time
}

// Result describes a recorded page.
type Result struct {
	GateID   string `json:"gate_id"`
	From     uint64 `json:"from"`
	Through  uint64 `json:"through"`
	Head     uint64 `json:"head"`
	Recorded int    `json:"recorded"`
}

// StateOf rebuilds the revfeed consumer state of gate from the events recorded in the store. Every recorded event is re-checked (sequence,
// chaining and EventHash); a store whose events do not chain is an error (the revocation state is then unknown).
func StateOf(st *store.Store, gateID string) (revfeed.State, error) {
	state := revfeed.State{GateID: gateID, Records: map[string]revfeed.Record{}}
	var evs []revfeed.Event
	for _, r := range st.Revocations(gateID) {
		e := revfeed.Event{Sequence: r.Sequence, Action: r.Action, Identifier: r.Identifier, Environment: r.Environment, Tenant: r.Tenant,
			RecordID: r.RecordID, At: r.At, Prev: r.Prev, Hash: r.Hash}
		if e.Sequence != state.Head+1 || e.Prev != state.HeadHash || revfeed.EventHash(e) != e.Hash {
			return revfeed.State{}, fmt.Errorf("recorded revocation event %d of gate %s does not chain", e.Sequence, gateID)
		}
		state.Head, state.HeadHash = e.Sequence, e.Hash
		evs = append(evs, e)
	}
	state.Records = revfeed.Fold(evs)
	return state, nil
}

// parsePage accepts the bare signed envelope or skgate's whole answer {"head", "through", "signed_feed"}. Unknown and duplicate members are
// refused in both.
func parsePage(doc []byte) (revfeed.Envelope, error) {
	if len(doc) > 8<<20 {
		return revfeed.Envelope{}, errors.New("feed page too large")
	}
	if err := noDuplicates(doc); err != nil {
		return revfeed.Envelope{}, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(doc, &probe); err != nil {
		return revfeed.Envelope{}, fmt.Errorf("feed page: %w", err)
	}
	strict := func(b []byte, v any) error {
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			return fmt.Errorf("feed page: %w", err)
		}
		if d.More() {
			return errors.New("feed page: trailing data")
		}
		return nil
	}
	var env revfeed.Envelope
	if _, ok := probe["signed_feed"]; ok {
		var answer struct {
			Head       uint64           `json:"head"`
			Through    uint64           `json:"through"`
			SignedFeed revfeed.Envelope `json:"signed_feed"`
		}
		if err := strict(doc, &answer); err != nil {
			return env, err
		}
		return answer.SignedFeed, nil
	}
	return env, strict(doc, &env)
}

// Verify checks a page against the state recorded in st without recording anything. It returns the next state, the page and the signed payload
// digest.
func Verify(st *store.Store, doc []byte, o Options) (revfeed.State, revfeed.State, revfeed.Feed, string, string, error) {
	var zero revfeed.State
	if o.GateID == "" {
		return zero, zero, revfeed.Feed{}, "", "", errors.New("the gate id is required")
	}
	env, err := parsePage(doc)
	if err != nil {
		return zero, zero, revfeed.Feed{}, "", "", err
	}
	cur, err := StateOf(st, o.GateID)
	if err != nil {
		return zero, zero, revfeed.Feed{}, "", "", err
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	lastErr := error(revfeed.ErrSignature)
	for _, k := range o.Keys {
		if !k.ActiveAt(now) {
			continue
		}
		next, f, err := revfeed.Verify(env, cur, revfeed.Options{PublicKey: k.Public, GateID: o.GateID, RequireProduction: o.RequireProduction, Nonce: o.Nonce, Now: now})
		if errors.Is(err, revfeed.ErrSignature) {
			continue
		}
		if err != nil {
			return zero, zero, revfeed.Feed{}, "", "", err
		}
		raw, _ := base64.StdEncoding.Strict().DecodeString(env.Payload)
		sum := sha256.Sum256(raw)
		return cur, next, f, "sha256:" + hex.EncodeToString(sum[:]), k.KeyID, nil
	}
	return zero, zero, revfeed.Feed{}, "", "", lastErr
}

// IngestPage verifies a signed feed page and records its events. On any error nothing is recorded.
func IngestPage(st *store.Store, doc []byte, o Options) (Result, error) {
	cur, next, f, feedDigest, keyID, err := Verify(st, doc, o)
	if err != nil {
		return Result{}, err
	}
	evs := make([]store.Revocation, 0, len(f.Events))
	for _, e := range f.Events {
		evs = append(evs, store.Revocation{GateID: o.GateID, Sequence: e.Sequence, Action: e.Action, Identifier: e.Identifier, Environment: e.Environment,
			Tenant: e.Tenant, RecordID: e.RecordID, At: e.At, Prev: e.Prev, Hash: e.Hash, FeedDigest: feedDigest, SignerKeyID: keyID})
	}
	if err := st.AppendRevocations(o.GateID, cur.Head, cur.HeadHash, evs); err != nil {
		return Result{}, err
	}
	return Result{GateID: o.GateID, From: cur.Head, Through: next.Head, Head: f.Head, Recorded: len(evs)}, nil
}

// Client fetches pages from skgate (GET {BaseURL}/api/v1/revocations/feed?since=N&nonce=X) with a fresh nonce per request and records them.
// A bearer token is sent only over https or to a loopback address, and redirects are not followed.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c Client) fetch(ctx context.Context, since uint64, nonce string) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/") + "/api/v1/revocations/feed")
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("the skgate URL must be http(s)://host[:port]")
	}
	if c.Token != "" && u.Scheme != "https" && !loopback(u.Hostname()) {
		return nil, errors.New("refusing to send the skgate token over plain http to a non-loopback host")
	}
	q := u.Query()
	q.Set("since", strconv.FormatUint(since, 10))
	q.Set("nonce", nonce)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := http.Client{Timeout: 30 * time.Second}
	if c.HTTPClient != nil {
		hc = *c.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusConflict:
		return nil, fmt.Errorf("%w: the gate is behind sequence %d (restored or replaced ledger)", revfeed.ErrRollback, since)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the revocation feed answered HTTP %d", resp.StatusCode)
	}
	return body, nil
}

// Sync records pages until the recorded history reaches the gate's head. Pages recorded before an error stay recorded (each one verified).
func (c Client) Sync(ctx context.Context, st *store.Store, o Options) ([]Result, error) {
	var out []Result
	for i := 0; i < 1000; i++ {
		since, _ := st.RevocationHead(o.GateID)
		nb := make([]byte, 16)
		if _, err := rand.Read(nb); err != nil {
			return out, err
		}
		po := o
		po.Nonce = hex.EncodeToString(nb)
		body, err := c.fetch(ctx, since, po.Nonce)
		if err != nil {
			return out, err
		}
		res, err := IngestPage(st, body, po)
		if err != nil {
			return out, err
		}
		out = append(out, res)
		if res.Through == res.Head {
			return out, nil
		}
	}
	return out, errors.New("too many feed pages")
}

// Applies reports whether a record of (env, tenant) scope applies to a question about (env, tenant): skgate's rule (revfeed.State.Revoked):
// an empty record scope applies to every one, an empty question scope is answered by every record (fail closed).
func Applies(recordScope, question string) bool {
	return recordScope == "" || question == "" || recordScope == question
}

func noDuplicates(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nested too deeply")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if d == '{' {
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		} else {
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return walk(0)
}
