// Package store is the tamper-evident trace store: an append-only JSON-lines file (mode 0600) in which every entry commits to its
// predecessor with a SHA-256 hash chain (hash = SHA-256("sktrace.chain.v1\n" || JSON of the entry with an empty hash); entries carry
// seq and prev_hash). Editing, deleting, inserting or re-ordering any entry in the middle breaks the chain and `Verify` / `Open`
// refuse the file. Truncating the tail or rewriting the whole file consistently is only detectable against a head (seq, hash) that is
// stored somewhere the writer cannot reach; `VerifyHead` checks that.
//
// Spans are validated before they are stored: the duration must equal the measured end-start, attributes pass the redaction filter.
// Appends from several processes are serialised with an exclusive file lock and re-read the file under that lock.
package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/domehahn/sktrace/pkg/redact"
	"github.com/domehahn/sktrace/pkg/trace"
)

const Genesis = "genesis"

// Entry kinds and link types.
const (
	KindSpan = "span"
	KindLink = "link"

	LinkDecision      = "decision"
	LinkAuthorization = "authorization"
)

var (
	ErrDuplicate = errors.New("already recorded")
	ErrConflict  = errors.New("conflicts with an already recorded, signed statement")
)

// Link is a verified skgate statement (decision or execution authorization) recorded as chain evidence. It holds identifiers and
// digests only.
type Link struct {
	Type            string `json:"type"`
	DecisionID      string `json:"decision_id"`
	AuthorizationID string `json:"authorization_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	ArtifactDigest  string `json:"artifact_digest"`
	PackageDigest   string `json:"package_digest,omitempty"`
	Environment     string `json:"environment,omitempty"`
	Tenant          string `json:"tenant,omitempty"`
	IssuedAt        string `json:"issued_at"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	SignerKeyID     string `json:"signer_key_id"`
	PayloadDigest   string `json:"payload_digest"`
}

type Entry struct {
	Seq        uint64      `json:"seq"`
	RecordedAt time.Time   `json:"recorded_at"`
	Kind       string      `json:"kind"`
	Span       *trace.Span `json:"span,omitempty"`
	Link       *Link       `json:"link,omitempty"`
	PrevHash   string      `json:"prev_hash"`
	Hash       string      `json:"hash"`
}

func hashOf(e Entry) string {
	e.Hash = ""
	raw, _ := json.Marshal(e)
	h := sha256.New()
	h.Write([]byte("sktrace.chain.v1\n"))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// ValidDigest checks sha256:<64 lowercase hex>.
func ValidDigest(v string) bool {
	if len(v) != 71 || v[:7] != "sha256:" {
		return false
	}
	b, err := hex.DecodeString(v[7:])
	return err == nil && hex.EncodeToString(b) == v[7:]
}

// Store is safe for concurrent use in one process and across processes (file lock).
type Store struct {
	mu      sync.Mutex
	path    string
	entries []Entry
	Now     func() time.Time
}

// Open opens or creates the store and verifies the whole chain; a broken chain is an error.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: path, Now: time.Now}
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}

// refresh re-reads and verifies the file. Callers hold s.mu (or are single threaded in Open).
func (s *Store) refresh() error {
	fi, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("trace store %s must not be accessible to group or others", s.path)
	}
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	es, err := readChain(f)
	if err != nil {
		return fmt.Errorf("trace store %s: %w", s.path, err)
	}
	s.entries = es
	return nil
}

func readChain(r io.Reader) ([]Entry, error) {
	br := bufio.NewReader(r)
	prev := Genesis
	var out []Entry
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			n := uint64(len(out))
			if line[len(line)-1] != '\n' {
				return out, fmt.Errorf("record %d: truncated (no newline)", n+1)
			}
			var e Entry
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				return out, fmt.Errorf("record %d: %w", n+1, err)
			}
			switch {
			case e.Seq != n+1:
				return out, fmt.Errorf("record %d: sequence %d (missing, duplicated or re-ordered record)", n+1, e.Seq)
			case e.PrevHash != prev:
				return out, fmt.Errorf("record %d: prev_hash does not match the preceding record", e.Seq)
			case hashOf(e) != e.Hash:
				return out, fmt.Errorf("record %d: hash mismatch (record was modified)", e.Seq)
			case (e.Kind == KindSpan) != (e.Span != nil) || (e.Kind == KindLink) != (e.Link != nil) || (e.Kind != KindSpan && e.Kind != KindLink):
				return out, fmt.Errorf("record %d: kind/body mismatch", e.Seq)
			}
			prev = e.Hash
			out = append(out, e)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// Verify checks the chain of the file at path and returns the entry count and head hash.
func Verify(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	es, err := readChain(f)
	if err != nil {
		return uint64(len(es)), "", err
	}
	head := Genesis
	if len(es) > 0 {
		head = es[len(es)-1].Hash
	}
	return uint64(len(es)), head, nil
}

// VerifyHead verifies the chain and that it ends exactly at the pinned head (detects tail truncation and consistent rewrites).
func VerifyHead(path string, seq uint64, hash string) error {
	n, head, err := Verify(path)
	if err != nil {
		return err
	}
	if n != seq || head != hash {
		return fmt.Errorf("store ends at seq %d hash %s, pinned head is seq %d hash %s", n, head, seq, hash)
	}
	return nil
}

// Head returns the entry count and the hash of the last entry.
func (s *Store) Head() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return 0, Genesis
	}
	return uint64(len(s.entries)), s.entries[len(s.entries)-1].Hash
}

func (s *Store) append(e Entry) error {
	unlock, err := lockFile(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.refresh(); err != nil { // another process may have appended; also re-verifies the chain before extending it
		return err
	}
	if err := s.conflicts(e); err != nil {
		return err
	}
	e.Seq = uint64(len(s.entries)) + 1
	e.RecordedAt = s.Now().UTC()
	e.PrevHash = Genesis
	if len(s.entries) > 0 {
		e.PrevHash = s.entries[len(s.entries)-1].Hash
	}
	e.Hash = hashOf(e)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.entries = append(s.entries, e)
	return nil
}

func (s *Store) conflicts(n Entry) error {
	for _, e := range s.entries {
		switch {
		case n.Span != nil && e.Span != nil:
			if n.Span.ReceiptDigest != "" && e.Span.ReceiptDigest == n.Span.ReceiptDigest {
				return ErrDuplicate
			}
			if e.Span.TraceID == n.Span.TraceID && e.Span.SpanID == n.Span.SpanID {
				return fmt.Errorf("%w: span id already used in this trace", ErrConflict)
			}
		case n.Link != nil && e.Link != nil && e.Link.Type == n.Link.Type:
			same := (n.Link.Type == LinkDecision && e.Link.DecisionID == n.Link.DecisionID) ||
				(n.Link.Type == LinkAuthorization && e.Link.AuthorizationID == n.Link.AuthorizationID)
			if same && e.Link.PayloadDigest == n.Link.PayloadDigest {
				return ErrDuplicate
			}
			if same {
				return fmt.Errorf("%w: a different %s with the same id is already recorded", ErrConflict, n.Link.Type)
			}
		}
	}
	return nil
}

// AppendSpan validates and stores a span.
func (s *Store) AppendSpan(sp *trace.Span) error {
	if sp == nil {
		return errors.New("nil span")
	}
	if err := sp.Validate(); err != nil {
		return err
	}
	if err := redact.Check(sp.Attributes); err != nil {
		return err
	}
	for _, f := range [][2]string{{"name", sp.Name}, {"error_message", sp.ErrorMessage}, {"aborted", sp.Aborted}} {
		if err := redact.CheckText(f[0], f[1]); err != nil {
			return err
		}
	}
	for _, ev := range sp.Events {
		if err := redact.CheckText("event name", ev.Name); err != nil {
			return err
		}
		if err := redact.Check(ev.Attributes); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Entry{Kind: KindSpan, Span: sp})
}

// AppendLink stores a verified skgate statement.
func (s *Store) AppendLink(l *Link) error {
	switch {
	case l == nil:
		return errors.New("nil link")
	case l.Type != LinkDecision && l.Type != LinkAuthorization:
		return errors.New("unknown link type")
	case l.DecisionID == "" || !ValidDigest(l.ArtifactDigest) || !ValidDigest(l.PayloadDigest) || l.SignerKeyID == "":
		return errors.New("link needs decision_id, artifact_digest, payload_digest and signer_key_id")
	case l.Type == LinkAuthorization && (l.AuthorizationID == "" || l.RunID == ""):
		return errors.New("authorization link needs authorization_id and run_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(Entry{Kind: KindLink, Link: l})
}

// Reload re-reads the file (another process may have appended).
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refresh()
}

// Filter selects spans; empty fields match everything. SkillDigest matches the span's skill digest or artifact (tree) digest.
type Filter struct {
	SkillDigest     string
	DecisionID      string
	AuthorizationID string
	RunID           string
	AttemptID       string
	PackageDigest   string // resolved through recorded decision/authorization links
	TraceID         string
}

// Spans returns matching spans in recorded order.
func (s *Store) Spans(f Filter) []*trace.Span {
	s.mu.Lock()
	defer s.mu.Unlock()
	pkgDigests := map[string]bool{}
	if f.PackageDigest != "" {
		for _, e := range s.entries {
			if e.Link != nil && e.Link.PackageDigest == f.PackageDigest {
				pkgDigests[e.Link.ArtifactDigest] = true
			}
		}
	}
	var out []*trace.Span
	for _, e := range s.entries {
		sp := e.Span
		if sp == nil {
			continue
		}
		if (f.SkillDigest == "" || sp.SkillDigest == f.SkillDigest || sp.ArtifactDigest == f.SkillDigest) &&
			(f.DecisionID == "" || sp.DecisionID == f.DecisionID) &&
			(f.AuthorizationID == "" || sp.AuthorizationID == f.AuthorizationID) &&
			(f.RunID == "" || sp.RunID == f.RunID) &&
			(f.AttemptID == "" || sp.AttemptID == f.AttemptID) &&
			(f.TraceID == "" || sp.TraceID == f.TraceID) &&
			(f.PackageDigest == "" || pkgDigests[sp.ArtifactDigest]) {
			c := *sp
			out = append(out, &c)
		}
	}
	return out
}

// Links returns recorded links of a type ("" for all).
func (s *Store) Links(typ string) []Link {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Link
	for _, e := range s.entries {
		if e.Link != nil && (typ == "" || e.Link.Type == typ) {
			out = append(out, *e.Link)
		}
	}
	return out
}
