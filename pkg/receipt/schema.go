package receipt

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The receipt v2 payload schema is vendored from skillspec (skillspec/PIN: commit 6713047df412, file sha256 below) and embedded. A payload is
// accepted only when it validates against it, in addition to the field-by-field checks of ReceiptV2.Validate (which mirror skrun's).
const (
	SkillspecCommit       = "6713047df41222b6620512c28211b56ab9844d00"
	ReceiptV2SchemaSHA256 = "36406eb6cf733c83e93878ea9f8c38b7448937b774c2891bf8fbbb52f92d465a"
	receiptV2SchemaURL    = "https://skillspec.dev/schemas/skrun-receipt-v2.schema.json"
)

//go:embed skillspec/skrun-receipt-v2.schema.json
var receiptV2Schema []byte

// ReceiptV2Schema returns a copy of the embedded schema bytes.
func ReceiptV2Schema() []byte { return append([]byte(nil), receiptV2Schema...) }

// The schema uses ECMA-262 lookaheads (trace_parent), which Go's regexp does not support, so patterns are compiled with an ECMAScript engine.
// Every match is bounded in time (backtracking engine); a match that times out counts as "no match", i.e. the document is refused.
type ecmaRegexp struct{ re *regexp2.Regexp }

func (e ecmaRegexp) MatchString(s string) bool {
	ok, err := e.re.MatchString(s)
	return err == nil && ok
}
func (e ecmaRegexp) String() string { return e.re.String() }

var (
	schemaOnce sync.Once
	schemaV2   *jsonschema.Schema
	schemaErr  error
)

func compiledV2Schema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		sum := sha256.Sum256(receiptV2Schema)
		if hex.EncodeToString(sum[:]) != ReceiptV2SchemaSHA256 {
			schemaErr = errors.New("embedded skillspec receipt v2 schema does not match its pinned sha256")
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(receiptV2Schema))
		if err != nil {
			schemaErr = fmt.Errorf("skillspec receipt v2 schema: %w", err)
			return
		}
		c := jsonschema.NewCompiler()
		c.UseRegexpEngine(func(s string) (jsonschema.Regexp, error) {
			re, err := regexp2.Compile(s, regexp2.ECMAScript)
			if err != nil {
				return nil, err
			}
			re.MatchTimeout = 250 * time.Millisecond
			return ecmaRegexp{re}, nil
		})
		c.AssertFormat()
		if err := c.AddResource(receiptV2SchemaURL, doc); err != nil {
			schemaErr = fmt.Errorf("skillspec receipt v2 schema: %w", err)
			return
		}
		schemaV2, schemaErr = c.Compile(receiptV2SchemaURL)
	})
	return schemaV2, schemaErr
}

// ValidateV2Schema validates raw payload bytes (JSON) against the vendored skillspec receipt v2 schema.
func ValidateV2Schema(payload []byte) error {
	sch, err := compiledV2Schema()
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("receipt payload: %w", err)
	}
	if err := sch.Validate(v); err != nil {
		return fmt.Errorf("receipt payload violates the skillspec receipt v2 schema: %v", err)
	}
	return nil
}
