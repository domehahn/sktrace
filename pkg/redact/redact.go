// Package redact keeps prompts, secrets, source and credentials out of spans (ADP-E14-R017). It is deny-by-pattern for attribute
// keys and values; spans derived from receipts never copy stdout, stderr or denied-action values in the first place.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	MaxAttrs     = 32
	MaxKeyLen    = 64
	MaxValueLen  = 256
	maxEventAttr = 16
)

var keyRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

// forbiddenKey matches attribute names that carry content or credentials.
var forbiddenKey = regexp.MustCompile(`(?i)(prompt|completion|response|message|content|source|secret|token|password|passwd|credential|authorization_header|api[_-]?key|bearer|cookie|stdout|stderr|body|input|output)`)

// forbiddenValue matches things that look like credentials wherever they appear.
var forbiddenValue = regexp.MustCompile(`(?i)(skv_[0-9a-f]{16,}|skvp_[0-9a-f]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|bearer\s+[A-Za-z0-9._~+/=-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})`)

// Check returns an error when any attribute must not be stored.
func Check(attrs map[string]string) error {
	if len(attrs) > MaxAttrs {
		return fmt.Errorf("too many attributes (max %d)", MaxAttrs)
	}
	for k, v := range attrs {
		if !keyRE.MatchString(k) {
			return fmt.Errorf("attribute key %q must match %s", k, keyRE)
		}
		if forbiddenKey.MatchString(k) {
			return fmt.Errorf("attribute key %q is refused: traces carry digests and identifiers, not content or credentials", k)
		}
		if len(v) > MaxValueLen {
			return fmt.Errorf("attribute %q is longer than %d bytes", k, MaxValueLen)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("attribute %q contains control characters", k)
		}
		if forbiddenValue.MatchString(v) {
			return fmt.Errorf("attribute %q looks like a credential and is refused", k)
		}
	}
	return nil
}

// CheckText is for free-text fields (span names, error messages, event names).
func CheckText(field, v string) error {
	if len(v) > MaxValueLen {
		return fmt.Errorf("%s is longer than %d bytes", field, MaxValueLen)
	}
	if forbiddenValue.MatchString(v) {
		return fmt.Errorf("%s looks like a credential and is refused", field)
	}
	return nil
}
