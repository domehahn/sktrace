package chain_test

import (
	"strings"
	"testing"

	"github.com/domehahn/sktrace/pkg/chain"
	"github.com/domehahn/sktrace/pkg/receipt"
)

// With no decision link recorded the chain is incomplete anyway; the individual consistency problems must still be reported so an
// operator sees why, and so each check is exercised on its own.
func TestEachInconsistencyIsNamed(t *testing.T) {
	for name, c := range map[string]struct {
		mut  func(*receipt.Receipt)
		want string
	}{
		"run":      {func(r *receipt.Receipt) { r.RunID = "run-other" }, "run_id"},
		"decision": {func(r *receipt.Receipt) { r.DecisionID = "dec-other" }, "decision_id"},
		"artifact": {func(r *receipt.Receipt) { r.ArtifactDigest = "sha256:" + strings.Repeat("e", 64) }, "artifact"},
	} {
		f := newFixture(t)
		f.authorization(nil)
		f.receipt(func(r *receipt.Receipt) { c.mut(r) })
		res, err := chain.Build(f.s, chain.Selector{AuthorizationID: "auth-1"})
		if err != nil || len(res) != 1 {
			t.Fatalf("%s: %v", name, err)
		}
		found := false
		for _, p := range res[0].Problems {
			found = found || strings.Contains(p, c.want)
		}
		if !found {
			t.Errorf("%s: problems %v do not mention %q", name, res[0].Problems, c.want)
		}
	}
}
