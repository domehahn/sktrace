package cost_test

import (
	"testing"

	"github.com/domehahn/sktrace/pkg/cost"
)

func TestCalculate(t *testing.T) {
	est := cost.Calculate("gpt-4o", 1000, 500)
	if est.TotalTokens != 1500 {
		t.Errorf("expected 1500 tokens, got %d", est.TotalTokens)
	}
	if est.EstimatedCostUSD <= 0 {
		t.Errorf("expected positive cost estimate, got %f", est.EstimatedCostUSD)
	}
}
