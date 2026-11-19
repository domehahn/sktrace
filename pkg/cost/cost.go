package cost

import (
	"strings"
)

type Pricing struct {
	PromptCostPer1M     float64
	CompletionCostPer1M float64
}

var ModelPricings = map[string]Pricing{
	"gpt-4o": {
		PromptCostPer1M:     2.50,
		CompletionCostPer1M: 10.00,
	},
	"gpt-4o-mini": {
		PromptCostPer1M:     0.15,
		CompletionCostPer1M: 0.60,
	},
	"claude-3-5-sonnet": {
		PromptCostPer1M:     3.00,
		CompletionCostPer1M: 15.00,
	},
	"gemini-1-5-pro": {
		PromptCostPer1M:     1.25,
		CompletionCostPer1M: 5.00,
	},
	"gemini-1-5-flash": {
		PromptCostPer1M:     0.075,
		CompletionCostPer1M: 0.30,
	},
	"ollama-local": {
		PromptCostPer1M:     0.00,
		CompletionCostPer1M: 0.00,
	},
}

type CostEstimate struct {
	Model            string  `json:"model"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
}

func Calculate(model string, promptTokens, completionTokens int64) CostEstimate {
	modelKey := strings.ToLower(model)
	pricing, ok := ModelPricings[modelKey]
	if !ok {
		// default fallback to standard tier
		pricing = Pricing{PromptCostPer1M: 2.00, CompletionCostPer1M: 8.00}
	}

	promptCost := (float64(promptTokens) / 1000000.0) * pricing.PromptCostPer1M
	completionCost := (float64(completionTokens) / 1000000.0) * pricing.CompletionCostPer1M
	totalCost := promptCost + completionCost

	return CostEstimate{
		Model:            model,
		PromptTokens:     promptTokens,
		CompletionTokens: completionTokens,
		TotalTokens:      promptTokens + completionTokens,
		EstimatedCostUSD: totalCost,
	}
}
