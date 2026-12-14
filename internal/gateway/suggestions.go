package gateway

import (
	"context"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/policy"
	"golang.org/x/sync/errgroup"
)

// Suggestions explain alternatives without creating permission exceptions.
func (draft *toolDraft) suggestPolicies(ctx context.Context, enabled bool, client policy.Client, previous []Tool) {
	draft.Suggestions = make(map[string]policy.Suggestion)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	results := make([]policy.Suggestion, len(draft.Tools))
	var group errgroup.Group
	group.SetLimit(4)
	reviewed := map[string]bool{}
	for _, tool := range previous {
		reviewed[tool.Name] = true
	}
	for i, tool := range draft.Tools {
		if draft.Changes[tool.ID] != "New" || tool.Policy != "" || reviewed[tool.Name] {
			continue
		}
		if draft.Default == "deny" {
			continue
		}
		results[i] = policy.Suggestion{Policy: "require_approval", Reason: "Jev did not complete an assessment."}
		if !enabled {
			results[i].Reason = "Refreshed without Jev. No tool metadata was sent to TypeSafe."
			continue
		}
		if client.Key == "" {
			results[i].Reason = "Jev is not configured."
			continue
		}
		group.Go(func() error {
			if ctx.Err() == nil {
				results[i] = client.Suggest(ctx, policy.Tool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema})
			}
			return nil
		})
	}
	_ = group.Wait() // Workers return only advisory results, including safe fallbacks.
	for i, result := range results {
		if result.Policy == "" {
			continue
		}
		draft.Suggestions[draft.Tools[i].ID] = result
	}
}
