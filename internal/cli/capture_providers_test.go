// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// Every model API style a budget counts is dispatched to its parser, by the provider a models: entry names or by the
// host it declares (R25), so a token or cost budget counts the answers of each instead of ending the run at the first.
// Gemini is declared as gemini, google or google-gemini, the names the base-URL table knows it by.
func TestEveryCountedStyleReachesItsParser(t *testing.T) {
	for _, tc := range []struct{ provider, host, parser string }{
		{"anthropic", "api.anthropic.com", "anthropic"}, {"openai", "api.openai.com", "openai"},
		{"azure", "res.openai.azure.com", "azure"}, {"mistral", "api.mistral.ai", "mistral"},
		{"gemini", "generativelanguage.googleapis.com", "gemini"}, {"google", "aiplatform.googleapis.com", "gemini"},
		{"Google-Gemini", "g.example", "gemini"}, {"bedrock", "bedrock-runtime.us-east-1.amazonaws.com", "bedrock"},
		{"ollama", "localhost", "ollama"}, {"cohere", "api.cohere.com", "cohere"},
	} {
		models := []agent.ModelEndpoint{{Provider: tc.provider, Host: tc.host, Port: 443}}
		d := derive.NewDispatcher(linkedParsers(models))
		// By the provider name and the host together, and by the host alone when the exchange reached the dispatcher with
		// no provider (google is a name the dispatcher knows only through the host the entry declares).
		for _, key := range [][2]string{{tc.provider, tc.host}, {"", tc.host}} {
			p, ok := d.Parser(key[0], key[1])
			if !ok || p.Provider() != tc.parser {
				t.Errorf("provider %q host %q: parser %v (found %v), want %s", key[0], key[1], p, ok, tc.parser)
			}
		}
		if !agent.BudgetCounts(tc.provider) {
			t.Errorf("a budget does not count provider %q, which has a parser", tc.provider)
		}
	}
	if _, ok := derive.NewDispatcher(linkedParsers(nil)).Parser("acme-llm", "acme.example"); ok {
		t.Error("a provider no parser reads reached one")
	}
	if agent.BudgetCounts("acme-llm") {
		t.Error("a budget counts a provider no parser reads")
	}
}
