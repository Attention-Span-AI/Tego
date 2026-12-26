// SPDX-License-Identifier: AGPL-3.0-only

package agents

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
)

// providersPrices is the price table of the OpenAI and Gemini models, installed instead of (or merged into) the Claude one.
var providersPrices = filepath.Join(filepath.Dir(pkgDir), "prices.providers.example.yaml")

// TestProvidersPriceTable: examples/prices.providers.example.yaml loads as tego loads a price table, is dated, names the
// pages it was read from, prices at least one model of each of its two providers, and every entry is shaped as the
// providers price: output above input, a cache read at or below the input price, and a cache write, where the entry
// has one, at or above it. A mistyped price breaks one of these.
func TestProvidersPriceTable(t *testing.T) {
	table, err := limits.Load(providersPrices)
	if err != nil {
		t.Fatalf("the providers price table does not load as tego reads one: %v", err)
	}
	if table.Updated.IsZero() {
		t.Error("the providers price table has no updated: date")
	}
	b, err := os.ReadFile(providersPrices)
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"https://developers.openai.com/api/docs/pricing", "https://aistudio.google.com/docs/pricing"} {
		if !strings.Contains(string(b), page) {
			t.Errorf("the header does not name the page the prices were read from: %s", page)
		}
	}
	var raw struct {
		Models map[string]map[string]float64 `yaml:"models"`
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	var gpt, gemini int
	for name, p := range raw.Models {
		in, out := p["input_per_mtok"], p["output_per_mtok"]
		if in <= 0 || out <= in {
			t.Errorf("%s: output_per_mtok %v is not above input_per_mtok %v", name, out, in)
		}
		if r, ok := p["cache_read_per_mtok"]; ok && (r <= 0 || r > in) {
			t.Errorf("%s: cache_read_per_mtok %v is not between 0 and the input price %v", name, r, in)
		}
		if w, ok := p["cache_write_per_mtok"]; ok && w < in {
			t.Errorf("%s: cache_write_per_mtok %v is below the input price %v", name, w, in)
		}
		if _, ok := p["cache_write_1h_per_mtok"]; ok {
			t.Errorf("%s: the 1-hour cache write is Anthropic's kind, which these providers' answers do not report", name)
		}
		switch {
		case strings.HasPrefix(name, "gemini-"):
			gemini++
		default:
			gpt++
		}
	}
	if gpt == 0 || gemini == 0 {
		t.Errorf("models: %d OpenAI, %d Gemini; each provider needs at least one", gpt, gemini)
	}
	// A priced answer is charged at its own rates, with the cache read at the page's cached-input price.
	cost, ok := table.Cost(ledger.TokenUsage{Model: "gpt-4.1", In: 1_000_000, Out: 500_000, CacheRead: 2_000_000})
	if !ok || math.Abs(cost-(2+4+1)) > 1e-9 {
		t.Errorf("gpt-4.1 priced %v, %v; want 7", cost, ok)
	}
	if _, ok := table.Cost(ledger.TokenUsage{Model: "gpt-5.5", In: 1, Out: 1, CacheWrite: 5}); ok {
		t.Error("an answer with cache writes for a model the page shows no write price for must be unpriced, never $0")
	}
}
