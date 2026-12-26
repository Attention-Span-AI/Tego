// SPDX-License-Identifier: AGPL-3.0-only

package pi

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/harness"
)

// The models[] provider values whose API a parser of Tego's reads and a provider of Pi's speaks.
const (
	styleAnthropic = "anthropic"
	styleOpenAI    = "openai"
	styleGemini    = "gemini"
	styleMistral   = "mistral"
	styleAzure     = "azure"
	styleBedrock   = "bedrock"
)

// styleOf is a models[] provider value as this package compares it: lower case, Gemini's three names as one.
func styleOf(provider string) string {
	switch p := strings.ToLower(strings.TrimSpace(provider)); p {
	case "google", "google-gemini":
		return styleGemini
	default:
		return p
	}
}

// homeProviders are Pi's own provider for each API style, with the path its base URL ends in. An entry whose host is no
// known provider's (a company gateway, a stand-in) takes the calls of the style's home provider, as a base-URL
// variable makes other agents do, unless another entry names that provider's own host.
var homeProviders = map[string]struct{ id, path string }{
	styleAnthropic: {"anthropic", ""},
	styleOpenAI:    {"openai", "/v1"},
	styleGemini:    {"google", "/v1beta"},
	styleMistral:   {"mistral", ""},
}

// provider is one of Pi's built-in model providers: its id, the host its requests go to and the API styles it speaks
// there, none for an API no parser of Tego's reads.
type provider struct {
	id string
	// host is the exact host, or with a leading "." any host ending in it.
	host   string
	styles []string
}

// piProviders are the built-in providers of Pi 1.11.0, from its own model list (`ctx.modelRegistry`, read 2026-12-23).
// The table names providers for a person and keeps one provider's key from another's host; what is routed is decided in
// the extension by the address a request goes to, so a provider missing here, or one a person defines in models.json,
// is routed all the same.
var piProviders = []provider{
	{"anthropic", "api.anthropic.com", []string{styleAnthropic}},
	{"openai", "api.openai.com", []string{styleOpenAI}},
	{"openai-codex", "chatgpt.com", []string{styleOpenAI}},
	{"google", "generativelanguage.googleapis.com", []string{styleGemini}},
	{"google-ai-ultra", "generativelanguage.googleapis.com", nil},
	{"google-vertex", "aiplatform.googleapis.com", []string{styleGemini}},
	{"google-vertex", "-aiplatform.googleapis.com", []string{styleGemini}},
	{"mistral", "api.mistral.ai", []string{styleMistral}},
	{"azure", ".openai.azure.com", []string{styleAzure}},
	{"azure", ".cognitiveservices.azure.com", []string{styleAzure}},
	{"azure", ".ai.azure.com", []string{styleAzure}},
	{idBedrock, ".amazonaws.com", []string{styleBedrock}},
	{"ant-ling", "api.ant-ling.com", []string{styleOpenAI}},
	{"baseten", "inference.baseten.co", []string{styleOpenAI}},
	{"cerebras", "api.cerebras.ai", []string{styleOpenAI}},
	{"cloudflare-ai-gateway", "gateway.ai.cloudflare.com", []string{styleOpenAI, styleAnthropic}},
	{"cloudflare-workers-ai", "api.cloudflare.com", []string{styleOpenAI}},
	{"deepseek", "api.deepseek.com", []string{styleOpenAI}},
	{"fireworks", "api.fireworks.ai", []string{styleOpenAI, styleAnthropic}},
	{"github-copilot", ".githubcopilot.com", []string{styleOpenAI, styleAnthropic}},
	{"groq", "api.groq.com", []string{styleOpenAI}},
	{"huggingface", "router.huggingface.co", []string{styleOpenAI}},
	{"kimi-coding", "api.kimi.com", []string{styleOpenAI}},
	{"meta", "api.meta.ai", []string{styleOpenAI}},
	{"minimax", "api.minimax.io", []string{styleAnthropic}},
	{"minimax-cn", "api.minimaxi.com", []string{styleAnthropic}},
	{"moonshotai", "api.moonshot.ai", []string{styleOpenAI}},
	{"moonshotai-cn", "api.moonshot.cn", []string{styleOpenAI}},
	{"nvidia", "integrate.api.nvidia.com", []string{styleOpenAI}},
	{"opencode", "opencode.ai", []string{styleOpenAI, styleAnthropic, styleGemini}},
	{"opencode-go", "opencode.ai", []string{styleOpenAI, styleAnthropic, styleGemini}},
	{"openrouter", "openrouter.ai", []string{styleOpenAI, styleAnthropic}},
	{"qwen-token-plan", "token-plan.maas.qwencloudapi.com", []string{styleOpenAI}},
	{"qwen-token-plan-individual", "token-plan.maas.qwencloudapi.com", []string{styleOpenAI}},
	{"qwen-token-plan-cn", "token-plan.maas.qianwenaiapi.com", []string{styleOpenAI}},
	{"qwen-token-plan-individual-cn", "token-plan.maas.qianwenaiapi.com", []string{styleOpenAI}},
	{"radius", "radius.pi.dev", nil},
	{"together", "api.together.ai", []string{styleOpenAI}},
	{"typesafe", "api.typesafe.ai", nil},
	{"vercel-ai-gateway", "ai-gateway.vercel.sh", []string{styleAnthropic}},
	{"xai", "api.x.ai", []string{styleOpenAI}},
	{"xiaomi", "api.xiaomimimo.com", []string{styleOpenAI}},
	{"xiaomi-token-plan-ams", "token-plan-ams.xiaomimimo.com", []string{styleOpenAI}},
	{"xiaomi-token-plan-cn", "token-plan-cn.xiaomimimo.com", []string{styleOpenAI}},
	{"xiaomi-token-plan-sgp", "token-plan-sgp.xiaomimimo.com", []string{styleOpenAI}},
	{"zai", "api.z.ai", []string{styleOpenAI}},
	{"zai-coding-cn", "open.bigmodel.cn", []string{styleOpenAI}},
}

// idBedrock is the one built-in provider whose calls cannot be sent to a listener: the AWS client signs each request for
// the host it goes to and sends it by a transport of its own.
const idBedrock = "amazon-bedrock"

// at reports whether the provider's requests go to host.
func (p provider) at(host string) bool {
	if strings.HasPrefix(p.host, ".") || strings.HasPrefix(p.host, "-") {
		return strings.HasSuffix(host, p.host)
	}
	return host == p.host
}

// hostOf is a contract's host as the table spells one: lower case, with no trailing dot.
func hostOf(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// entry is one models[] entry as the extension reads it: its host and port, the API style it is declared with and its
// listener.
type entry struct {
	Authority string `json:"authority"`
	Style     string `json:"style"`
	URL       string `json:"url"`
}

// modelRoutes is what the run's listeners mean for Pi.
type modelRoutes struct {
	// home are the base URLs of Pi's own providers that an entry's listener takes over by style: provider id to URL.
	home map[string]string
	// entries are the listeners the extension sends requests to by the address they go to.
	entries []entry
	// ids are the providers of Pi's that reach the forwarder, in the entries' order, for the words a person reads.
	ids []string
	// custom are the addresses of entries that belong to none of them: a provider the person defines.
	custom []string
	// unrouted says which calls have no way to the forwarder (harness.Provision.Unrouted).
	unrouted []string
}

// routesFor reads the run's listeners, and the model args (a pi argv without its argv[0]) choose, against Pi's
// providers.
func routesFor(listeners []harness.ModelListener, args []string) modelRoutes {
	r := modelRoutes{home: map[string]string{}, entries: []entry{}}
	// own are the home providers whose own host an entry names. Such an entry takes the provider wherever it stands in the
	// list: a provider's key goes to a gateway only where the contract does not name the provider's host.
	own := map[string]bool{}
	add := func(id string) {
		if !slices.Contains(r.ids, id) {
			r.ids = append(r.ids, id)
		}
	}
	for _, l := range listeners {
		host, style := hostOf(l.Host), styleOf(l.Provider)
		authority := net.JoinHostPort(host, strconv.Itoa(l.Port))
		r.entries = append(r.entries, entry{Authority: authority, Style: style, URL: l.URL})
		known := false
		for _, p := range piProviders {
			if !p.at(host) {
				continue
			}
			known = true
			switch {
			case p.id == idBedrock:
				r.unrouted = append(r.unrouted, "Pi's "+idBedrock+" model calls do not go through the run's forwarder, although the contract's models: names "+
					authority+": Pi signs each of them for that host, so Tego cannot send them another way; an enforcing run refuses them")
			case slices.Contains(p.styles, style):
				add(p.id)
			}
		}
		home, has := homeProviders[style]
		atHome := has && isHome(home.id, host)
		if known && !atHome {
			continue
		}
		if has {
			if _, taken := r.home[home.id]; !taken || (atHome && !own[home.id]) {
				r.home[home.id] = l.URL + home.path
				own[home.id] = atHome
				add(home.id)
			}
		}
		if !known {
			r.custom = append(r.custom, authority)
		}
	}
	chosen := chosenProvider(args)
	if len(listeners) == 0 || (chosen == idBedrock && len(r.unrouted) > 0) {
		return r // no forwarder to miss, or Bedrock's sentence is there
	}
	if s := unroutedChoice(chosen, r.ids); s != "" {
		r.unrouted = append(r.unrouted, s)
	}
	return r
}

// isHome reports whether host is where the home provider id itself lives.
func isHome(id, host string) bool {
	return slices.ContainsFunc(piProviders, func(p provider) bool { return p.id == id && p.at(host) })
}

// unroutedChoice is the sentence for a built-in provider the command chooses whose calls no entry takes, "" when it is
// routed, is not a built-in one, or none is chosen.
func unroutedChoice(id string, routed []string) string {
	i := slices.IndexFunc(piProviders, func(p provider) bool { return p.id == id })
	if i < 0 || slices.Contains(routed, id) {
		return ""
	}
	p := piProviders[i]
	s := "the command chooses Pi's " + id + " models, and no models: entry of the contract takes their calls to the run's forwarder: an enforcing run refuses them, never passes them around it; "
	switch {
	case id == idBedrock:
		return s + "Tego cannot route this provider's calls (Pi signs each for the host it goes to)"
	case len(p.styles) == 0:
		return s + "Tego reads no answer of this provider's API, so choose another provider"
	case strings.HasPrefix(p.host, ".") || strings.HasPrefix(p.host, "-"):
		return s + "add {provider: " + p.styles[0] + ", host: <the host you use>, port: 443} to models:"
	}
	return s + "add {provider: " + p.styles[0] + ", host: " + p.host + ", port: 443} to models:"
}
