# Send an agent's model calls somewhere else while it runs: model routes

> **Changing the model server of a running session is not in this edition.** A rules file with `routes:` is refused before the
> agent starts. Name the server you want as the `models:` entry's host and port, and start the session again to change it. The
> rest of this page describes releases up to v0.2.0-rc.7 and builds made after it.

A model route lets you move a running agent's model API calls to
another backend you approved in its contract (your company's LLM gateway, a model server on this machine, another
provider's compatible endpoint) and back, without stopping the agent. The agent keeps calling the same address; Tego's
forwarder decides where each request goes. The design is [ADR 0127](../adr/0127-model-routes.md).

## Declare the backends in the contract

```yaml
capture: forwarder
models:
  - provider: anthropic
    host: api.anthropic.com
    port: 443
    routes:
      - {name: corp, host: llm-proxy.corp.example, port: 8443}
      - {name: local, host: 127.0.0.1, port: 11434, tls: false}
```

Every run starts on the endpoint itself, the route named `direct`. Only the routes you list here can ever be chosen:
neither the dashboard nor the command line can send a request anywhere else. A route speaks TLS and checks the
backend's certificate for its host; `tls: false` is allowed only for a server on this machine (`127.0.0.1`,
`localhost`), and Tego checks the address it actually connects to is this machine's. `tego rules check` refuses routes without `capture: forwarder`, a route that is the endpoint itself, one
backend listed twice, or `tls: false` to another machine. The agent cannot call a route's backend directly either: Tego
refuses its connections there as it refuses them to the endpoint, so every model call goes through the forwarder and
is recorded. Under a `net:` section that guard covers the whole port: a route to `llm-proxy.corp.example:8443` or
`localhost:11434` also refuses the agent any other destination on that port that `net.allow` does not list.

The endpoint itself may be a model server on this machine that speaks plain HTTP (Ollama, LM Studio, vLLM). Say
`tls: false` on the entry, by the same rule as a route's: a loopback host only, beside `capture: forwarder`.

```yaml
models:
  - {provider: openai, host: 127.0.0.1, port: 11434, tls: false}
```

## Switch while the agent runs

```sh
tego route list <run>                          # each endpoint, where it sends now, the routes and requests by each
tego route set <run> api.anthropic.com corp    # asks y/N first; --yes skips the question
tego route clear <run> api.anthropic.com       # back to the endpoint itself
```

On a Locked run (the default, and the only mode at tier landlock; docs/user/live-modes.md) an endpoint stays where its
contract sends it: `tego route set` to any route but `direct` is refused with `[locked]` and exit 1, and the Model
routes page says "Not done: this run is Locked: loosening applies from its next run." `tego route clear` (back to
`direct`) is still taken. Routes move live on an Adjustable run. Tego's own writers make this check, and so does the
forwarder: a route written into the run's `model-routes.json` some other way is not put in force on a Locked run, and the
ledger has one `model-route-changed` line for it with route `direct` and who asked, "not in force: the run is Locked".

`<run>` is the run id; the endpoint is its `host:port` (the host alone for port 443) or its provider
when the contract has one entry of it. The change applies to the next request; a request that arrived before it (one
still sending its body, or a response already streaming) goes where it began. A request waiting for your approval
when you change the route is answered "this model endpoint's route changed while the request waited for approval;
send it again", is sent nowhere, and is recorded as refused (`model-route-changed`). The approval card names the route
and backend a request will go to when the endpoint is not on `direct`; a retry of the same request that arrives after
the change asks again, with a card naming the new route. With `net.proxy`, a tunnel (CONNECT or WebSocket) to an
endpoint that is not on `direct` is refused and recorded, since a tunnel would go to the endpoint and around the route.

`set` checks again under the file's lock whether the change sends requests somewhere new: if someone moved the
endpoint after you ran the command and before it wrote, so that it now widens without your y/N, it changes nothing
and asks you to run it again.

On the dashboard, **Model routes** (in the menu beside MCP tools, which `tego serve --preview` lists) shows the same for a run: where each endpoint sends
now, who changed it and when, each declared route with its TLS and the requests that went by it. **Send here** opens a
check page that says where the prompts will go and that the request's headers go with them; nothing changes until you
tick it and confirm. **Back to direct** applies at once.

Nobody inside a run can change a route, in either direction: `tego route` and the dashboard refuse it from inside any
run, and the file that holds the choice is in the run's folder, which the agent cannot write.

## What the record says

Every request of an endpoint with routes names the route it took in its line (`route: {name, authority}`), and each
change is one line, *a model endpoint's requests were sent to another approved backend*, with who made it and when
(record minor 27). If the route file is removed or replaced by hand, the forwarder still writes a line for each
endpoint whose route moved (a removal reverts to `direct`, by `forwarder: ...`). A route set as the run started, before
the forwarder first read the file, gets its line too. `tego events <run>` and the run's timeline show both.

## Which model APIs a token or cost budget counts

A route moves requests; it does not change what a budget can count. `limits.tokens` and `limits.cost_usd` count a
model's answers only in the API styles Tego reads usage from, and which style an endpoint speaks is what its `models:`
entry's `provider` says: Anthropic's Messages API (`provider: anthropic`), OpenAI's Chat Completions and Responses
APIs (`provider: openai`; a `POST` to a path that ends in `/chat/completions` or `/responses`, whole or streamed, on the
host the entry declares), and, since 2026-12-21, Azure OpenAI (`provider: azure`; the `/openai/deployments/{deployment}/chat/completions`
and `/openai/v1/...` paths), Mistral's chat completions (`provider: mistral`), Google Gemini's `generateContent` and
`streamGenerateContent` (`provider: gemini`, also written `google` or `google-gemini`), Amazon Bedrock's Converse and
ConverseStream (`provider: bedrock`), Ollama's `/api/chat` and `/api/generate` (`provider: ollama`) and Cohere's v2 chat
(`provider: cohere`; the larger of its billed units and its own token counts, for input and for output apart, and the
billed units where the answer states only those). A host may serve OpenAI's, Anthropic's or Gemini's API under a prefix of
its own (`https://api.groq.com/openai/v1/chat/completions`, `https://openrouter.ai/api/v1/messages`): the path's end says
which it is, so such an endpoint is counted too. For the
providers of Azure OpenAI, Mistral, Amazon Bedrock, Ollama and Cohere, Tego sets no endpoint variable for the agent
(it sets one only for Anthropic, OpenAI and Gemini), so the agent needs its own endpoint setting to reach the capture; Pi
needs none ([pi.md](pi.md)). Tego never changes a request, so a streamed chat completion is counted only when the client asked the
API to put usage in the stream (`stream_options: {"include_usage": true}`). An answer that states no usage Tego reads (such a
stream without it, another path, an API of another provider) spends tokens no budget can count, and a budget that cannot be
counted is never silently ignored: the run ends at that answer, exit 125, and the closing lines of `tego run` say which
request it was, that its usage could not be read, and what to do (a stream's client option, or remove the budget, or use a
model API whose usage Tego reads). `tego rules check` warns `[budget-uncounted]` for a contract that sets `limits.tokens`
or `limits.cost_usd` beside a `models:` entry whose provider is not one of those. Counting is tested against fixtures written from each provider's reference; no run with a real client of each was made. A route to a backend that speaks
another API than its endpoint declares is read as the endpoint's style, so route only to a backend of the same style.

## Clients that need a setting

Under a contract with a `models:` entry, Tego gives the agent the address of its forwarder in the provider's base-URL
variable, and the client sends its calls there.

### Streamed OpenAI Chat Completions: ask for usage

OpenAI's Chat Completions API puts token counts in a streamed answer only when the client asks. These clients do not
ask by themselves under Tego:

| Client | The setting that asks |
|---|---|
| `openai` SDK | `stream_options={"include_usage": True}` on the call |
| AutoGen, `OpenAIChatCompletionClient` | `stream_options={"include_usage": True}` on the client |
| LangChain and LangGraph, `ChatOpenAI` | `stream_usage=True` |
| OpenAI Agents SDK in chat mode | `ModelSettings(include_usage=True)` |
| LlamaIndex, `OpenAI` (its agent always streams) | `additional_kwargs={"stream_options": {"include_usage": True}}` |

Without the setting, a run with `limits.tokens` or `limits.cost_usd` ends at its first streamed answer (exit status
125), and the closing lines say why. A run without those limits goes on, and those answers carry no token counts. An
answer that is not streamed states its usage without any setting. Tego never adds the option itself, because it does not
change what the agent sends. Tested in December 2026 against a stand-in model server, with `langchain-openai` 1.8.11,
AutoGen 0.7.5, `openai-agents` 0.30.0 and `llama-index` 0.14.26.

### Vercel AI SDK, Anthropic provider: add `/v1`

Tego sets `ANTHROPIC_BASE_URL` with no `/v1`, as Anthropic's own SDKs expect it. The Vercel AI SDK's Anthropic provider
expects the address to end in `/v1` and posts to `/messages` under it. Set the address yourself:

```js
const anthropic = createAnthropic({ baseURL: process.env.ANTHROPIC_BASE_URL + '/v1' });
```

With that setting its calls go to `/v1/messages` and their tokens are counted (tested in December 2026 with `ai` 7.1.20
and `@ai-sdk/anthropic` 4.0.128 against a stand-in model server). Without it, a `models:` entry whose host is your own
(a gateway, a server on this machine) counts a `POST /messages` as a Messages call and still sends the path as the
client wrote it. Anthropic's own API is under `/v1`, so set it for `api.anthropic.com`.

## What it does not do

- A route is a host and a port; a gateway that needs a path prefix (`https://gateway/anthropic/v1`) cannot be a route
  yet.
- It does not translate between API shapes: route an Anthropic-shaped endpoint only to an Anthropic-compatible backend.
- One route per endpoint at a time, chosen by a person; there is no automatic fallback or load balancing.
- A route lasts for the run. To keep it, change the contract.
- A backend you route to sees the prompts; that is the point of routing, so list only backends you trust with them.
- A route does not hold a key back. The request's headers go with it, so a key the agent holds itself goes to that
  backend too, on a plaintext loopback route as well, and no list of Tego's says which backends it may reach. Give an
  agent only a key you would hand to every route in its contract.
