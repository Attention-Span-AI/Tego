// SPDX-License-Identifier: AGPL-3.0-only
//
// Made by Tego for this run only, in the run's runtime folder (read-only); it is gone when the run ends. It tells the
// model why Tego refused an action, sends model calls through the run's forwarder when the run has one, and adds the
// tool servers the run's rules put behind Tego's relay. Nothing of Pi's own (its agent folder, a project's .pi) is
// changed. Tego's guide: docs/user/pi.md.
"use strict";

const { spawn } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { homedir } = require("node:os");
const { join } = require("node:path");

const hook = %s;
const routes = %s;
const models = %s;
const toolServers = %s;
const answerLimit = 1 << 20;
const waitMs = 15000;

// ask runs the hook for one event and gives the text it has for the model, "" for none. Whatever goes wrong here costs
// the model a note and nothing else: the record holds every refusal.
function ask(event) {
	return new Promise((resolve) => {
		let out = "";
		let settled = false;
		const settle = (text) => {
			if (!settled) {
				settled = true;
				resolve(text);
			}
		};
		let child;
		try {
			child = spawn(hook[0], hook.slice(1), { stdio: ["pipe", "pipe", "ignore"] });
		} catch {
			settle("");
			return;
		}
		const timer = setTimeout(() => {
			child.kill();
			settle("");
		}, waitMs);
		child.on("error", () => {
			clearTimeout(timer);
			settle("");
		});
		child.stdout.on("data", (chunk) => {
			if (out.length < answerLimit) out += chunk;
		});
		child.on("close", (code) => {
			clearTimeout(timer);
			if (code !== 0) {
				settle("");
				return;
			}
			try {
				const text = JSON.parse(out).hookSpecificOutput.additionalContext;
				settle(typeof text === "string" ? text : "");
			} catch {
				settle("");
			}
		});
		child.stdin.on("error", () => {});
		child.stdin.end(JSON.stringify({ hook_event_name: event }));
	});
}

// addressOf is the host and port a URL's requests go to, with every name of this machine's loopback as one (a model
// server answers on each of them); "" for what is no address yet (Azure's empty base URL, a {placeholder}).
function addressOf(text) {
	let url;
	try {
		url = new URL(text);
	} catch {
		return "";
	}
	const host = url.hostname.toLowerCase().replace(/\.$/, "");
	if (host === "" || text.includes("{")) return "";
	const here = host === "localhost" || host.endsWith(".localhost") || /^127\./.test(host) || ["0.0.0.0", "[::]", "[::1]"].includes(host);
	return (here ? "loopback" : host) + ":" + (url.port || (url.protocol === "http:" ? "80" : "443"));
}

// styleOf is the models: provider value whose API a request's path speaks, "" when the path does not say.
function styleOf(path) {
	if (path.endsWith("/messages")) return "anthropic";
	if (/\/(chat\/completions|responses)$/.test(path)) return "openai";
	if (/:(g|streamG)enerateContent$/.test(path)) return "gemini";
	return "";
}

// entryFor is the models: entry a request to text belongs to: the one declared for its address, and where a host
// serves several APIs under an entry each, the one of the request's API.
function entryFor(text) {
	const at = addressOf(text);
	const there = at === "" ? [] : models.filter((m) => addressOf("https://" + m.authority) === at);
	if (there.length < 2) return there[0];
	const style = styleOf(new URL(text).pathname);
	return there.find((m) => m.style === style) ?? there[0];
}

const throughForwarder = Symbol.for("tego.throughForwarder");

// sendThroughForwarder makes the process's fetch send a request for the address of a models: entry to that entry's
// listener, its path, headers and body unchanged. Every provider of Pi's but Bedrock's calls that fetch, a provider the
// person defined in models.json included. A request it does not know goes where it was going, and there the run's
// rules decide: this changes the way a call takes, never what is allowed.
function sendThroughForwarder() {
	const direct = globalThis.fetch;
	if (models.length === 0 || direct[throughForwarder]) return;
	const routed = function (input, init) {
		const isRequest = typeof input === "object" && input !== null && "url" in input;
		const text = isRequest ? input.url : String(input);
		const entry = entryFor(text);
		if (!entry) return direct(input, init);
		const { pathname, search } = new URL(text);
		const url = entry.url + pathname + search;
		return direct(isRequest ? new Request(url, input) : url, init);
	};
	routed[throughForwarder] = true;
	globalThis.fetch = routed;
}

// The models: provider value that reads each of Pi's APIs. An API that is not here is one Tego reads no answer of.
const styleOfApi = {
	"anthropic-messages": "anthropic",
	"openai-completions": "openai",
	"openai-responses": "openai",
	"openai-codex-responses": "openai",
	"azure-openai-responses": "azure",
	"google-generative-ai": "gemini",
	"google-vertex": "gemini",
	"mistral-conversations": "mistral",
};
const bedrockApi = "bedrock-converse-stream";

// noRoute is the sentence for a model whose calls do not reach the run's forwarder, "" for one whose calls do, whose
// address is not known yet, or in a run with no forwarder.
function noRoute(model) {
	const at = model ? addressOf(model.baseUrl) : "";
	if (models.length === 0 || at === "") return "";
	const listening = models.some((m) => addressOf(m.url) === at) || entryFor(model.baseUrl) !== undefined;
	if (listening && model.api !== bedrockApi) return "";
	const url = new URL(model.baseUrl);
	const start = `Tego: the calls of Pi's ${model.provider} (${url.host}) do not go through this run's forwarder, so the run refuses them. `;
	if (model.api === bedrockApi) return start + "Pi signs each for the host it goes to, so Tego cannot route them: choose another provider.";
	const style = styleOfApi[model.api];
	if (!style) return start + `Tego reads no answer of this provider's API (${model.api}): choose another provider.`;
	const port = url.port || (url.protocol === "http:" ? "80" : "443");
	const plain = url.protocol === "http:" ? ", tls: false" : "";
	return start + `To use it, add {provider: ${style}, host: ${url.hostname}, port: ${port}${plain}} to models: in the rules.`;
}

// tellPerson shows one line to the person: in the interface when Pi has one, else on standard error.
function tellPerson(ctx, text) {
	if (ctx.hasUI) ctx.ui.notify(text, "warning");
	else console.error(text);
}

// showRefusals shows the person one line of a note that goes to the model unseen (display: false): how many actions Tego
// refused and the first of them, in the note's own words (pkg/spec/reason's Render). A note with no refusal shows none.
function showRefusals(ctx, note) {
	const found = /, refused (\d+) actions?:\n(?:.*\n)*?- (?:x\d+ )?(Tego refused .*)/.exec(note);
	if (!found || !ctx.hasUI) return;
	ctx.ui.notify(found[1] === "1" ? found[2] : found[2] + " (the first of " + found[1] + ")", "warning");
}

// ownServers says which of names Pi's own mcp.json files hold too. Pi takes that entry and not the one registered here:
// Tego refuses to start it when it is the server the relay carries, and another one's calls do not pass the relay.
function ownServers(names, cwd) {
	const agentDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
	const problems = [];
	for (const file of [join(agentDir, "mcp.json"), join(cwd ?? process.cwd(), ".pi", "mcp.json")]) {
		let own;
		try {
			own = JSON.parse(readFileSync(file, "utf8")).mcpServers ?? {};
		} catch {
			continue; // no such file, or one Pi reports itself
		}
		for (const name of names.filter((n) => Object.hasOwn(own, n))) {
			problems.push(`Tego: ${file} has a tool server named ${name} too, and Pi takes that one. Tego refuses it when it starts the server Tego carries, and decides no calls of another one. Remove it there.`);
		}
	}
	return problems;
}

// addToolServers registers the relay's servers in Pi, for this session only, and gives what went wrong.
function addToolServers(pi, names) {
	if (toolServers === "") return [];
	if (typeof pi.registerMcpServer !== "function") {
		return ["Tego: this version of Pi takes no tool servers from an extension, so the servers behind Tego's relay are not there."];
	}
	let servers;
	try {
		servers = Object.entries(JSON.parse(readFileSync(toolServers, "utf8")).mcpServers);
	} catch (err) {
		return [`Tego: the relay's servers could not be read: ${err.message}`];
	}
	const problems = [];
	for (const [name, config] of servers) {
		try {
			pi.registerMcpServer(name, config);
			names.push(name);
		} catch (err) {
			problems.push(`Tego: Pi did not take the tool server ${name}: ${err.message}`);
		}
	}
	return problems;
}

module.exports = function (pi) {
	for (const [provider, baseUrl] of Object.entries(routes)) {
		pi.registerProvider(provider, { baseUrl });
	}
	sendThroughForwarder();
	const relayed = [];
	const problems = addToolServers(pi, relayed);

	pi.on("session_start", async (_event, ctx) => {
		for (const text of [...problems.splice(0), ...ownServers(relayed, ctx.cwd), noRoute(ctx.model)]) {
			if (text) tellPerson(ctx, text);
		}
	});
	pi.on("model_select", async (event, ctx) => {
		const text = noRoute(event.model);
		if (text) tellPerson(ctx, text);
	});

	// The hook's delivery points. Once, before the first prompt: the run's facts and what was refused before it.
	let started = false;
	let toldAtEnd = false;
	pi.on("before_agent_start", async (_event, ctx) => {
		toldAtEnd = false;
		if (started) return undefined;
		started = true;
		const text = await ask("SessionStart");
		showRefusals(ctx, text);
		return text ? { message: { customType: "tego", content: text, display: false } } : undefined;
	});
	// Beside the result the model reads for a tool call.
	pi.on("tool_result", async (event) => {
		const text = await ask("PostToolUse");
		if (!text) return undefined;
		const content = Array.isArray(event.content) ? event.content : [];
		const patch = { content: [...content, { type: "text", text }] };
		if (event.structuredContent !== undefined) patch.structuredContent = event.structuredContent;
		return patch;
	});
	// Before the next request of a turn that made tool calls: a refusal listed after the tool's result was built.
	pi.on("turn_end", async (event, ctx) => {
		if (!Array.isArray(event.entries) || !Array.isArray(event.toolResults) || event.toolResults.length === 0) return undefined;
		const text = await ask("PostToolBatch");
		showRefusals(ctx, text);
		return text ? { entries: [...event.entries, noteOf(text)] } : undefined;
	});
	// When Pi would stop: a refusal listed since keeps it going, once for a prompt. Not in print or JSON mode, where the
	// turn a note adds would take the place of the task's answer.
	pi.on("agent_before_settle", async (event, ctx) => {
		if (toldAtEnd || event.outcome !== "completed" || ctx.mode === "print" || ctx.mode === "json") return undefined;
		const text = await ask("Stop");
		if (!text) return undefined;
		showRefusals(ctx, text);
		toldAtEnd = true;
		return { entries: [...event.entries, noteOf(text)], continue: true };
	});
};

function noteOf(text) {
	return { type: "custom_message", customType: "tego", content: text, display: false };
}
