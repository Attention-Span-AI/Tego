// SPDX-License-Identifier: AGPL-3.0-only

// Package openai reads OpenAI-style model traffic: the Chat Completions API (POST /v1/chat/completions) and the
// Responses API (POST /v1/responses), whole or streamed. From an answer it reads the token usage, so a limits.tokens or
// limits.cost_usd budget can count it (ADR 0037), and the tool calls the model asks for, each a decision with the
// call's id, the tool's name and the hash of its arguments text, so limits.repeats counts them and an action is tied to
// the call that caused it (ADR 0037, amendment of 2026-12-17). From a request it reads the call ids whose results the
// request reports, which close the windows those calls opened (derive.RequestReader).
//
// Calls and results are read in a pass of their own, with one decoder and holding only the calls found (at most
// MaxToolCalls of at most MaxToolIDLen and MaxToolNameLen bytes). What cannot be read with certainty is not guessed: an
// answer whose calls cannot be read keeps its usage and records one unparsed decision, and a request that cannot be read
// reports nothing, so the attribute stage holds every window of the run as of unknown state. Only function calls and
// custom tool calls are read; a call the agent runs that this parser does not read (local_shell_call, computer_call, a
// deprecated function_call) is an unparsed decision. The WebSocket form of the Responses API is not read here.
//
// It is dispatched to by the declared provider, models[] provider "openai" (or the declared host of such an entry),
// never by sniffing a body (R25): Tego counts what a contract says is an OpenAI-style endpoint. It never changes a
// request: a streamed chat completion carries usage only when the client asked the API for it, and one that ends
// without it is an answer whose spend cannot be read, which ends a run with a token or cost budget exactly as an
// unreadable answer of any provider does (ADR 0037). A stream that was cut, or a Responses stream closed incomplete or
// failed with no usage, is charged the most its request can have cost, where the request says (bound.go).
//
// Two variants read the same answers under another provider name: NewAzure, for an Azure OpenAI resource's prefixed paths
// (/openai/deployments/{deployment}/chat/completions, /openai/v1/...), and NewMistral, for Mistral's chat completions
// (ADR 0037, amendment of 2026-12-21). They differ in provider, version stamp and path table, and in nothing else.
//
// Imports: standard library, internal/runtime/derive (the Message, Facts and Parser contract), pkg/spec/record
// Must not import: other providers
package openai
