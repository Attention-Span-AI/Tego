// SPDX-License-Identifier: AGPL-3.0-only

// Package bedrock reads Amazon Bedrock Converse traffic: POST /model/{modelId}/converse and /converse-stream, whole or
// streamed. From an answer it reads the usage object, so a limits.tokens or limits.cost_usd budget can count it (ADR
// 0037, amendment of 2026-12-21), and the tool calls the model asks for, each a decision with the call's toolUseId, the
// tool's name and the hash of its input text.
//
// The mapping follows Bedrock's own statement that inputTokens holds only the tokens not read from or written to the
// cache: Input is inputTokens, CacheRead is cacheReadInputTokens, CacheWrite is cacheWriteInputTokens, and the writes the
// cacheDetails list gives the 1-hour lifetime are CacheWrite1h. A totalTokens above the sum of those four counters is
// spend no counter shows, so that answer is not read; a total at or below the sum is. An answer billed under a service
// tier other than the plain one is marked Modified, which no price table prices.
//
// The answer states no model: the model is the modelId of the request path (an inference profile id or an ARN as written),
// which is what a price table names.
//
// A stream is AWS's binary event stream, read with both CRCs checked; its usage is the metadata event's. An exception in
// the stream, a body that ends inside a message and a stream with no metadata event are answers whose spend cannot be
// read. A call is read only with its id, name and complete input; an answer holding another kind keeps its usage and
// records one unparsed decision. A request is not read for the results it reports, so the attribute stage holds every
// window of the run as of unknown state (R42).
//
// It is dispatched to by the declared provider, models[] provider "bedrock" (or the declared host), never by sniffing a
// body (R25). Other operations (InvokeModel and the rest) are not read.
//
// Imports: standard library, internal/runtime/derive (the Message, Facts and Parser contract), derive/wirejson,
// pkg/spec/record. Must not import: other providers
package bedrock
