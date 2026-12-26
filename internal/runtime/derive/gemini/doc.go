// SPDX-License-Identifier: AGPL-3.0-only

// Package gemini reads Google Gemini model traffic: generateContent and streamGenerateContent, on the Gemini API
// (/v1beta/models/{model}:generateContent) and on Vertex AI (.../publishers/google/models/{model}:generateContent), whole
// or streamed. From an answer it reads usageMetadata, so a limits.tokens or limits.cost_usd budget can count it (ADR
// 0037, amendment of 2026-12-21).
//
// The mapping: Input is the prompt count minus the cached part, plus the tool-use prompt count; CacheRead is
// cachedContentTokenCount; Output is the candidates count plus the thoughts count, which the API reports apart and
// bills as output. A counter the answer leaves out is zero (the API leaves out a zero), but totalTokenCount must equal
// the four counters' sum: a total above it is spend no counter shows, so the answer is unreadable, never counted short.
// An answer billed under a service tier other than the standard one is marked Modified, which no price table prices.
//
// A stream is read in either framing the API may use, server-sent events or one JSON array, and its usage is the last
// chunk's, read only when no counter fell from one chunk to the next (a cumulative report): a stream whose usage is not
// cumulative is not counted. A function call has an optional id, and no request is read for results, so each call is
// read by its name and args alone, for limits.repeats. An answer with a call that cannot be told (args streamed in
// pieces, a candidate past the first) is counted and records one unparsed decision, never a guessed call.
//
// It is dispatched to by the declared provider, models[] provider "gemini" (or the declared host), never by sniffing a
// body (R25).
//
// Imports: standard library, internal/runtime/derive (the Message, Facts and Parser contract), derive/sse, derive/wirejson,
// pkg/spec/record. Must not import: other providers
package gemini
