// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"errors"
	"fmt"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// responsesWhole reads a non-streamed Responses API response: its id, model and usage (ResponseUsage, optional or
// null in the reference: nil when it states none).
func responsesWhole(body []byte) (id, model string, usage *record.Usage, err error) {
	var b respBody
	if err := unmarshal(body, &b, respShape); err != nil {
		return "", "", nil, fmt.Errorf("%w: response body: %w", ErrSchema, err)
	}
	if b.Usage == nil {
		return b.ID, b.Model, nil, nil
	}
	u, err := b.Usage.record()
	if err != nil {
		return "", "", nil, err
	}
	return b.ID, b.Model, &u, nil
}

// errClosedBare is a stream closed by response.incomplete or response.failed whose response states no usage.
var errClosedBare = errors.New("openai: the answer's closing event states no usage")

// responsesStream reads a streamed Responses API answer: the usage is the one the response object of its closing
// event states, response.completed, response.incomplete or response.failed. Every other event is passed over (their
// response objects carry usage null while the answer is being made). A stream with no closing event states no usage,
// and so does an incomplete or failed one whose usage is null; a second closing event is refused as a repeated usage
// report.
func responsesStream(body []byte, wireSSE bool) (id, model string, usage *record.Usage, err error) {
	closed := false
	err = scanSSE(body, wireSSE, func(f frame) error {
		data, skip, err := payload(f.data)
		if skip || err != nil {
			return err
		}
		var ev respEvent
		if err := unmarshal(data, &ev, eventShape); err != nil {
			return fmt.Errorf("%w: response stream event: %w", ErrSchema, err)
		}
		if ev.Type == "" {
			ev.Type = f.name
		}
		switch ev.Type {
		case EventResponseCompleted, EventResponseIncomplete, EventResponseFailed:
		default:
			return nil
		}
		if closed {
			return fmt.Errorf("%w: response stream repeated its closing event with %s", ErrSchema, ev.Type)
		}
		closed = true
		if len(ev.Response) == 0 {
			return fmt.Errorf("%w: %s without a response", ErrSchema, ev.Type)
		}
		var b respBody
		if err := unmarshal(ev.Response, &b, respShape); err != nil {
			return fmt.Errorf("%w: %s response: %w", ErrSchema, ev.Type, err)
		}
		id, model = b.ID, b.Model
		if b.Usage == nil {
			if ev.Type == EventResponseCompleted {
				return fmt.Errorf("%w: %s response states no usage", ErrSchema, ev.Type)
			}
			return nil
		}
		u, err := b.Usage.record()
		if err != nil {
			return err
		}
		usage = &u
		return nil
	})
	if err != nil {
		return "", "", nil, err
	}
	if closed && usage == nil {
		return id, model, nil, errClosedBare
	}
	return id, model, usage, nil
}
