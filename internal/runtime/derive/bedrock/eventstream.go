// SPDX-License-Identifier: AGPL-3.0-only

package bedrock

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// message is one AWS event-stream message: the headers a reader needs and the payload.
type message struct {
	messageType   string // ":message-type": event or exception
	eventType     string // ":event-type"
	exceptionType string // ":exception-type"
	payload       []byte
}

const (
	preludeLen   = 12 // total length, headers length, CRC of those two
	trailerLen   = 4  // CRC of everything before it
	maxMsgLen    = 16 << 20
	maxMessages  = 1 << 20
	headerString = 7 // the header value type of a string
)

// headerValueSize is the byte size of a header value of type t that starts at b[0:], and false for a type this reader
// does not know. The types are AWS's: 0 and 1 booleans, 2 byte, 3 short, 4 integer, 5 long, 6 byte array, 7 string,
// 8 timestamp, 9 UUID.
func headerValueSize(t byte, b []byte) (int, bool) {
	switch t {
	case 0, 1:
		return 0, true
	case 2:
		return 1, true
	case 3:
		return 2, true
	case 4:
		return 4, true
	case 5, 8:
		return 8, true
	case 9:
		return 16, true
	case 6, 7:
		if len(b) < 2 {
			return 0, false
		}
		return 2 + int(binary.BigEndian.Uint16(b)), true
	}
	return 0, false
}

// decodeMessages splits body into the event-stream messages it holds, checking both CRCs of each. A body that ends
// inside a message, a length that does not fit, a CRC that does not match or a header this reader cannot walk is an
// error: the usage may be in the part that cannot be read.
func decodeMessages(body []byte) ([]message, error) {
	var out []message
	for len(body) > 0 {
		if len(out) == maxMessages {
			return nil, fmt.Errorf("event stream holds more than %d messages", maxMessages)
		}
		if len(body) < preludeLen+trailerLen {
			return nil, fmt.Errorf("event stream ends inside a message prelude (%d bytes left)", len(body))
		}
		total := int(binary.BigEndian.Uint32(body[0:4]))
		headers := int(binary.BigEndian.Uint32(body[4:8]))
		if crc32.ChecksumIEEE(body[:8]) != binary.BigEndian.Uint32(body[8:12]) {
			return nil, fmt.Errorf("event stream message prelude CRC does not match")
		}
		if total < preludeLen+trailerLen || total > maxMsgLen || headers > total-preludeLen-trailerLen {
			return nil, fmt.Errorf("event stream message lengths %d and %d do not fit", total, headers)
		}
		if len(body) < total {
			return nil, fmt.Errorf("event stream ends inside a message (%d of %d bytes)", len(body), total)
		}
		msg := body[:total]
		if crc32.ChecksumIEEE(msg[:total-trailerLen]) != binary.BigEndian.Uint32(msg[total-trailerLen:]) {
			return nil, fmt.Errorf("event stream message CRC does not match")
		}
		m, err := readHeaders(msg[preludeLen : preludeLen+headers])
		if err != nil {
			return nil, err
		}
		m.payload = msg[preludeLen+headers : total-trailerLen]
		out = append(out, m)
		body = body[total:]
	}
	return out, nil
}

// readHeaders walks the headers section for the three names a reader needs; a header of another name is skipped by its
// size.
func readHeaders(h []byte) (message, error) {
	var m message
	for len(h) > 0 {
		n := int(h[0])
		if len(h) < 1+n+1 {
			return m, fmt.Errorf("event stream header runs past its section")
		}
		name, t := string(h[1:1+n]), h[1+n]
		h = h[2+n:]
		size, ok := headerValueSize(t, h)
		if !ok || size > len(h) {
			return m, fmt.Errorf("event stream header %q has a value this reader cannot walk", name)
		}
		if t == headerString {
			value := string(h[2:size])
			switch name {
			case ":message-type":
				m.messageType = value
			case ":event-type":
				m.eventType = value
			case ":exception-type":
				m.exceptionType = value
			}
		}
		h = h[size:]
	}
	return m, nil
}
