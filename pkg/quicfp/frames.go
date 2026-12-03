// Package quicfp describes what a client sent over QUIC and HTTP/3: its first
// packets, its unidirectional streams, its control stream and how it encoded
// the request headers.
package quicfp

import (
	"fmt"

	"github.com/pagpeter/quic-go/quicvarint"
	"github.com/pagpeter/trackme/pkg/types"
)

// reader reads from b until the data runs out, after which every read
// returns zero and ok reports false.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) ok() bool { return !r.bad }

func (r *reader) varint() uint64 {
	if r.bad {
		return 0
	}
	v, n, err := quicvarint.Parse(r.b)
	if err != nil {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) bytes(n uint64) []byte {
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}

func ptr(v uint64) *uint64 { return &v }

// Frame types from RFC 9000 19, RFC 9221 (DATAGRAM) and the drafts for
// reliable stream resets and ACK frequency.
var frameNames = map[uint64]string{
	0x00: "PADDING",
	0x01: "PING",
	0x02: "ACK",
	0x03: "ACK_ECN",
	0x04: "RESET_STREAM",
	0x05: "STOP_SENDING",
	0x06: "CRYPTO",
	0x07: "NEW_TOKEN",
	0x10: "MAX_DATA",
	0x11: "MAX_STREAM_DATA",
	0x12: "MAX_STREAMS_BIDI",
	0x13: "MAX_STREAMS_UNI",
	0x14: "DATA_BLOCKED",
	0x15: "STREAM_DATA_BLOCKED",
	0x16: "STREAMS_BLOCKED_BIDI",
	0x17: "STREAMS_BLOCKED_UNI",
	0x18: "NEW_CONNECTION_ID",
	0x19: "RETIRE_CONNECTION_ID",
	0x1a: "PATH_CHALLENGE",
	0x1b: "PATH_RESPONSE",
	0x1c: "CONNECTION_CLOSE",
	0x1d: "CONNECTION_CLOSE_APP",
	0x1e: "HANDSHAKE_DONE",
	0x1f: "IMMEDIATE_ACK",
	0x24: "RESET_STREAM_AT",
	0x30: "DATAGRAM",
	0x31: "DATAGRAM",
	0xaf: "ACK_FREQUENCY",
}

// ParseFrames lists the frames in a decrypted packet payload. It stops at the
// first frame it cannot read and adds it with its type and the length of the
// rest of the payload.
func ParseFrames(payload []byte) []types.QUICFrame {
	var frames []types.QUICFrame
	r := &reader{b: payload}
	for len(r.b) > 0 {
		if r.b[0] == 0x00 {
			n := 1
			for n < len(r.b) && r.b[n] == 0x00 {
				n++
			}
			r.b = r.b[n:]
			frames = append(frames, types.QUICFrame{Type: "PADDING", Length: n})
			continue
		}
		start := r.b
		typ := r.varint()
		f, ok := parseFrame(typ, r)
		if !ok || !r.ok() {
			name := frameNames[typ]
			if typ >= 0x08 && typ <= 0x0f {
				name = "STREAM"
			}
			if name == "" {
				name = fmt.Sprintf("unknown (0x%x)", typ)
			}
			return append(frames, types.QUICFrame{Type: name, Length: len(start)})
		}
		frames = append(frames, f)
	}
	return frames
}

func parseFrame(typ uint64, r *reader) (types.QUICFrame, bool) {
	f := types.QUICFrame{Type: frameNames[typ]}
	switch {
	case typ == 0x01, typ == 0x1e, typ == 0x1f: // PING, HANDSHAKE_DONE, IMMEDIATE_ACK
	case typ == 0x02 || typ == 0x03: // ACK
		f.LargestAcked = ptr(r.varint())
		f.AckDelay = ptr(r.varint())
		ranges := r.varint()
		r.varint() // first ACK range
		for i := uint64(0); i < ranges && r.ok(); i++ {
			r.varint() // gap
			r.varint() // ACK range length
		}
		f.AckRanges = int(min(ranges, 1<<20)) + 1
		if typ == 0x03 {
			f.ECNCounts = []uint64{r.varint(), r.varint(), r.varint()}
		}
	case typ == 0x04 || typ == 0x24: // RESET_STREAM, RESET_STREAM_AT
		f.StreamID = ptr(r.varint())
		f.ErrorCode = ptr(r.varint())
		r.varint() // final size
		if typ == 0x24 {
			r.varint() // reliable size
		}
	case typ == 0x05: // STOP_SENDING
		f.StreamID = ptr(r.varint())
		f.ErrorCode = ptr(r.varint())
	case typ == 0x06: // CRYPTO
		f.Offset = ptr(r.varint())
		n := r.varint()
		r.bytes(n)
		f.Length = int(n)
	case typ == 0x07: // NEW_TOKEN
		n := r.varint()
		r.bytes(n)
		f.Length = int(n)
	case typ >= 0x08 && typ <= 0x0f: // STREAM
		f.Type = "STREAM"
		f.StreamID = ptr(r.varint())
		f.Offset = ptr(0)
		if typ&0x04 != 0 {
			f.Offset = ptr(r.varint())
		}
		n := uint64(len(r.b))
		if typ&0x02 != 0 {
			n = r.varint()
		}
		r.bytes(n)
		f.Length = int(n)
		f.Fin = typ&0x01 != 0
	case typ == 0x10, typ >= 0x12 && typ <= 0x14, typ == 0x16, typ == 0x17: // MAX_DATA, MAX_STREAMS, *_BLOCKED
		f.Maximum = ptr(r.varint())
	case typ == 0x11 || typ == 0x15: // MAX_STREAM_DATA, STREAM_DATA_BLOCKED
		f.StreamID = ptr(r.varint())
		f.Maximum = ptr(r.varint())
	case typ == 0x18: // NEW_CONNECTION_ID
		f.Sequence = ptr(r.varint())
		f.RetirePriorTo = ptr(r.varint())
		n := r.byte()
		r.bytes(uint64(n))
		r.bytes(16) // stateless reset token
		f.ConnectionIDLength = int(n)
	case typ == 0x19: // RETIRE_CONNECTION_ID
		f.Sequence = ptr(r.varint())
	case typ == 0x1a || typ == 0x1b: // PATH_CHALLENGE, PATH_RESPONSE
		r.bytes(8)
	case typ == 0x1c || typ == 0x1d: // CONNECTION_CLOSE
		f.ErrorCode = ptr(r.varint())
		if typ == 0x1c {
			r.varint() // frame type
		}
		n := r.varint()
		r.bytes(n)
		f.Length = int(n)
	case typ == 0x30 || typ == 0x31: // DATAGRAM
		n := uint64(len(r.b))
		if typ == 0x31 {
			n = r.varint()
		}
		r.bytes(n)
		f.Length = int(n)
	case typ == 0xaf: // ACK_FREQUENCY
		f.Sequence = ptr(r.varint())
		r.varint() // ack-eliciting threshold
		r.varint() // requested max ack delay
		r.varint() // reordering threshold
	default:
		return f, false
	}
	return f, true
}
