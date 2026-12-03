package quicfp

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pagpeter/quic-go/http3"
	"github.com/pagpeter/trackme/pkg/fieldblock"
	"github.com/pagpeter/trackme/pkg/types"
)

// isGrease reports whether id is a reserved HTTP/3 stream, frame or setting
// type, RFC 9114 7.2.8 and 6.2.3.
func isGrease(id uint64) bool { return id >= 0x21 && (id-0x21)%0x1f == 0 }

var streamNames = map[uint64]string{
	0x00: "control",
	0x01: "push",
	0x02: "qpack_encoder",
	0x03: "qpack_decoder",
	0x54: "webtransport",
}

var h3FrameNames = map[uint64]string{
	0x00:    "DATA",
	0x01:    "HEADERS",
	0x02:    "reserved (HTTP/2)",
	0x03:    "CANCEL_PUSH",
	0x04:    "SETTINGS",
	0x05:    "PUSH_PROMISE",
	0x06:    "reserved (HTTP/2)",
	0x07:    "GOAWAY",
	0x08:    "reserved (HTTP/2)",
	0x09:    "reserved (HTTP/2)",
	0x0c:    "ORIGIN",
	0x0d:    "MAX_PUSH_ID",
	0x41:    "WEBTRANSPORT_STREAM",
	0xf0700: "PRIORITY_UPDATE",
	0xf0701: "PRIORITY_UPDATE_PUSH",
}

func name(names map[uint64]string, id uint64) string {
	if n, ok := names[id]; ok {
		return n
	}
	if isGrease(id) {
		return "GREASE"
	}
	return "unknown"
}

// UniStreams names the unidirectional streams the client opened.
func UniStreams(streams []http3.ReceivedUniStream) []types.Http3UniStream {
	out := make([]types.Http3UniStream, 0, len(streams))
	for _, s := range streams {
		out = append(out, types.Http3UniStream{
			StreamID: uint64(s.StreamID),
			Type:     name(streamNames, uint64(s.Type)),
			ID:       uint64(s.Type),
		})
	}
	return out
}

// ControlStream lists the frames in data, the start of the client's control
// stream. A frame that has not fully arrived is left out.
func ControlStream(data []byte) []types.Http3Frame {
	var frames []types.Http3Frame
	r := &reader{b: data}
	for len(r.b) > 0 {
		typ := r.varint()
		length := r.varint()
		payload := r.bytes(length)
		if !r.ok() {
			break
		}
		f := types.Http3Frame{Type: name(h3FrameNames, typ), ID: typ, Length: length}
		p := &reader{b: payload}
		switch typ {
		case 0xf0700, 0xf0701: // RFC 9218 7.2
			id := p.varint()
			if p.ok() {
				f.PrioritizedElementID = &id
				f.Priority = string(p.b)
			}
		case 0x03, 0x07, 0x0d:
			if v := p.varint(); p.ok() {
				f.Value = &v
			}
		}
		frames = append(frames, f)
	}
	return frames
}

// Settings lists the settings in the SETTINGS frame that opens data, the
// start of the client's control stream, in the order they were sent.
func Settings(data []byte) []types.Http3SettingPair {
	r := &reader{b: data}
	if r.varint() != 0x04 {
		return nil
	}
	p := &reader{b: r.bytes(r.varint())}
	if !r.ok() {
		return nil
	}
	var settings []types.Http3SettingPair
	for len(p.b) > 0 {
		id, value := p.varint(), p.varint()
		if !p.ok() {
			return nil
		}
		settings = append(settings, types.Http3SettingPair{ID: id, Value: value})
	}
	return settings
}

// QPACK describes the encoding of a request's header block, RFC 9204 4.5.
// names are the field names in order, as decoded; they are left out if they
// do not match the field lines.
func QPACK(block []byte, names []string) *types.QPACKDetails {
	r := fieldblock.NewReader(block)
	d := &types.QPACKDetails{}
	d.RequiredInsertCount = r.Int(8)
	sign := r.Peek()&0x80 != 0
	delta := int64(r.Int(7))
	d.Base = int64(d.RequiredInsertCount) + delta
	if sign {
		d.Base = int64(d.RequiredInsertCount) - delta - 1
	}
	for r.Len() > 0 && r.OK() {
		var f types.QPACKField
		switch b := r.Peek(); {
		case b&0x80 != 0: // 1Txxxxxx
			f.Representation, f.Dynamic = "indexed", b&0x40 == 0
			f.Index = ptr(r.Int(6))
		case b&0xc0 == 0x40: // 01NTxxxx
			f.Representation, f.NeverIndexed, f.Dynamic = "name_reference", b&0x20 != 0, b&0x10 == 0
			f.Index = ptr(r.Int(4))
			f.HuffmanValue = r.String(7)
		case b&0xe0 == 0x20: // 001NHxxx
			f.Representation, f.NeverIndexed = "literal", b&0x10 != 0
			f.HuffmanName = r.String(3)
			f.HuffmanValue = r.String(7)
		case b&0xf0 == 0x10: // 0001xxxx
			f.Representation, f.Dynamic = "post_base_indexed", true
			f.Index = ptr(r.Int(4))
		default: // 0000Nxxx
			f.Representation, f.NeverIndexed, f.Dynamic = "post_base_name_reference", b&0x08 != 0, true
			f.Index = ptr(r.Int(3))
			f.HuffmanValue = r.String(7)
		}
		if r.OK() {
			d.Fields = append(d.Fields, f)
		}
	}
	if !r.OK() {
		return nil
	}
	if len(names) == len(d.Fields) {
		for i := range d.Fields {
			d.Fields[i].Name = names[i]
		}
	}
	d.Huffman = r.Huffman()
	return d
}

func greaseOr(id uint64) string {
	if isGrease(id) {
		return "GREASE"
	}
	return strconv.FormatUint(id, 10)
}

// StreamFingerprint is uni stream types|control stream frame types|QPACK
// Huffman use.
func StreamFingerprint(streams []types.Http3UniStream, control []types.Http3Frame, q *types.QPACKDetails) string {
	var s, c []string
	for _, st := range streams {
		s = append(s, greaseOr(st.ID))
	}
	for _, f := range control {
		c = append(c, greaseOr(f.ID))
	}
	huffman := ""
	if q != nil {
		huffman = q.Huffman
	}
	return fmt.Sprintf("%s|%s|%s", strings.Join(s, ","), strings.Join(c, ","), huffman)
}
