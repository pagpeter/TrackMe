package quicfp

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pagpeter/quic-go"
	"github.com/pagpeter/quic-go/http3"
	"github.com/pagpeter/quic-go/quicvarint"
	"github.com/pagpeter/trackme/pkg/types"
	"golang.org/x/net/http2/hpack"
)

func v(vals ...uint64) []byte {
	var b []byte
	for _, x := range vals {
		b = quicvarint.Append(b, x)
	}
	return b
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func asJSON(t *testing.T, x any) string {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseFrames(t *testing.T) {
	cid := make([]byte, 8)
	token := make([]byte, 16)
	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{
			"CRYPTO split around PING and PADDING",
			cat(make([]byte, 3), v(0x06, 500, 4), []byte("abcd"), v(0x01), make([]byte, 5), v(0x06, 0, 2), []byte("ef")),
			`[{"type":"PADDING","length":3},{"type":"CRYPTO","offset":500,"length":4},{"type":"PING"},` +
				`{"type":"PADDING","length":5},{"type":"CRYPTO","offset":0,"length":2}]`,
		},
		{
			"ACK with ECN counts and a gap",
			v(0x03, 9, 25, 1, 2, 1, 3, 10, 0, 1),
			`[{"type":"ACK_ECN","largest_acked":9,"ack_delay":25,"ack_ranges":2,"ecn_counts":[10,0,1]}]`,
		},
		{
			"STREAM without length runs to the end",
			cat(v(0x0b, 2, 3), []byte("xyz"), v(0x08, 6), []byte("rest")),
			`[{"type":"STREAM","stream_id":2,"offset":0,"length":3,"fin":true},{"type":"STREAM","stream_id":6,"offset":0,"length":4}]`,
		},
		{
			"NEW_CONNECTION_ID and flow control",
			cat(v(0x18, 1, 0), []byte{8}, cid, token, v(0x10, 1<<20, 0x11, 4, 1000, 0x13, 100)),
			`[{"type":"NEW_CONNECTION_ID","sequence":1,"retire_prior_to":0,"connection_id_length":8},` +
				`{"type":"MAX_DATA","maximum":1048576},{"type":"MAX_STREAM_DATA","stream_id":4,"maximum":1000},` +
				`{"type":"MAX_STREAMS_UNI","maximum":100}]`,
		},
		{
			"truncated CRYPTO",
			cat(v(0x01, 0x06, 0, 100), []byte("short")),
			`[{"type":"PING"},{"type":"CRYPTO","length":9}]`,
		},
		{
			"unknown frame type",
			cat(v(0x01, 0x4242), []byte{1, 2}),
			`[{"type":"PING"},{"type":"unknown (0x4242)","length":6}]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := asJSON(t, ParseFrames(tt.payload)); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestPackets(t *testing.T) {
	crypto := cat(v(0x06, 0, 3), []byte("abc"))
	recorded := []quic.ReceivedPacketInfo{
		{Type: "Initial", Version: quic.Version1, DestConnIDLen: 8, PacketNumber: 1, PacketNumberLen: 1,
			Size: 1250, DatagramSize: 1250, Payload: cat(v(0x01), crypto, make([]byte, 20))},
		{Type: "Initial", Version: quic.Version1, DestConnIDLen: 8, PacketNumber: 2, PacketNumberLen: 1,
			Size: 1250, DatagramSize: 1250, Time: 1500 * time.Microsecond, Payload: crypto},
		// After the server's first flight: no longer part of the client's.
		{Type: "Initial", Version: quic.Version1, DestConnIDLen: 8, PacketNumber: 3,
			Size: 50, DatagramSize: 1250, Payload: v(0x02, 0, 0, 0, 0)},
		{Type: "Handshake", Version: quic.Version1, DestConnIDLen: 8, PacketNumber: 0,
			Size: 100, DatagramSize: 1250, DatagramIndex: 1, Payload: crypto},
		{Type: "1-RTT", FirstByte: 0x40 | 0x20 | 0x04, DestConnIDLen: 8, PacketNumber: 0,
			Size: 40, DatagramSize: 40, ECN: "ECT(0)", Payload: v(0x01)},
	}
	d := Packets(recorded)
	if want := "v1|8,0|1|1250|CRYPTO,PADDING,PING|separate"; d.Fingerprint != want {
		t.Errorf("fingerprint %q, want %q", d.Fingerprint, want)
	}
	if d.Initial.Packets != 2 {
		t.Errorf("first flight has %d Initial packets, want 2", d.Initial.Packets)
	}
	if got := d.Packets[1].TimeMs; got != 1.5 {
		t.Errorf("time %v ms, want 1.5", got)
	}
	last := d.Packets[4]
	if last.SpinBit == nil || !*last.SpinBit || last.KeyPhase == nil || *last.KeyPhase != 1 {
		t.Errorf("1-RTT header bits: spin %v, key phase %v", last.SpinBit, last.KeyPhase)
	}
	if d.Packets[0].SpinBit != nil {
		t.Error("long header packets have no spin bit")
	}
	if d.Packets[3].CoalescedIndex != 1 {
		t.Errorf("coalesced index %d, want 1", d.Packets[3].CoalescedIndex)
	}
	// One counter across the packet number spaces.
	recorded[3].PacketNumber, recorded[4].PacketNumber = 4, 5
	if got := Packets(recorded).PacketNumberSpaces; got != "shared" {
		t.Errorf("packet number spaces %q, want shared", got)
	}
	if got := Packets(recorded[:2]).PacketNumberSpaces; got != "" {
		t.Errorf("packet number spaces %q before any Handshake packet", got)
	}
	if Packets(nil) != nil {
		t.Error("no packets should give no details")
	}
}

func TestControlStream(t *testing.T) {
	data := cat(
		v(0x04, 4, 0x01, 0, 0x07, 0),    // SETTINGS
		v(0x21+0x1f*7, 2), []byte{0, 0}, // GREASE
		v(0xf0700, 7, 0), []byte("u=0, i"), // PRIORITY_UPDATE for stream 0
		v(0x07, 20), []byte("partial"), // not all here yet
	)
	want := `[{"type":"SETTINGS","id":4,"length":4},{"type":"GREASE","id":250,"length":2},` +
		`{"type":"PRIORITY_UPDATE","id":984832,"length":7,"prioritized_element_id":0,"priority":"u=0, i"}]`
	if got := asJSON(t, ControlStream(data)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSettings(t *testing.T) {
	data := cat(v(0x04, 5, 0x06, 1000, 0x21, 1), v(0x21, 0))
	want := `[{"id":6,"name":"","value":1000},{"id":33,"name":"","value":1}]`
	if got := asJSON(t, Settings(data)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if Settings(v(0x21, 0)) != nil {
		t.Error("the control stream must start with SETTINGS")
	}
	if Settings(v(0x04, 3, 0x06)) != nil {
		t.Error("a SETTINGS frame that has not fully arrived should give nothing")
	}
}

func TestUniStreams(t *testing.T) {
	got := UniStreams([]http3.ReceivedUniStream{{StreamID: 2, Type: 0}, {StreamID: 6, Type: 2}, {StreamID: 10, Type: 0x21 + 0x1f}})
	want := `[{"stream_id":2,"type":"control","id":0},{"stream_id":6,"type":"qpack_encoder","id":2},{"stream_id":10,"type":"GREASE","id":64}]`
	if s := asJSON(t, got); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
	fp := StreamFingerprint(got, []types.Http3Frame{{ID: 4}, {ID: 0x21}}, &types.QPACKDetails{Huffman: "all"})
	if fp != "0,2,GREASE|4,GREASE|all" {
		t.Errorf("stream fingerprint %q", fp)
	}
}

func raw(s string) []byte { return append([]byte{byte(len(s))}, s...) }

func huff(s string) []byte {
	b := hpack.AppendHuffmanString(nil, s)
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func TestQPACK(t *testing.T) {
	// "{}" is longer Huffman-coded, "www.example.com" and "x-auth" shorter.
	indexed := []byte{0xc0 | 17}                                // :method GET, static 17
	authority := cat([]byte{0x50 | 0}, huff("www.example.com")) // static name 0
	braces := cat([]byte{0x50 | 0}, raw("{}"))
	literal := cat([]byte{0x20 | 0x10 | 0x08 | 5}, hpack.AppendHuffmanString(nil, "x-auth"), huff("www.example.com"))
	names := []string{":method", ":authority", ":authority", "x-auth"}

	tests := []struct {
		name    string
		block   []byte
		huffman string
	}{
		{"shortest each time", cat([]byte{0, 0}, indexed, authority, braces, literal), "if_shorter"},
		{"Huffman throughout", cat([]byte{0, 0}, indexed, authority, cat([]byte{0x50}, huff("{}")), literal), "all"},
		{"never Huffman", cat([]byte{0, 0}, indexed, cat([]byte{0x50}, raw("www.example.com")), braces, cat([]byte{0x20 | 3}, []byte("x-a"), raw("b"))), "none"},
		{"inconsistent", cat([]byte{0, 0}, indexed, cat([]byte{0x50}, raw("www.example.com")), cat([]byte{0x50}, huff("{}")), literal), "mixed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := QPACK(tt.block, names)
			if d == nil {
				t.Fatal("not parsed")
			}
			if d.Huffman != tt.huffman {
				t.Errorf("huffman %q, want %q", d.Huffman, tt.huffman)
			}
			if len(d.Fields) != 4 || d.Fields[0].Name != ":method" || d.Fields[3].Name != "x-auth" {
				t.Errorf("fields %s", asJSON(t, d.Fields))
			}
		})
	}

	d := QPACK(cat([]byte{0, 0}, indexed, authority, braces, literal), names)
	want := `[{"name":":method","representation":"indexed","index":17},` +
		`{"name":":authority","representation":"name_reference","index":0,"huffman_value":true},` +
		`{"name":":authority","representation":"name_reference","index":0},` +
		`{"name":"x-auth","representation":"literal","never_indexed":true,"huffman_name":true,"huffman_value":true}]`
	if got := asJSON(t, d.Fields); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	if QPACK(cat([]byte{0, 0}, []byte{0x50, 0x05, 'a'}), nil) != nil {
		t.Error("a truncated value should not parse")
	}
	if d := QPACK(cat([]byte{0, 0}, indexed), []string{"a", "b"}); d.Fields[0].Name != "" {
		t.Error("names that don't match the field lines should be left out")
	}
}

func FuzzParsers(f *testing.F) {
	f.Add(cat(v(0x06, 0, 3), []byte("abc"), make([]byte, 4)))
	f.Add(v(0x03, 9, 25, 1, 2, 1, 3, 10, 0, 1))
	f.Add(cat([]byte{0, 0, 0xd1, 0x50}, huff("www.example.com")))
	f.Add(cat(v(0x04, 4, 0x01, 0, 0x07, 0), v(0xf0700, 7, 0), []byte("u=0, i")))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseFrames(b)
		ControlStream(b)
		Settings(b)
		QPACK(b, nil)
	})
}
