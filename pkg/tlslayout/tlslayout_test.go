package tlslayout

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/pagpeter/trackme/pkg/types"
)

// clientHello returns a ClientHello handshake message from Go's TLS client.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go tls.Client(client, &tls.Config{ServerName: serverName}).Handshake()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	ch := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, ch); err != nil {
		t.Fatal(err)
	}
	client.Close()
	return ch
}

func TestScanner(t *testing.T) {
	stream := []byte{22, 3, 1, 0, 3, 'a', 'b', 'c', 20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2}
	var s Scanner
	// One byte at a time, so headers and bodies arrive split.
	for i := range stream {
		s.Write(stream[i : i+1])
	}
	b, _ := json.Marshal(s.Records())
	want := `[{"type":"handshake","version":769,"length":3},{"type":"change_cipher_spec","version":771,"length":1},` +
		`{"type":"application_data","version":771,"length":2}]`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}

	var many Scanner
	for range MaxRecords + 5 {
		many.Write([]byte{23, 3, 3, 0, 0})
	}
	if n := len(many.Records()); n != MaxRecords {
		t.Errorf("%d records kept, want %d", n, MaxRecords)
	}
}

func TestSNIRange(t *testing.T) {
	ch := clientHello(t, "tls.example.com")
	start, end, ok := SNIRange(ch)
	if !ok || string(ch[start:end]) != "tls.example.com" {
		t.Fatalf("server name at %d-%d (%v): %q", start, end, ok, ch[start:end])
	}
	for i := range ch {
		SNIRange(ch[:i]) // must not panic when cut short
	}
	if _, _, ok := SNIRange(clientHello(t, "192.0.2.1")); ok {
		t.Error("Go sends no server name for an IP address")
	}
}

func records(lengths ...int) []types.TLSRecord {
	var r []types.TLSRecord
	for _, n := range lengths {
		r = append(r, types.TLSRecord{Type: "handshake", Version: 0x0301, Length: n})
	}
	return append(r, types.TLSRecord{Type: "change_cipher_spec", Version: 0x0303, Length: 1})
}

func segments(lengths ...int) []types.TCPSegment {
	var s []types.TCPSegment
	offset := 0
	for _, n := range lengths {
		s = append(s, types.TCPSegment{Offset: offset, Length: n})
		offset += n
	}
	return s
}

func TestClientHello(t *testing.T) {
	ch := clientHello(t, "tls.example.com")
	n := len(ch)
	start, _, _ := SNIRange(ch)
	// The server name starts at stream offset start+5 in one record.
	inSNI := start + 5 + 3

	tests := []struct {
		name     string
		records  []types.TLSRecord
		segments []types.TCPSegment
		want     string
	}{
		{"one record, one segment", records(n), segments(n + 5 + 6),
			fmt.Sprintf(`{"records":[%d],"segments":[%d],"sni_split_by_record":false,"sni_split_by_segment":false}`, n, n+11)},
		{"segment boundary in the server name", records(n), segments(inSNI, n+5-inSNI),
			fmt.Sprintf(`{"records":[%d],"segments":[%d,%d],"sni_split_by_record":false,"sni_split_by_segment":true}`, n, inSNI, n+5-inSNI)},
		{"record boundary in the server name", records(start+3, n-start-3), segments(n + 10),
			fmt.Sprintf(`{"records":[%d,%d],"segments":[%d],"sni_split_by_record":true,"sni_split_by_segment":false}`, start+3, n-start-3, n+10)},
		{"a segment missing", records(n), segments(100, n+5-100)[1:],
			fmt.Sprintf(`{"records":[%d],"sni_split_by_record":false}`, n)},
		{"no capture", records(n), nil,
			fmt.Sprintf(`{"records":[%d],"sni_split_by_record":false}`, n)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, _ := json.Marshal(ClientHello(tt.records, ch, tt.segments))
			if string(b) != tt.want {
				t.Errorf("got  %s\nwant %s", b, tt.want)
			}
		})
	}

	// A retransmitted segment does not count.
	segs := append(segments(inSNI, n+5-inSNI), types.TCPSegment{Offset: 0, Length: inSNI, Retransmission: true})
	if l := ClientHello(records(n), ch, segs); len(l.Segments) != 2 {
		t.Errorf("segments %v", l.Segments)
	}
	if ClientHello(records(n-1), ch, nil) != nil {
		t.Error("records that end before the ClientHello should give nothing")
	}
	if ClientHello([]types.TLSRecord{{Type: "alert", Length: 2}}, ch, nil) != nil {
		t.Error("a stream that does not start with a handshake record should give nothing")
	}
}

func FuzzSNIRange(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, ch []byte) {
		if start, end, ok := SNIRange(ch); ok && (start > end || end > len(ch)) {
			t.Errorf("range %d-%d in %d bytes", start, end, len(ch))
		}
		ClientHello(records(len(ch)), ch, segments(len(ch)+5))
	})
}

func TestScannerPutsTheClientHelloTogether(t *testing.T) {
	ch := clientHello(t, "tls.example.com")
	var stream []byte
	for _, part := range [][]byte{ch[:3], ch[3:100], ch[100:]} {
		stream = append(stream, 22, 3, 1, byte(len(part)>>8), byte(len(part)))
		stream = append(stream, part...)
	}
	stream = append(stream, 20, 3, 3, 0, 1, 1)
	var s Scanner
	for len(stream) > 0 {
		k := min(7, len(stream))
		s.Write(stream[:k])
		stream = stream[k:]
	}
	if got := s.ClientHello(); string(got) != string(ch) {
		t.Errorf("ClientHello of %d bytes, want %d", len(got), len(ch))
	}

	var cut Scanner
	cut.Write([]byte{22, 3, 1, 0, 4, 1, 0, 0, 9, 23, 3, 3, 0, 0})
	if cut.ClientHello() != nil {
		t.Error("a ClientHello cut short by another record type should give nothing")
	}
}
