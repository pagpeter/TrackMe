package fieldblock

import (
	"testing"

	"golang.org/x/net/http2/hpack"
)

// RFC 7541 C.1.
func TestInt(t *testing.T) {
	for _, tt := range []struct {
		b    []byte
		n    uint
		want uint64
	}{
		{[]byte{0x0a}, 5, 10},
		{[]byte{0x1f, 0x9a, 0x0a}, 5, 1337},
		{[]byte{0x2a}, 8, 42},
	} {
		r := NewReader(tt.b)
		if got := r.Int(tt.n); got != tt.want || !r.OK() || r.Len() != 0 {
			t.Errorf("% x: %d, ok %v, %d left; want %d", tt.b, got, r.OK(), r.Len(), tt.want)
		}
	}
	r := NewReader([]byte{0x1f, 0x9a})
	if r.Int(5); r.OK() {
		t.Error("an unfinished integer should not read")
	}
}

func TestHuffman(t *testing.T) {
	huff := func(s string) []byte {
		b := hpack.AppendHuffmanString(nil, s)
		return append([]byte{0x80 | byte(len(b))}, b...)
	}
	raw := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	// Huffman coding makes "www.example.com" shorter and "{}" longer, and
	// leaves "*/*" as long.
	for _, tt := range []struct {
		name    string
		strings [][]byte
		want    string
	}{
		{"Huffman where shorter", [][]byte{huff("www.example.com"), raw("{}"), raw("*/*")}, "if_shorter"},
		{"Huffman where as long", [][]byte{huff("www.example.com"), huff("*/*")}, "all"},
		{"raw where Huffman is shorter", [][]byte{raw("www.example.com"), raw("{}")}, "none"},
		{"both ways", [][]byte{raw("www.example.com"), huff("www.example.com")}, "mixed"},
		{"every string shorter", [][]byte{huff("www.example.com")}, "undetermined"},
		{"no strings", nil, "undetermined"},
	} {
		var block []byte
		for _, s := range tt.strings {
			block = append(block, s...)
		}
		r := NewReader(block)
		for r.Len() > 0 && r.OK() {
			r.String(7)
		}
		if got := r.Huffman(); !r.OK() || got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
