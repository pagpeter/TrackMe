package http

import (
	"bytes"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func huff(s string) []byte {
	b := hpack.AppendHuffmanString(nil, s)
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func raw(s string) []byte { return append([]byte{byte(len(s))}, s...) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestHPACKFingerprint(t *testing.T) {
	block := cat(
		[]byte{0x20},                          // table size update to 0
		[]byte{0x82},                          // :method GET, static 2
		[]byte{0x41}, huff("www.example.com"), // :authority, added to the table
		[]byte{0x04}, raw("{}"), // :path, not indexed; Huffman would be longer
		[]byte{0x10}, huff("x-auth"), huff("www.example.com"), // never indexed, literal name
		[]byte{0xbe}, // dynamic index 62
	)
	if got := HPACKFingerprint(block); got != "if_shorter|tianvi" {
		t.Errorf("fingerprint %q", got)
	}
	if got := HPACKFingerprint([]byte{0x41, 0x05, 'a'}); got != "" {
		t.Errorf("a truncated value gave %q", got)
	}
	if got := HPACKFingerprint(nil); got != "" {
		t.Errorf("an empty block gave %q", got)
	}
}

// Go's encoder adds every field it does not find to the dynamic table, uses
// Huffman where it is shorter, and marks sensitive fields never indexed.
func TestHPACKFingerprintOfGoEncoder(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/api/all"},
		{Name: "accept", Value: "*/*"},
		{Name: "authorization", Value: "x", Sensitive: true},
	} {
		enc.WriteField(f)
	}
	if got := HPACKFingerprint(buf.Bytes()); got != "if_shorter|iaav" {
		t.Errorf("fingerprint %q", got)
	}
}

func FuzzHPACKFingerprint(f *testing.F) {
	f.Add(cat([]byte{0x20, 0x82, 0x41}, huff("www.example.com")))
	f.Fuzz(func(t *testing.T, b []byte) { HPACKFingerprint(b) })
}
