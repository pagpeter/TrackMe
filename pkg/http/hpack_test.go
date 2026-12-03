package http

import (
	"bytes"
	"encoding/json"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func huff(s string) []byte {
	b := hpack.AppendHuffmanString(nil, s)
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func raw(s string) []byte { return append([]byte{byte(len(s))}, s...) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestHPACK(t *testing.T) {
	block := cat(
		[]byte{0x20},                          // table size update to 0
		[]byte{0x82},                          // :method GET, static 2
		[]byte{0x41}, huff("www.example.com"), // :authority, added to the table
		[]byte{0x04}, raw("{}"), // :path, not indexed; Huffman would be longer
		[]byte{0x10}, huff("x-auth"), huff("www.example.com"), // never indexed, literal name
		[]byte{0xbe}, // dynamic index 62
	)
	names := []string{":method", ":authority", ":path", "x-auth", ":authority"}
	d := HPACK(block, names)
	if d == nil {
		t.Fatal("not parsed")
	}
	if d.Fingerprint != "if_shorter|tianvi" {
		t.Errorf("fingerprint %q", d.Fingerprint)
	}
	b, _ := json.Marshal(d)
	want := `{"table_size_updates":[0],"fields":[` +
		`{"name":":method","representation":"indexed","index":2},` +
		`{"name":":authority","representation":"incremental_indexing","index":1,"huffman_value":true},` +
		`{"name":":path","representation":"without_indexing","index":4},` +
		`{"name":"x-auth","representation":"never_indexed","huffman_name":true,"huffman_value":true},` +
		`{"name":":authority","representation":"indexed","index":62,"dynamic":true}],` +
		`"huffman":"if_shorter","fingerprint":"if_shorter|tianvi"}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}

	if d := HPACK(block, names[:2]); d.Fields[0].Name != "" {
		t.Error("names that don't match the fields should be left out")
	}
	if HPACK([]byte{0x41, 0x05, 'a'}, nil) != nil {
		t.Error("a truncated value should not parse")
	}
}

// Go's encoder adds every field it does not find to the dynamic table and
// uses Huffman where it is shorter.
func TestHPACKOfGoEncoder(t *testing.T) {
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
	if d := HPACK(buf.Bytes(), nil); d == nil || d.Fingerprint != "if_shorter|iaav" {
		t.Errorf("HPACK %+v", d)
	}
}

func FuzzHPACK(f *testing.F) {
	f.Add(cat([]byte{0x20, 0x82, 0x41}, huff("www.example.com")))
	f.Fuzz(func(t *testing.T, b []byte) { HPACK(b, nil) })
}
