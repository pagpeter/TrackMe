package http

import (
	"strings"

	"github.com/pagpeter/trackme/pkg/fieldblock"
)

// HPACKFingerprint describes how a request's header block was encoded, RFC
// 7541 6: the Huffman use (see fieldblock.Reader.Huffman), then one letter
// per field: i indexed, a added to the dynamic table (incremental indexing),
// n not indexed, v never indexed, and t for a dynamic table size update. It
// is empty if the block does not parse.
func HPACKFingerprint(block []byte) string {
	r := fieldblock.NewReader(block)
	var codes strings.Builder
	for r.Len() > 0 && r.OK() {
		b := r.Peek()
		var prefix uint
		switch {
		case b&0x80 != 0: // 1xxxxxxx
			codes.WriteByte('i')
			r.Int(7)
			continue
		case b&0xe0 == 0x20: // 001xxxxx
			codes.WriteByte('t')
			r.Int(5)
			continue
		case b&0xc0 == 0x40: // 01xxxxxx
			codes.WriteByte('a')
			prefix = 6
		case b&0xf0 == 0x10: // 0001xxxx
			codes.WriteByte('v')
			prefix = 4
		default: // 0000xxxx
			codes.WriteByte('n')
			prefix = 4
		}
		if r.Int(prefix) == 0 {
			r.String(7) // literal name
		}
		r.String(7)
	}
	if !r.OK() || codes.Len() == 0 {
		return ""
	}
	return r.Huffman() + "|" + codes.String()
}
