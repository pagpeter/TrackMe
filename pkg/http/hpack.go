package http

import (
	"strings"

	"github.com/pagpeter/trackme/pkg/fieldblock"
	"github.com/pagpeter/trackme/pkg/types"
)

// HPACK static table size, RFC 7541 Appendix A. Higher indexes are in the
// dynamic table.
const hpackStaticEntries = 61

// HPACK describes how a request's header block was encoded, RFC 7541 6.
// names are the field names in order, as decoded; they are left out if they
// do not match the fields.
//
// The fingerprint is the Huffman use, then one letter per field: i indexed,
// a added to the dynamic table (incremental indexing), n not indexed, v never
// indexed, with t for each dynamic table size update.
func HPACK(block []byte, names []string) *types.HPACKDetails {
	r := fieldblock.NewReader(block)
	d := &types.HPACKDetails{}
	var codes strings.Builder
	for r.Len() > 0 && r.OK() {
		b := r.Peek()
		if b&0xe0 == 0x20 { // 001xxxxx
			d.TableSizeUpdates = append(d.TableSizeUpdates, r.Int(5))
			codes.WriteByte('t')
			continue
		}
		var f types.HPACKField
		var prefix uint
		switch {
		case b&0x80 != 0: // 1xxxxxxx
			f.Representation, prefix = "indexed", 7
			codes.WriteByte('i')
		case b&0xc0 == 0x40: // 01xxxxxx
			f.Representation, prefix = "incremental_indexing", 6
			codes.WriteByte('a')
		case b&0xf0 == 0x10: // 0001xxxx
			f.Representation, prefix = "never_indexed", 4
			codes.WriteByte('v')
		default: // 0000xxxx
			f.Representation, prefix = "without_indexing", 4
			codes.WriteByte('n')
		}
		index := r.Int(prefix)
		if index > 0 {
			f.Index = &index
			f.Dynamic = index > hpackStaticEntries
		}
		if f.Representation != "indexed" {
			if index == 0 {
				f.HuffmanName = r.String(7)
			}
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
	d.Fingerprint = d.Huffman + "|" + codes.String()
	return d
}
