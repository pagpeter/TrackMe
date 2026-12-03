// Package fieldblock reads the prefixed integers and string literals that
// HPACK and QPACK header blocks are made of, RFC 7541 5 and RFC 9204 4.1, and
// notes how the encoder chose between Huffman and raw strings.
package fieldblock

import "golang.org/x/net/http2/hpack"

type Reader struct {
	b   []byte
	bad bool
	// String literals by encoding, split by whether Huffman coding makes
	// them shorter.
	huffmanShorter, huffmanNotShorter, rawHuffmanShorter, rawHuffmanNotShorter int
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Len is the number of bytes left.
func (r *Reader) Len() int { return len(r.b) }

// OK reports whether everything so far was read in full.
func (r *Reader) OK() bool { return !r.bad }

func (r *Reader) Peek() byte {
	if len(r.b) == 0 {
		r.bad = true
		return 0
	}
	return r.b[0]
}

func (r *Reader) byte() byte {
	b := r.Peek()
	if !r.bad {
		r.b = r.b[1:]
	}
	return b
}

func (r *Reader) bytes(n uint64) []byte {
	if r.bad || uint64(len(r.b)) < n {
		r.bad = true
		return nil
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

// Int reads an integer with an n-bit prefix, RFC 7541 5.1.
func (r *Reader) Int(n uint) uint64 {
	max := uint64(1)<<n - 1
	v := uint64(r.byte()) & max
	if v < max {
		return v
	}
	for shift := uint(0); !r.bad; shift += 7 {
		b := r.byte()
		if shift > 56 {
			r.bad = true
			return 0
		}
		v += uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v
		}
	}
	return 0
}

// String reads a string literal whose length has an n-bit prefix and whose
// Huffman flag is the bit above it, and reports whether it was
// Huffman-coded.
func (r *Reader) String(n uint) bool {
	huffman := r.Peek()&(1<<n) != 0
	b := r.bytes(r.Int(n))
	if r.bad {
		return false
	}
	if huffman {
		s, err := hpack.HuffmanDecodeToString(b)
		if err != nil {
			r.bad = true
			return false
		}
		if len(b) < len(s) {
			r.huffmanShorter++
		} else {
			r.huffmanNotShorter++
		}
	} else if hpack.HuffmanEncodeLength(string(b)) < uint64(len(b)) {
		r.rawHuffmanShorter++
	} else {
		r.rawHuffmanNotShorter++
	}
	return huffman
}

// Huffman names the policy the encoder's choices over the strings read fit:
// "all", "none" or "if_shorter" (Huffman only where it is shorter). It is
// "mixed" if they fit none of them, and "undetermined" if they fit more than
// one, as when there were no strings or Huffman coding made each one shorter.
func (r *Reader) Huffman() string {
	var fits []string
	if r.rawHuffmanShorter+r.rawHuffmanNotShorter == 0 {
		fits = append(fits, "all")
	}
	if r.huffmanShorter+r.huffmanNotShorter == 0 {
		fits = append(fits, "none")
	}
	if r.huffmanNotShorter+r.rawHuffmanShorter == 0 {
		fits = append(fits, "if_shorter")
	}
	switch len(fits) {
	case 0:
		return "mixed"
	case 1:
		return fits[0]
	}
	return "undetermined"
}
