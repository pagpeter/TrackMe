// Package tlslayout describes how a client cut its ClientHello into TLS
// records and TCP segments.
//
// Browsers write the ClientHello as one record in one write, so it arrives in
// as few segments as the MSS allows. Tools that evade censorship split it
// into several records, send tiny first segments, or split the server name
// across records or segments.
package tlslayout

import (
	"encoding/binary"
	"slices"
	"strconv"
	"sync"

	"github.com/pagpeter/trackme/pkg/types"
)

// MaxRecords is how many of a connection's first records are kept.
const MaxRecords = 32

// maxHandshake is the largest ClientHello put back together, as in
// crypto/tls.
const maxHandshake = 65536

var recordTypes = map[byte]string{
	20: "change_cipher_spec",
	21: "alert",
	22: "handshake",
	23: "application_data",
}

// Scanner reads the headers of the TLS records in a byte stream, and puts the
// first handshake message, the ClientHello, back together from the records
// it came in.
type Scanner struct {
	mu        sync.Mutex
	header    [5]byte
	n         int // header bytes read
	skip      int // record body bytes still to come
	skipType  byte
	records   []types.TLSRecord
	hello     []byte
	helloDone bool
}

// Write passes on the next bytes of the stream.
func (s *Scanner) Write(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(b) > 0 && (len(s.records) < MaxRecords || !s.helloDone) {
		if s.skip > 0 {
			k := min(s.skip, len(b))
			s.collectHello(b[:k])
			s.skip -= k
			b = b[k:]
			continue
		}
		k := copy(s.header[s.n:], b)
		s.n += k
		b = b[k:]
		if s.n < len(s.header) {
			return
		}
		typ, ok := recordTypes[s.header[0]]
		if !ok {
			typ = strconv.Itoa(int(s.header[0]))
		}
		length := int(binary.BigEndian.Uint16(s.header[3:]))
		if len(s.records) < MaxRecords {
			s.records = append(s.records, types.TLSRecord{
				Type:    typ,
				Version: binary.BigEndian.Uint16(s.header[1:]),
				Length:  length,
			})
		}
		if s.header[0] != 22 && !s.helloDone {
			s.hello, s.helloDone = nil, true
		}
		s.n, s.skip, s.skipType = 0, length, s.header[0]
	}
}

// collectHello adds body bytes of a handshake record to the ClientHello until
// it is complete.
func (s *Scanner) collectHello(b []byte) {
	if s.helloDone || s.skipType != 22 {
		return
	}
	s.hello = append(s.hello, b...)
	if len(s.hello) < 4 {
		return
	}
	n := 4 + (int(s.hello[1])<<16 | int(s.hello[2])<<8 | int(s.hello[3]))
	switch {
	case n > maxHandshake:
		s.hello, s.helloDone = nil, true
	case len(s.hello) >= n:
		s.hello, s.helloDone = s.hello[:n], true
	}
}

// ClientHello returns the first handshake message once all of it has
// arrived, or nil.
func (s *Scanner) ClientHello() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.helloDone || len(s.hello) == 0 || s.hello[0] != 1 {
		return nil
	}
	return slices.Clone(s.hello)
}

// Records returns the headers of the records so far.
func (s *Scanner) Records() []types.TLSRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.records)
}

// SNIRange returns where the first server name starts and ends in a
// ClientHello handshake message, RFC 8446 4.1.2 and RFC 6066 3.
func SNIRange(ch []byte) (start, end int, ok bool) {
	u16 := func(p int) int { return int(binary.BigEndian.Uint16(ch[p:])) }
	p := 4 + 2 + 32 // handshake header, legacy_version, random
	if len(ch) < p+1 {
		return
	}
	p += 1 + int(ch[p]) // legacy_session_id
	if len(ch) < p+2 {
		return
	}
	p += 2 + u16(p) // cipher_suites
	if len(ch) < p+1 {
		return
	}
	p += 1 + int(ch[p]) // legacy_compression_methods
	if len(ch) < p+2 {
		return
	}
	extEnd := p + 2 + u16(p)
	if extEnd > len(ch) {
		return
	}
	for p += 2; p+4 <= extEnd; {
		typ, length := u16(p), u16(p+2)
		p += 4
		if p+length > extEnd {
			return
		}
		if typ == 0 {
			// server_name_list length, name_type host_name, name length
			if length < 5 || ch[p+2] != 0 || 5+u16(p+3) > length {
				return
			}
			return p + 5, p + 5 + u16(p+3), true
		}
		p += length
	}
	return
}

// ClientHello describes how the ClientHello ch, a handshake message, was cut
// into the first of records and, if they cover it, segments. It returns nil
// if the records do not start with the whole ClientHello.
func ClientHello(records []types.TLSRecord, ch []byte, segments []types.TCPSegment) *types.ClientHelloLayout {
	l := &types.ClientHelloLayout{}
	left := len(ch)
	for _, r := range records {
		if r.Type != "handshake" || left <= 0 {
			break
		}
		l.Records = append(l.Records, r.Length)
		left -= r.Length
	}
	if len(l.Records) == 0 || left > 0 {
		return nil
	}

	// Stream offset of byte i of the handshake message: each record before
	// it, and its own, adds a 5-byte header.
	streamOffset := func(i int) int {
		for k, n := range l.Records {
			if i < n || k == len(l.Records)-1 {
				return i + 5*(k+1)
			}
			i -= n
		}
		return 0
	}
	start, end, hasSNI := SNIRange(ch)
	if hasSNI {
		pos := 0
		for _, n := range l.Records[:len(l.Records)-1] {
			pos += n
			if pos > start && pos < end {
				l.SNISplitByRecord = true
			}
		}
	}

	// The segments that carry the records, if none is missing.
	streamEnd := streamOffset(len(ch)-1) + 1
	var sorted []types.TCPSegment
	for _, s := range segments {
		if !s.Retransmission {
			sorted = append(sorted, s)
		}
	}
	slices.SortFunc(sorted, func(a, b types.TCPSegment) int { return a.Offset - b.Offset })
	covered := 0
	var boundaries []int
	for _, s := range sorted {
		if covered >= streamEnd {
			break
		}
		if s.Offset != covered {
			return l
		}
		l.Segments = append(l.Segments, s.Length)
		covered += s.Length
		boundaries = append(boundaries, covered)
	}
	if covered < streamEnd {
		l.Segments = nil
		return l
	}
	split := false
	if hasSNI {
		first, last := streamOffset(start), streamOffset(end-1)+1
		for _, b := range boundaries {
			split = split || (b > first && b < last)
		}
	}
	l.SNISplitBySegment = &split
	return l
}
