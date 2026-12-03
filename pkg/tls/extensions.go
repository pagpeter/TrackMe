package tls

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/pagpeter/trackme/pkg/types"
	"golang.org/x/crypto/cryptobyte"
)

type nameOnly struct {
	Name string `json:"name"`
}

// parseNewerExtension decodes extensions that parseRawExtensions otherwise
// shows as raw data. It reports false for unknown types and malformed data,
// leaving the raw fallback to the caller.
func parseNewerExtension(typ, data string) (interface{}, bool) {
	id, err := strconv.ParseUint(typ, 16, 16)
	if err != nil {
		return nil, false
	}
	raw, err := hex.DecodeString(data)
	if err != nil {
		return nil, false
	}
	name := types.GetExtensionNameByID(uint16(id))
	s := cryptobyte.String(raw)

	switch id {
	case 22, 42, 49: // encrypt_then_mac, early_data, post_handshake_auth: empty in a ClientHello
		if !s.Empty() {
			return nil, false
		}
		return nameOnly{name}, true

	case 28: // record_size_limit, RFC 8449
		var limit uint16
		if !s.ReadUint16(&limit) || !s.Empty() {
			return nil, false
		}
		return struct {
			Name            string `json:"name"`
			RecordSizeLimit int    `json:"record_size_limit"`
		}{name, int(limit)}, true

	case 41: // pre_shared_key, RFC 8446 4.2.11
		return parsePreSharedKey(name, s)

	case 44: // cookie, RFC 8446 4.2.2
		var cookie cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&cookie) || !s.Empty() {
			return nil, false
		}
		return struct {
			Name         string `json:"name"`
			CookieLength int    `json:"cookie_length"`
		}{name, len(cookie)}, true

	case 47: // certificate_authorities, RFC 8446 4.2.4
		return parseCertificateAuthorities(name, s)

	case 57, 0xffa5: // quic_transport_parameters, RFC 9000 18 (0xffa5: drafts)
		return parseQUICTransportParameters(name, s)

	case 58: // ticket_request, RFC 9149
		var newSessions, resumptions uint8
		if !s.ReadUint8(&newSessions) || !s.ReadUint8(&resumptions) || !s.Empty() {
			return nil, false
		}
		return struct {
			Name            string `json:"name"`
			NewSessionCount int    `json:"new_session_count"`
			ResumptionCount int    `json:"resumption_count"`
		}{name, int(newSessions), int(resumptions)}, true

	case 0xfe0d: // encrypted_client_hello
		return parseECH(name, s)

	case 0xca34: // trust_anchors, draft-ietf-tls-trust-anchor-ids
		return parseTrustAnchors(name, s)
	}
	return nil, false
}

func parsePreSharedKey(name string, s cryptobyte.String) (interface{}, bool) {
	type identity struct {
		Length              int    `json:"identity_length"`
		ObfuscatedTicketAge uint32 `json:"obfuscated_ticket_age"`
	}
	var identities, binders cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&identities) || !s.ReadUint16LengthPrefixed(&binders) || !s.Empty() {
		return nil, false
	}
	v := struct {
		Name          string     `json:"name"`
		Identities    []identity `json:"identities"`
		BinderLengths []int      `json:"binder_lengths"`
	}{Name: name}
	for !identities.Empty() {
		var label cryptobyte.String
		var age uint32
		if !identities.ReadUint16LengthPrefixed(&label) || !identities.ReadUint32(&age) {
			return nil, false
		}
		v.Identities = append(v.Identities, identity{len(label), age})
	}
	for !binders.Empty() {
		var binder cryptobyte.String
		if !binders.ReadUint8LengthPrefixed(&binder) {
			return nil, false
		}
		v.BinderLengths = append(v.BinderLengths, len(binder))
	}
	return v, true
}

func parseCertificateAuthorities(name string, s cryptobyte.String) (interface{}, bool) {
	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
		return nil, false
	}
	v := struct {
		Name        string   `json:"name"`
		Authorities []string `json:"authorities"`
	}{Name: name}
	for !list.Empty() {
		var der cryptobyte.String
		if !list.ReadUint16LengthPrefixed(&der) {
			return nil, false
		}
		var rdn pkix.RDNSequence
		if rest, err := asn1.Unmarshal(der, &rdn); err != nil || len(rest) > 0 {
			v.Authorities = append(v.Authorities, hex.EncodeToString(der))
			continue
		}
		v.Authorities = append(v.Authorities, rdn.String())
	}
	return v, true
}

// parseTrustAnchors decodes a TrustAnchorIDList. Each ID is a relative OID
// in binary form and is shown as text, e.g. 11129.9.1 under Google's PEN.
func parseTrustAnchors(name string, s cryptobyte.String) (interface{}, bool) {
	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
		return nil, false
	}
	v := struct {
		Name         string   `json:"name"`
		TrustAnchors []string `json:"trust_anchors"`
	}{Name: name}
	for !list.Empty() {
		var id cryptobyte.String
		if !list.ReadUint8LengthPrefixed(&id) {
			return nil, false
		}
		oid, ok := relativeOID(id)
		if !ok {
			return nil, false
		}
		v.TrustAnchors = append(v.TrustAnchors, oid)
	}
	return v, true
}

// relativeOID renders base-128 arcs, where every byte but an arc's last has
// the high bit set.
func relativeOID(b []byte) (string, bool) {
	if len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return "", false
	}
	var arcs []string
	var arc uint64
	for _, c := range b {
		if arc>>57 != 0 {
			return "", false
		}
		arc = arc<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			arcs = append(arcs, strconv.FormatUint(arc, 10))
			arc = 0
		}
	}
	return strings.Join(arcs, "."), true
}

// HPKE identifiers, RFC 9180 7.2 and 7.3.
var (
	hpkeKDFs  = map[uint16]string{1: "HKDF-SHA256", 2: "HKDF-SHA384", 3: "HKDF-SHA512"}
	hpkeAEADs = map[uint16]string{1: "AES-128-GCM", 2: "AES-256-GCM", 3: "ChaCha20Poly1305", 0xffff: "Export-only"}
)

func hpkeName(names map[uint16]string, id uint16) string {
	if n, ok := names[id]; ok {
		return fmt.Sprintf("%s (%d)", n, id)
	}
	return fmt.Sprintf("unknown (%d)", id)
}

// parseECH decodes the ECHClientHello structure. The payload is encrypted to
// an ECH config this server does not publish, so it is only measured; a
// client without a config for us sends a GREASE extension of the same shape.
func parseECH(name string, s cryptobyte.String) (interface{}, bool) {
	var typ uint8
	if !s.ReadUint8(&typ) {
		return nil, false
	}
	switch typ {
	case 1: // inner: only valid inside the encrypted ClientHello
		if !s.Empty() {
			return nil, false
		}
		return struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}{name, "inner (1)"}, true
	case 0:
		var kdf, aead uint16
		var configID uint8
		var enc, payload cryptobyte.String
		if !s.ReadUint16(&kdf) || !s.ReadUint16(&aead) || !s.ReadUint8(&configID) ||
			!s.ReadUint16LengthPrefixed(&enc) || !s.ReadUint16LengthPrefixed(&payload) || !s.Empty() {
			return nil, false
		}
		return struct {
			Name          string `json:"name"`
			Type          string `json:"type"`
			KDF           string `json:"kdf"`
			AEAD          string `json:"aead"`
			ConfigID      int    `json:"config_id"`
			Enc           string `json:"enc"`
			PayloadLength int    `json:"payload_length"`
		}{name, "outer (0)", hpkeName(hpkeKDFs, kdf), hpkeName(hpkeAEADs, aead), int(configID), hex.EncodeToString(enc), len(payload)}, true
	}
	return nil, false
}

// QUIC transport parameters registered in RFC 9000, 9221, 9287 and 9368, and
// draft ones that clients send. A name here wins over the GREASE pattern.
var quicParams = map[uint64]string{
	0x00:   "original_destination_connection_id",
	0x01:   "max_idle_timeout",
	0x02:   "stateless_reset_token",
	0x03:   "max_udp_payload_size",
	0x04:   "initial_max_data",
	0x05:   "initial_max_stream_data_bidi_local",
	0x06:   "initial_max_stream_data_bidi_remote",
	0x07:   "initial_max_stream_data_uni",
	0x08:   "initial_max_streams_bidi",
	0x09:   "initial_max_streams_uni",
	0x0a:   "ack_delay_exponent",
	0x0b:   "max_ack_delay",
	0x0c:   "disable_active_migration",
	0x0d:   "preferred_address",
	0x0e:   "active_connection_id_limit",
	0x0f:   "initial_source_connection_id",
	0x10:   "retry_source_connection_id",
	0x11:   "version_information",
	0x20:   "max_datagram_frame_size",
	0x2ab2: "grease_quic_bit",
	// draft-ietf-quic-ack-frequency: Firefox sends the older ID, which fits
	// the GREASE pattern 31N+27; Chrome, MsQuic and quic-go the newer one.
	0xff02de1a: "min_ack_delay",
	0xff04de1b: "min_ack_delay",
}

// Parameters whose value is a single variable-length integer.
var quicIntParams = map[uint64]bool{
	0x01: true, 0x03: true, 0x04: true, 0x05: true, 0x06: true, 0x07: true,
	0x08: true, 0x09: true, 0x0a: true, 0x0b: true, 0x0e: true, 0x20: true,
	0xff02de1a: true, 0xff04de1b: true,
}

func quicParamName(id uint64) string {
	if n, ok := quicParams[id]; ok {
		return n
	}
	if id >= 27 && (id-27)%31 == 0 { // RFC 9000 18.1
		return "GREASE"
	}
	return "unknown"
}

// readVarint reads a QUIC variable-length integer, RFC 9000 16.
func readVarint(s *cryptobyte.String, out *uint64) bool {
	var first uint8
	if !s.ReadUint8(&first) {
		return false
	}
	var rest []byte
	if !s.ReadBytes(&rest, 1<<(first>>6)-1) {
		return false
	}
	v := uint64(first & 0x3f)
	for _, b := range rest {
		v = v<<8 | uint64(b)
	}
	*out = v
	return true
}

func parseQUICTransportParameters(name string, s cryptobyte.String) (interface{}, bool) {
	type param struct {
		ID    uint64 `json:"id"`
		Name  string `json:"name"`
		Value string `json:"value,omitempty"`
	}
	v := struct {
		Name       string  `json:"name"`
		Parameters []param `json:"parameters"`
	}{Name: name}
	for !s.Empty() {
		var id, length uint64
		var value []byte
		if !readVarint(&s, &id) || !readVarint(&s, &length) ||
			length > uint64(len(s)) || !s.ReadBytes(&value, int(length)) {
			return nil, false
		}
		p := param{ID: id, Name: quicParamName(id), Value: hex.EncodeToString(value)}
		var n uint64
		if vs := cryptobyte.String(value); quicIntParams[id] && readVarint(&vs, &n) && vs.Empty() {
			p.Value = strconv.FormatUint(n, 10)
		}
		v.Parameters = append(v.Parameters, p)
	}
	return v, true
}
