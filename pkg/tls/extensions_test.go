package tls

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestParseNewerExtensions(t *testing.T) {
	enc := strings.Repeat("ab", 32)
	ech := "extensionEncryptedClientHello (boringssl) (65037)"
	cases := []struct{ name, typ, data, want string }{
		{"ech outer", "fe0d", "00" + "0001" + "0001" + "2a" + "0020" + enc + "0004" + "deadbeef",
			`{"name":"` + ech + `","type":"outer (0)","kdf":"HKDF-SHA256 (1)","aead":"AES-128-GCM (1)","config_id":42,"enc":"` + enc + `","payload_length":4}`},
		{"ech inner", "fe0d", "01", `{"name":"` + ech + `","type":"inner (1)"}`},
		{"pre_shared_key", "0029", "000a" + "0004aabbccdd" + "00000064" + "0021" + "20" + strings.Repeat("00", 32),
			`{"name":"pre_shared_key (41)","identities":[{"identity_length":4,"obfuscated_ticket_age":100}],"binder_lengths":[32]}`},
		{"early_data", "002a", "", `{"name":"early_data (42)"}`},
		{"post_handshake_auth", "0031", "", `{"name":"post_handshake_auth (49)"}`},
		{"encrypt_then_mac", "0016", "", `{"name":"encrypt_then_mac (22)"}`},
		{"trust_anchors", "ca34", "000b" + "0582df130201" + "04d6790901",
			`{"name":"trust_anchors (51764)","trust_anchors":["44947.2.1","11129.9.1"]}`},
		{"cookie", "002c", "0003010203", `{"name":"cookie (44)","cookie_length":3}`},
		{"record_size_limit", "001c", "4001", `{"name":"record_size_limit (28)","record_size_limit":16385}`},
		{"ticket_request", "003a", "0201", `{"name":"ticket_request (58)","new_session_count":2,"resumption_count":1}`},
		{"quic_transport_parameters", "0039", "0104" + "80007530" + "0f04" + "01020304" + "6ab200" + "1b0100",
			`{"name":"quic_transport_parameters (57)","parameters":[` +
				`{"id":1,"name":"max_idle_timeout","value":"30000"},` +
				`{"id":15,"name":"initial_source_connection_id","value":"01020304"},` +
				`{"id":10930,"name":"grease_quic_bit"},` +
				`{"id":27,"name":"GREASE","value":"00"}]}`},
	}
	for _, c := range cases {
		v, ok := parseNewerExtension(c.typ, c.data)
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		got, _ := json.Marshal(v)
		if string(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestParseCertificateAuthorities(t *testing.T) {
	der, err := asn1.Marshal(pkix.Name{CommonName: "Test CA", Organization: []string{"TrackMe"}}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	entry := fmt.Sprintf("%04x", len(der)) + hex.EncodeToString(der)
	v, ok := parseNewerExtension("002f", fmt.Sprintf("%04x", len(entry)/2)+entry)
	if !ok {
		t.Fatal("not parsed")
	}
	if got, _ := json.Marshal(v); !strings.Contains(string(got), `"authorities":["CN=Test CA,O=TrackMe"]`) {
		t.Fatalf("got %s", got)
	}
}

// Malformed data falls back to the raw {name, data} output.
func TestParseNewerExtensionsRejectsMalformed(t *testing.T) {
	for _, c := range [][2]string{
		{"001c", "40"},                  // short record_size_limit
		{"fe0d", "000001"},              // truncated ECH
		{"fe0d", "02"},                  // unknown ECH type
		{"0039", "0108" + "00"},         // parameter longer than the extension
		{"0029", "000a" + "0004aabbcc"}, // truncated identity
		{"002a", "00"},                  // non-empty early_data
		{"ca34", "0002" + "0180"},       // trust anchor ID ending mid-arc
	} {
		if v, ok := parseNewerExtension(c[0], c[1]); ok {
			t.Errorf("%s %s: parsed as %+v, want fallback", c[0], c[1], v)
		}
	}
	if got := extensionsJSON(t, ParseClientHello(clientHello(ext("001c", "40")))); !strings.Contains(got, `"data":"40"`) {
		t.Fatalf("malformed extension did not fall back to raw data: %s", got)
	}
}

func TestQUICParamNamesWinOverGrease(t *testing.T) {
	if got := quicParamName(27 + 31*1000); got != "GREASE" {
		t.Errorf("31N+27 is %q, want GREASE", got)
	}
	// min_ack_delay under its older ID, which fits the GREASE pattern, and
	// its newer one: 1000µs and 25000µs.
	v, ok := parseNewerExtension("0039", "c0000000ff02de1a"+"02"+"43e8"+"c0000000ff04de1b"+"04"+"800061a8")
	if !ok {
		t.Fatal("not parsed")
	}
	b, _ := json.Marshal(v)
	want := `{"name":"quic_transport_parameters (57)","parameters":[` +
		`{"id":4278378010,"name":"min_ack_delay","value":"1000"},` +
		`{"id":4278509083,"name":"min_ack_delay","value":"25000"}]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}
