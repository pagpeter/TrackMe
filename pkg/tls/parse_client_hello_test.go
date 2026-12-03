package tls

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pagpeter/trackme/pkg/types"
)

// ext encodes one extension; data is hex.
func ext(typ, data string) string {
	return typ + fmt.Sprintf("%04x", len(data)/2) + data
}

// clientHello builds a minimal TLS 1.2-framed ClientHello as hex.
func clientHello(exts ...string) string {
	body := "0303" + strings.Repeat("00", 32) + "00" + "0002" + "1301" + "0100"
	all := strings.Join(exts, "")
	body += fmt.Sprintf("%04x", len(all)/2) + all
	return "01" + fmt.Sprintf("%06x", len(body)/2) + body
}

func extensionsJSON(t *testing.T, ch ClientHello) string {
	t.Helper()
	b, err := json.Marshal(ch.Extensions)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseALPS(t *testing.T) {
	ch := ParseClientHello(clientHello(ext("4469", "0003"+"02"+"6832")))
	if got := extensionsJSON(t, ch); !strings.Contains(got, `"protocols":["h2"]`) {
		t.Fatalf("extensions = %s, want ALPS protocol h2", got)
	}
}

// The TLS library skips ALPS without validating it, so its entry lengths
// reach the parser unchecked.
func TestParseALPSWithOverlongEntry(t *testing.T) {
	ParseClientHello(clientHello(ext("4469", "0003"+"ff"+"6832")))
	ParseClientHello(clientHello(ext("44cd", "0003"+"ff"+"6832")))
}

func TestParseKeyShareWithOverlongKey(t *testing.T) {
	ParseClientHello(clientHello(ext("0033", "0006"+"001d"+"00ff"+"aabb")))
}

func FuzzClientHello(f *testing.F) {
	for _, s := range []string{
		clientHello(),
		clientHello(
			ext("0000", "000e00000b6578616d706c652e636f6d"),
			ext("000a", "0004001d0017"),
			ext("0010", "000c02683208687474702f312e31"),
			ext("002b", "0403040303"),
			ext("0033", "0024001d0020"+strings.Repeat("11", 32)),
			ext("4469", "0003026832"),
			ext("001b", "03000200"),
		),
		clientHello(
			ext("fe0d", "00"+"0001"+"0001"+"2a"+"0020"+strings.Repeat("ab", 32)+"0004"+"deadbeef"),
			ext("0029", "000a"+"0004aabbccdd"+"00000064"+"0021"+"20"+strings.Repeat("00", 32)),
			ext("0039", "0104"+"80007530"+"0f04"+"01020304"+"6ab200"+"1b0100"),
			ext("001c", "4001"),
			ext("003a", "0201"),
		),
	} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p := ParseClientHello(hex.EncodeToString(b))
		j := CalculateJA3(p)
		fp, _ := CalculatePeetPrint(p, j)
		d := &types.TLSDetails{JA3: j.JA3, PeetPrint: fp, NegotiatedVersion: "772"}
		CalculateJa4(d)
		CalculateJa4_r(d)
		CalculateJa4QUIC(d)
	})
}
