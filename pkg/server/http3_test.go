package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pagpeter/quic-go"
	"github.com/pagpeter/quic-go/http3"
	"github.com/pagpeter/trackme/pkg/quicfp"
	"github.com/pagpeter/trackme/pkg/types"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestHTTP3DescribesTheClient(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{
		Handler:     NewServer().HandleHTTP3(),
		TLSConfig:   http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}),
		QUICConfig:  &quic.Config{RecordReceivedPackets: quicfp.RecordPackets},
		ConnContext: QUICConnContext,
	}
	go h3.Serve(udp)
	t.Cleanup(func() { h3.Close(); udp.Close() })

	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { tr.Close() })
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(
		fmt.Sprintf("https://localhost:%d/api/all", udp.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got types.Response
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	d := got.Http3
	if d == nil || d.QUIC == nil || d.QUIC.Initial == nil {
		t.Fatalf("no QUIC details: %+v", d)
	}

	// quic-go sends its first Initial as packet 0 with a 4-byte source
	// connection ID, padded to 1280 bytes.
	if !strings.HasPrefix(d.QUIC.Fingerprint, "v1|") || !strings.Contains(d.QUIC.Fingerprint, ",4|0|1280|CRYPTO,PADDING") {
		t.Errorf("QUIC fingerprint %q", d.QUIC.Fingerprint)
	}
	if d.QUIC.Packets[0].Frames[0].Type != "CRYPTO" {
		t.Errorf("first frame %+v", d.QUIC.Packets[0].Frames[0])
	}
	if len(d.UniStreams) == 0 || d.UniStreams[0].Type != "control" {
		t.Errorf("uni streams %+v", d.UniStreams)
	}
	if len(d.ControlStream) == 0 || d.ControlStream[0].Type != "SETTINGS" {
		t.Errorf("control stream %+v", d.ControlStream)
	}
	if len(d.Settings) == 0 {
		t.Error("no settings")
	}
	if got.TLS == nil || got.TLS.JA3 == "" {
		t.Errorf("no TLS details from the ClientHello: %+v", got.TLS)
	}
	if d.QPACK == nil || len(d.QPACK.Fields) != len(d.Headers) {
		t.Fatalf("QPACK %+v for headers %q", d.QPACK, d.Headers)
	}

	// Headers and the pseudo-header order come from the wire.
	var pseudo []string
	for i, f := range d.QPACK.Fields {
		if !strings.HasPrefix(d.Headers[i], f.Name+": ") {
			t.Errorf("header %d is %q, field line %q", i, d.Headers[i], f.Name)
		}
		if strings.HasPrefix(f.Name, ":") {
			pseudo = append(pseudo, f.Name[1:2])
		}
	}
	if order := strings.Join(pseudo, ","); !strings.Contains(d.AkamaiFingerprint, "|"+order) {
		t.Errorf("akamai fingerprint %q lacks the sent order %q", d.AkamaiFingerprint, order)
	}
	if d.StreamFingerprint == "" || d.StreamFingerprint[0] != '0' {
		t.Errorf("stream fingerprint %q", d.StreamFingerprint)
	}
	t.Logf("quic %s | streams %s | akamai %s", d.QUIC.Fingerprint, d.StreamFingerprint, d.AkamaiFingerprint)
}
