package timing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/wwhtrbbtt/utls"
)

func TestProxySuspected(t *testing.T) {
	cases := []struct {
		tcp, tls time.Duration
		want     bool
	}{
		{5 * time.Millisecond, 100 * time.Millisecond, true},
		{5 * time.Millisecond, 20 * time.Millisecond, false},    // client-side processing
		{100 * time.Millisecond, 160 * time.Millisecond, false}, // far away, not proxied
		{100 * time.Millisecond, 220 * time.Millisecond, true},
	}
	for _, c := range cases {
		if got := proxySuspected(c.tcp, c.tls); got != c.want {
			t.Errorf("proxySuspected(%v, %v) = %v, want %v", c.tcp, c.tls, got, c.want)
		}
	}
}

// slowReplyConn delays everything after the ClientHello, as the extra
// proxy<->client hop does.
type slowReplyConn struct {
	net.Conn
	delay time.Duration
	wrote bool
}

func (c *slowReplyConn) Write(b []byte) (int, error) {
	if c.wrote {
		time.Sleep(c.delay)
	}
	c.wrote = true
	return c.Conn.Write(b)
}

func TestConnMeasuresTLSReply(t *testing.T) {
	const delay = 80 * time.Millisecond

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := utls.NewListener(NewListener(inner), &utls.Config{Certificates: []utls.Certificate{selfSigned(t)}})
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		raw, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			return
		}
		defer raw.Close()
		c := tls.Client(&slowReplyConn{Conn: raw, delay: delay}, &tls.Config{InsecureSkipVerify: true})
		c.Write([]byte("x"))
		<-done
	}()

	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	d := conn.(*utls.Conn).NetConn().(*Conn).Details()
	if d == nil || d.TLSRTTMs < ms(delay) {
		t.Fatalf("details = %+v, want tls_rtt_ms >= %v", d, ms(delay))
	}
	// Loopback TCP RTT is ~0, so wherever the kernel reports it, this is a proxy.
	if d.ProxySuspected != nil && !*d.ProxySuspected {
		t.Fatalf("details = %+v, want proxy_suspected", d)
	}
}

func selfSigned(t *testing.T) utls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
