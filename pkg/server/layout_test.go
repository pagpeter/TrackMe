package server

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pagpeter/trackme/pkg/timing"
	"github.com/pagpeter/trackme/pkg/tlslayout"
	"github.com/pagpeter/trackme/pkg/types"
	utls "github.com/wwhtrbbtt/utls"
)

// splitConn sends its first write, the ClientHello record, as two records cut
// inside the server name.
type splitConn struct {
	net.Conn
	done bool
	at   int // where the first record ends in the handshake message
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.done || len(b) < 5 || b[0] != 22 {
		return c.Conn.Write(b)
	}
	c.done = true
	body := b[5 : 5+int(binary.BigEndian.Uint16(b[3:]))]
	start, _, ok := tlslayout.SNIRange(body)
	if !ok {
		panic("no server name")
	}
	c.at = start + 3
	var out []byte
	for _, part := range [][]byte{body[:c.at], body[c.at:]} {
		out = append(out, 22, b[1], b[2], byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
	}
	out = append(out, b[5+len(body):]...)
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// serveTLS serves HandleTLSConnection behind the listeners main uses.
func serveTLS(t *testing.T) string {
	t.Helper()
	cert := selfSigned(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	listener := utls.NewListener(timing.NewListener(ln), &utls.Config{
		Certificates: []utls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
		NextProtos:   []string{"h2"},
	})
	srv := NewServer()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go srv.HandleTLSConnection(conn)
		}
	}()
	return ln.Addr().String()
}

// getAll fetches /api/all over HTTP/1.1 on raw, a connection to serveTLS.
func getAll(t *testing.T, raw net.Conn) types.Response {
	t.Helper()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn := tls.Client(raw, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true})
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /api/all HTTP/1.1\r\nHost: localhost\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, _ := io.ReadAll(conn)
	_, body, ok := bytes.Cut(resp, []byte("\r\n\r\n"))
	if !ok {
		t.Fatalf("response %q", resp)
	}
	var res types.Response
	if err := json.Unmarshal(bytes.TrimSpace(body), &res); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return res
}

func TestClientHelloLayoutOfSplitRecords(t *testing.T) {
	addr := serveTLS(t)
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	whole := getAll(t, dial())
	split := &splitConn{Conn: dial()}
	res := getAll(t, split)

	if l := whole.TLS.ClientHelloLayout; l == nil || len(l.Records) != 1 || l.SNISplitByRecord {
		t.Errorf("layout of a whole ClientHello %+v", l)
	}
	l := res.TLS.ClientHelloLayout
	if l == nil || len(l.Records) != 2 || l.Records[0] != split.at || !l.SNISplitByRecord {
		t.Fatalf("layout %+v, records %+v", l, res.TLS.Records)
	}
	if l.Segments != nil || l.SNISplitBySegment != nil {
		t.Errorf("segments %v without a capture", l.Segments)
	}
	// After the ClientHello: Go's dummy ChangeCipherSpec, then encrypted
	// records.
	if r := res.TLS.Records; len(r) < 4 || r[2].Type != "change_cipher_spec" || r[3].Type != "application_data" {
		t.Errorf("records %+v", r)
	}
	// The whole ClientHello is parsed, not only its first record.
	if res.TLS.JA3 != whole.TLS.JA3 {
		t.Errorf("JA3 of the split ClientHello\n%s\nwant\n%s", res.TLS.JA3, whole.TLS.JA3)
	}
}
