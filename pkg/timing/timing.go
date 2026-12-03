// Package timing flags TCP-terminating proxies by comparing the round trip
// time the kernel measures for TCP with the one the TLS handshake sees.
//
// A proxy completes the TCP handshake (and ACKs our data) itself, so the kernel
// only ever sees the server<->proxy round trip. The client's reply to our TLS
// flight still has to cross proxy<->client as well, so it arrives late.
package timing

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/pagpeter/trackme/pkg/tlslayout"
	"github.com/pagpeter/trackme/pkg/types"
)

// The TLS reply must exceed the TCP RTT by both margins to be flagged. The
// absolute one absorbs client-side work such as certificate verification.
const (
	minExcess = 50 * time.Millisecond
	minRatio  = 2
)

type listener struct{ net.Listener }

// NewListener wraps every accepted connection in a *Conn. Put it below the TLS
// listener so the timings see the raw handshake bytes.
func NewListener(l net.Listener) net.Listener { return listener{l} }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// Nothing has been sent yet, so the kernel's only sample is SYN-ACK -> ACK.
	handshakeRTT, _ := kernelRTT(c)
	return &Conn{Conn: c, start: time.Now(), handshakeRTT: handshakeRTT}, nil
}

// Conn records when the server's last handshake flight was written and when
// the client's first reply to it arrived. Since it sees the raw bytes, it also
// records how the client cut them into TLS records.
type Conn struct {
	net.Conn
	start        time.Time
	handshakeRTT time.Duration
	lastWrite    atomic.Int64 // ns since start, 0 = none
	reply        atomic.Int64 // ns since start, 0 = none
	records      tlslayout.Scanner
}

func (c *Conn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.reply.Load() == 0 {
		c.lastWrite.Store(c.since())
	}
	return n, err
}

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.reply.Load() == 0 && c.lastWrite.Load() != 0 {
		c.reply.CompareAndSwap(0, c.since())
	}
	c.records.Write(b[:n])
	return n, err
}

// Records returns the headers of the first TLS records the client sent.
func (c *Conn) Records() []types.TLSRecord { return c.records.Records() }

// ClientHello returns the client's ClientHello handshake message, put back
// together from the records it came in, or nil if it is incomplete.
func (c *Conn) ClientHello() []byte { return c.records.ClientHello() }

func (c *Conn) since() int64 { return max(1, int64(time.Since(c.start))) }

// Details reports the timings; call it once the TLS handshake has completed.
func (c *Conn) Details() *types.TimingDetails {
	reply := c.reply.Load()
	if reply == 0 {
		return nil
	}
	tlsRTT := time.Duration(reply - c.lastWrite.Load())
	d := &types.TimingDetails{
		TCPHandshakeRTTMs: ms(c.handshakeRTT),
		TLSRTTMs:          ms(tlsRTT),
	}

	// The minimum includes the ACKs of our TLS flight, so it stays low even
	// when a proxy holds back its handshake ACK to look further away.
	tcpRTT := c.handshakeRTT
	if _, minRTT := kernelRTT(c.Conn); minRTT > 0 {
		d.TCPMinRTTMs = ms(minRTT)
		tcpRTT = minRTT
	}
	if tcpRTT > 0 {
		suspected := proxySuspected(tcpRTT, tlsRTT)
		d.ProxySuspected = &suspected
	}
	return d
}

func proxySuspected(tcpRTT, tlsRTT time.Duration) bool {
	return tlsRTT-tcpRTT >= minExcess && tlsRTT >= minRatio*tcpRTT
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
