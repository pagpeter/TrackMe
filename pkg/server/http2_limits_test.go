package server

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// dialRaw opens a connection and sends the client's SETTINGS, leaving the
// rest to the caller.
func dialRaw(t *testing.T, addr string) (net.Conn, *http2.Framer) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	return conn, fr
}

func waitForHandler(t *testing.T, done chan struct{}, why string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal(why)
	}
}

func TestHTTP2RejectsOversizedFrame(t *testing.T) {
	addr, done := serveH2(t, NewServer())
	_, fr := dialRaw(t, addr)
	fr.WriteData(1, false, make([]byte, maxH2FrameSize+1))
	waitForHandler(t, done, "the handler accepted a frame above the size limit")
}

func TestHTTP2LimitsFramesBeforeRequestEnds(t *testing.T) {
	addr, done := serveH2(t, NewServer())
	_, fr := dialRaw(t, addr)
	// Writes fail once the server hangs up, which is the point.
	for i := 0; i <= maxH2RequestFrames; i++ {
		if fr.WritePing(false, [8]byte{}) != nil {
			break
		}
	}
	waitForHandler(t, done, "the handler kept collecting frames past the limit")
}
