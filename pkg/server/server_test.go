package server

import (
	"testing"
	"time"

	"github.com/pagpeter/trackme/pkg/types"
)

func TestTCPSynStoragePreservesFirstPacket(t *testing.T) {
	srv := NewServer()
	first := types.TCPSynDetails{TTL: 47}
	second := types.TCPSynDetails{TTL: 46}

	srv.StoreTCPSyn("192.0.2.1:54321", first, "first")
	srv.StoreTCPSyn("192.0.2.1:54321", second, "second")

	hs, ok := srv.TakeTCPHandshake("192.0.2.1:54321")
	if !ok {
		t.Fatal("stored SYN was not returned")
	}
	if hs.SYN.TTL != first.TTL || hs.P0F != "first" {
		t.Fatalf("got details=%+v p0f=%q, want first SYN", hs.SYN, hs.P0F)
	}
	if _, ok := srv.TakeTCPHandshake("192.0.2.1:54321"); ok {
		t.Fatal("SYN was not removed after being claimed")
	}
}

func TestPruneTCPSyn(t *testing.T) {
	srv := NewServer()
	srv.StoreTCPSyn("192.0.2.1:54321", types.TCPSynDetails{}, "raw")
	srv.PruneTCPSyn(time.Now().Add(time.Second))

	if _, ok := srv.TakeTCPHandshake("192.0.2.1:54321"); ok {
		t.Fatal("expired SYN was not pruned")
	}
}

func TestTCPSynStorageIsBounded(t *testing.T) {
	srv := newServerWithTCPSynLimits(2, time.Minute)

	srv.StoreTCPSyn("192.0.2.1:1", types.TCPSynDetails{}, "first")
	srv.StoreTCPSyn("192.0.2.1:2", types.TCPSynDetails{}, "second")
	srv.StoreTCPSyn("192.0.2.1:3", types.TCPSynDetails{}, "third")

	if _, ok := srv.TakeTCPHandshake("192.0.2.1:3"); ok {
		t.Fatal("stored a SYN after reaching the cache limit")
	}
	if _, ok := srv.TakeTCPHandshake("192.0.2.1:1"); !ok {
		t.Fatal("cache limit displaced an existing SYN")
	}
}

func TestTCPSynStorageExpires(t *testing.T) {
	srv := newServerWithTCPSynLimits(1, time.Millisecond)
	srv.StoreTCPSyn("192.0.2.1:54321", types.TCPSynDetails{}, "raw")

	time.Sleep(10 * time.Millisecond)
	if _, ok := srv.TakeTCPHandshake("192.0.2.1:54321"); ok {
		t.Fatal("expired SYN was returned")
	}

	srv.StoreTCPSyn("192.0.2.1:54322", types.TCPSynDetails{}, "new")
	if _, ok := srv.TakeTCPHandshake("192.0.2.1:54322"); !ok {
		t.Fatal("expired SYN did not release its cache slot")
	}
}

func TestTCPHandshakeKeepsTheFirstACK(t *testing.T) {
	srv := NewServer()
	addr := "192.0.2.1:54321"
	calls := 0
	ack := func(window int) func() types.TCPIPDetails {
		return func() types.TCPIPDetails {
			calls++
			return types.TCPIPDetails{TCP: types.TCPDetails{Window: window}}
		}
	}

	srv.StoreTCPAck(addr, ack(1)) // before the SYN: not this connection's
	srv.StoreTCPSyn(addr, types.TCPSynDetails{TTL: 64}, "p0f")
	srv.StoreTCPAck(addr, ack(502))
	srv.StoreTCPAck(addr, ack(503))

	hs, ok := srv.TakeTCPHandshake(addr)
	if !ok || hs.ACK == nil || hs.ACK.TCP.Window != 502 || hs.SYN.TTL != 64 {
		t.Fatalf("handshake %+v, ACK %+v", hs, hs.ACK)
	}
	if calls != 1 {
		t.Errorf("parsed %d packets, want only the first after the SYN", calls)
	}
	srv.StoreTCPAck(addr, ack(504))
	if _, ok := srv.TakeTCPHandshake(addr); ok {
		t.Error("an ACK after the handshake was taken should not store anything")
	}
}
