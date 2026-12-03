package quicfp

import (
	"crypto/md5"
	"fmt"
	"slices"
	"strings"

	"github.com/pagpeter/quic-go"
	"github.com/pagpeter/trackme/pkg/types"
)

// RecordPackets is how many of a connection's first packets are kept. It
// covers the handshake and the first requests of a browser.
const RecordPackets = 32

func versionName(v quic.Version) string {
	switch v {
	case quic.Version1:
		return "v1"
	case quic.Version2:
		return "v2"
	}
	return fmt.Sprintf("0x%08x", uint32(v))
}

func ms(ns int64) float64 { return float64(ns/1000) / 1000 }

// Packets describes the packets recorded on a connection.
func Packets(recorded []quic.ReceivedPacketInfo) *types.QUICDetails {
	if len(recorded) == 0 {
		return nil
	}
	d := &types.QUICDetails{Packets: make([]types.QUICPacket, 0, len(recorded))}
	// The first flight is what the client sent before hearing from the
	// server: the Initial packets up to the first that acknowledges one.
	firstFlight := true
	flightFrames := map[string]bool{}
	for _, p := range recorded {
		pkt := types.QUICPacket{
			Type:           p.Type,
			PacketNumber:   p.PacketNumber,
			Size:           p.Size,
			DatagramSize:   p.DatagramSize,
			CoalescedIndex: p.DatagramIndex,
			ECN:            p.ECN,
			TimeMs:         ms(p.Time.Nanoseconds()),
			Frames:         ParseFrames(p.Payload),
		}
		if p.Type == "1-RTT" {
			spin := p.FirstByte&0x20 != 0
			phase := int(p.FirstByte>>2) & 1
			pkt.SpinBit, pkt.KeyPhase = &spin, &phase
		}
		d.Packets = append(d.Packets, pkt)

		if p.Type == "Initial" && d.Initial == nil {
			d.Initial = &types.QUICInitial{
				Version:            versionName(p.Version),
				DCIDLength:         p.DestConnIDLen,
				SCIDLength:         p.SrcConnIDLen,
				TokenLength:        p.TokenLen,
				PacketNumber:       p.PacketNumber,
				PacketNumberLength: p.PacketNumberLen,
				DatagramSize:       p.DatagramSize,
			}
		}
		if p.Type == "Handshake" || p.Type == "1-RTT" || hasAck(pkt.Frames) {
			firstFlight = false
		}
		if firstFlight && p.Type == "Initial" {
			d.Initial.Packets++
			for _, f := range pkt.Frames {
				flightFrames[f.Type] = true
			}
		}
	}
	if d.Initial != nil {
		frames := make([]string, 0, len(flightFrames))
		for f := range flightFrames {
			frames = append(frames, f)
		}
		slices.Sort(frames)
		d.PacketNumberSpaces = packetNumberSpaces(recorded)
		d.Fingerprint = fmt.Sprintf("%s|%d,%d|%d|%d|%s|%s",
			d.Initial.Version, d.Initial.DCIDLength, d.Initial.SCIDLength,
			d.Initial.PacketNumber, d.Initial.DatagramSize, strings.Join(frames, ","),
			d.PacketNumberSpaces)
		d.FingerprintHash = fmt.Sprintf("%x", md5.Sum([]byte(d.Fingerprint)))
	}
	return d
}

// packetNumberSpaces tells whether the client numbered its Initial, Handshake
// and 1-RTT packets with one counter ("shared") or, as RFC 9000 12.3
// describes, one per packet number space ("separate"). It is empty until
// packets of all three kinds were seen.
func packetNumberSpaces(recorded []quic.ReceivedPacketInfo) string {
	maxInitial, maxHandshake := int64(-1), int64(-1)
	firstHandshake, firstOneRTT := int64(-1), int64(-1)
	for _, p := range recorded {
		switch p.Type {
		case "Initial":
			if firstHandshake < 0 {
				maxInitial = max(maxInitial, p.PacketNumber)
			}
		case "Handshake":
			if firstHandshake < 0 {
				firstHandshake = p.PacketNumber
			}
			if firstOneRTT < 0 {
				maxHandshake = max(maxHandshake, p.PacketNumber)
			}
		case "1-RTT":
			if firstOneRTT < 0 {
				firstOneRTT = p.PacketNumber
			}
		}
	}
	switch {
	case maxInitial < 0 || firstHandshake < 0 || firstOneRTT < 0:
		return ""
	case firstHandshake > maxInitial && firstOneRTT > maxHandshake:
		return "shared"
	}
	return "separate"
}

func hasAck(frames []types.QUICFrame) bool {
	for _, f := range frames {
		if f.Type == "ACK" || f.Type == "ACK_ECN" {
			return true
		}
	}
	return false
}
