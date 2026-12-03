package tcp

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/pagpeter/trackme/pkg/server"
	"github.com/pagpeter/trackme/pkg/types"
)

// TCP packet capture variables
var (
	snapshot_len int32         = 1024
	promiscuous  bool          = false
	timeout      time.Duration = 1 * time.Millisecond
	handle       *pcap.Handle
)

func parseIP(packet gopacket.Packet) *types.IPDetails {
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer == nil {
		if ipLayer := packet.Layer(layers.LayerTypeIPv6); ipLayer == nil {
			return nil
		} else {
			// IPv6
			ip := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
			return &types.IPDetails{
				DstIp:     ip.DstIP.String(),
				SrcIP:     ip.SrcIP.String(),
				TTL:       int(ip.HopLimit),
				IPVersion: 6,
			}
		}
	} else {
		// IPv4
		ip := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		d := &types.IPDetails{
			DstIp:       ip.DstIP.String(),
			SrcIP:       ip.SrcIP.String(),
			ID:          int(ip.Id),
			TOS:         int(ip.TOS),
			TTL:         int(ip.TTL),
			TotalLength: int(ip.Length),
			IPVersion:   4,
		}
		if ip.Flags&layers.IPv4DontFragment != 0 {
			d.DF = 1
		}
		return d
	}
}

func SniffTCP(device string, tlsPort int, srv *server.Server) {
	handle, err := pcap.OpenLive(device, snapshot_len, promiscuous, timeout)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()
	if err := handle.SetBPFFilter(fmt.Sprintf("tcp and dst port %d", tlsPort)); err != nil {
		log.Printf("failed to install TCP capture filter: %v", err)
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()

	for packet := range packets {
		if packet == nil {
			continue
		}

		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			ip := parseIP(packet)
			tcp := tcpLayer.(*layers.TCP)
			if int(tcp.DstPort) != tlsPort || ip == nil || ip.IPVersion == 0 {
				continue
			}

			src := net.JoinHostPort(ip.SrcIP, strconv.Itoa(int(tcp.SrcPort)))
			if tcp.SYN && !tcp.ACK {
				if syn, p0f, ok := parseTCPSyn(packet, tcp); ok {
					srv.StoreTCPSyn(src, syn, p0f)
				}
				continue
			}
			if !tcp.ACK || tcp.SYN || tcp.RST {
				continue
			}
			srv.StoreTCPAck(src, func() types.TCPIPDetails { return parseTCPAck(packet, ip, tcp) })
			if n := payloadLength(packet, tcp); n > 0 {
				srv.StoreTCPSegment(src, tcp.Seq, n, tcp.PSH, packet.Metadata().Timestamp)
			}
		}
	}
}

// parseTCPAck describes the client's first packet after its SYN, which
// normally ends the handshake.
func parseTCPAck(packet gopacket.Packet, ip *types.IPDetails, tcp *layers.TCP) types.TCPIPDetails {
	var rawOptions []byte
	if len(tcp.Contents) > 20 {
		rawOptions = tcp.Contents[20:]
	}
	options := parseSYNOptions(rawOptions)
	d := types.TCPIPDetails{
		CapLen:  packet.Metadata().CaptureLength,
		DstPort: int(tcp.DstPort),
		SrcPort: int(tcp.SrcPort),
		IP:      *ip,
		TCP: types.TCPDetails{
			Ack:           int(tcp.Ack),
			Checksum:      int(tcp.Checksum),
			Flags:         tcpFlags(tcp),
			HeaderLength:  int(tcp.DataOffset) * 4,
			Options:       hex.EncodeToString(rawOptions),
			OptionsOrder:  strings.Join(options.names, ","),
			Seq:           int(tcp.Seq),
			URP:           int(tcp.Urgent),
			Window:        int(tcp.Window),
			PayloadLength: payloadLength(packet, tcp),
		},
	}
	if options.timestamps {
		d.TCP.Timestamp = int(options.timestampValue)
		d.TCP.TimestampEchoReply = int(options.timestampEcho)
	}
	return d
}

// tcpFlags is the flags field, with NS as bit 8.
func tcpFlags(tcp *layers.TCP) int {
	var flags int
	for i, set := range []bool{tcp.FIN, tcp.SYN, tcp.RST, tcp.PSH, tcp.ACK, tcp.URG, tcp.ECE, tcp.CWR, tcp.NS} {
		if set {
			flags |= 1 << i
		}
	}
	return flags
}

// payloadLength is the length of the segment's data, taken from the headers
// since the capture keeps only the start of a packet.
func payloadLength(packet gopacket.Packet, tcp *layers.TCP) int {
	n := len(tcp.Payload)
	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		n = int(ip.Length) - int(ip.IHL)*4 - int(tcp.DataOffset)*4
	} else if ip, ok := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok && ip.NextHeader == layers.IPProtocolTCP {
		n = int(ip.Length) - int(tcp.DataOffset)*4
	}
	return max(n, 0)
}
