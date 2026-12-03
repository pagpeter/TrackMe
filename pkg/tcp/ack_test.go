package tcp

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func ackPacket(t *testing.T, payload []byte, snaplen int) (gopacket.Packet, *layers.TCP) {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Id:       4242,
		Flags:    layers.IPv4DontFragment,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.IPv4(192, 0, 2, 10),
		DstIP:    net.IPv4(198, 51, 100, 20),
	}
	tcp := &layers.TCP{
		SrcPort: 54321,
		DstPort: 443,
		Seq:     1001,
		Ack:     5001,
		ACK:     true,
		PSH:     len(payload) > 0,
		Window:  502,
		Options: []layers.TCPOption{
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0, 0, 0x30, 0x39, 0, 0, 0x01, 0xc8}},
		},
	}
	tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if len(data) > snaplen {
		data = data[:snaplen]
	}
	packet := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
	decoded, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok {
		t.Fatal("not decoded as TCP")
	}
	return packet, decoded
}

func TestParseTCPAck(t *testing.T) {
	packet, tcp := ackPacket(t, nil, 1024)
	d := parseTCPAck(packet, parseIP(packet), tcp)

	if d.TCP.Window != 502 || d.TCP.Seq != 1001 || d.TCP.Ack != 5001 {
		t.Errorf("window %d, seq %d, ack %d", d.TCP.Window, d.TCP.Seq, d.TCP.Ack)
	}
	if d.TCP.OptionsOrder != "nop,nop,timestamp" || d.TCP.Options != "0101080a00003039000001c8" {
		t.Errorf("options %q, %s", d.TCP.OptionsOrder, d.TCP.Options)
	}
	if d.TCP.Timestamp != 12345 || d.TCP.TimestampEchoReply != 456 {
		t.Errorf("TSval %d, TSecr %d", d.TCP.Timestamp, d.TCP.TimestampEchoReply)
	}
	if d.TCP.Flags != 0x10 || d.TCP.HeaderLength != 32 || d.TCP.PayloadLength != 0 {
		t.Errorf("flags %#x, header length %d, payload %d", d.TCP.Flags, d.TCP.HeaderLength, d.TCP.PayloadLength)
	}
	if d.IP.ID != 4242 || d.IP.DF != 1 || d.IP.TTL != 64 || d.IP.TotalLength != 52 {
		t.Errorf("IP %+v", d.IP)
	}
}

// The capture keeps only the start of a packet, so the data length comes from
// the headers.
func TestParseTCPAckCountsTruncatedData(t *testing.T) {
	packet, tcp := ackPacket(t, make([]byte, 1448), 1024)
	d := parseTCPAck(packet, parseIP(packet), tcp)
	if d.TCP.PayloadLength != 1448 {
		t.Errorf("payload length %d, want 1448", d.TCP.PayloadLength)
	}
	if d.TCP.Flags != 0x18 {
		t.Errorf("flags %#x, want PSH|ACK", d.TCP.Flags)
	}
}
