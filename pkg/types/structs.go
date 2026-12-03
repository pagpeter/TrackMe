package types

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
)

type TLSDetails struct {
	Ciphers           []string      `json:"ciphers"`
	Extensions        []interface{} `json:"extensions"`
	RecordVersion     string        `json:"tls_version_record"`
	NegotiatedVersion string        `json:"tls_version_negotiated"`

	JA3     string `json:"ja3"`
	JA3Hash string `json:"ja3_hash"`

	JA4   string `json:"ja4"`
	JA4_r string `json:"ja4_r"`

	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`

	ClientRandom string `json:"client_random"`
	SessionID    string `json:"session_id"`
	RawBytes     string `json:"-"`
	RawB64       string `json:"-"`

	// Records are the headers of the first TLS records the client sent.
	Records           []TLSRecord        `json:"records,omitempty"`
	ClientHelloLayout *ClientHelloLayout `json:"client_hello_layout,omitempty"`
}

type TLSRecord struct {
	// Type is "handshake", "change_cipher_spec", "alert",
	// "application_data" or the number of another content type.
	Type    string `json:"type"`
	Version uint16 `json:"version"`
	Length  int    `json:"length"`
}

// ClientHelloLayout is how the client cut its ClientHello into TLS records
// and TCP segments.
type ClientHelloLayout struct {
	// Records are the lengths of the TLS records that carry it.
	Records []int `json:"records"`
	// Segments are the lengths of the TCP segments that carry those
	// records. They are left out unless the capture saw all of them.
	Segments []int `json:"segments,omitempty"`
	// SNISplitByRecord and SNISplitBySegment report a record or segment
	// boundary inside the server name.
	SNISplitByRecord  bool  `json:"sni_split_by_record"`
	SNISplitBySegment *bool `json:"sni_split_by_segment,omitempty"`
}

type Http1Details struct {
	Headers []string `json:"headers"`
}

type Http2Details struct {
	AkamaiFingerprint     string        `json:"akamai_fingerprint"`
	AkamaiFingerprintHash string        `json:"akamai_fingerprint_hash"`
	SendFrames            []ParsedFrame `json:"sent_frames"`
	// HPACK describes the encoding of the request's header block.
	HPACK *HPACKDetails `json:"hpack,omitempty"`
}

type HPACKDetails struct {
	// TableSizeUpdates are the dynamic table size updates in the block.
	TableSizeUpdates []uint64     `json:"table_size_updates,omitempty"`
	Fields           []HPACKField `json:"fields"`
	// Huffman is "all", "none", "if_shorter" (whichever encoding of each
	// string is shorter) or "mixed".
	Huffman string `json:"huffman"`
	// Fingerprint is the Huffman use and one letter per field: i indexed,
	// a added to the dynamic table, n not indexed, v never indexed, and t
	// for a table size update.
	Fingerprint string `json:"fingerprint"`
}

// HPACKField is one header field representation, RFC 7541 6.1 and 6.2.
type HPACKField struct {
	Name string `json:"name,omitempty"`
	// Representation is "indexed", "incremental_indexing",
	// "without_indexing" or "never_indexed".
	Representation string `json:"representation"`
	// Index is that of the field, or of its name; it is absent when the
	// name is a literal.
	Index        *uint64 `json:"index,omitempty"`
	Dynamic      bool    `json:"dynamic,omitempty"`
	HuffmanName  bool    `json:"huffman_name,omitempty"`
	HuffmanValue bool    `json:"huffman_value,omitempty"`
}

type Http3Details struct {
	Used0RTT                           bool               `json:"used_0rtt"`
	SupportsDatagrams                  bool               `json:"supports_datagrams"`
	SupportsStreamResetPartialDelivery bool               `json:"supports_stream_reset_partial_delivery"`
	Version                            uint32             `json:"version"`
	Settings                           []Http3SettingPair `json:"settings"`
	AkamaiFingerprint                  string             `json:"akamai_fingerprint"`
	AkamaiFingerprintHash              string             `json:"akamai_fingerprint_hash"`
	Headers                            []string           `json:"headers,omitempty"`
	// QUIC describes the client's first packets.
	QUIC *QUICDetails `json:"quic,omitempty"`
	// UniStreams are the unidirectional streams the client opened, by stream ID.
	UniStreams []Http3UniStream `json:"uni_streams,omitempty"`
	// ControlStream holds the frames on the client's control stream that
	// arrived before the request was answered.
	ControlStream []Http3Frame `json:"control_stream,omitempty"`
	// QPACK describes how the request's header block was encoded.
	QPACK *QPACKDetails `json:"qpack,omitempty"`
	// StreamFingerprint is uni stream types|control stream frame types|QPACK
	// Huffman use, with GREASE values replaced by "GREASE".
	StreamFingerprint string `json:"stream_fingerprint,omitempty"`
}

type QUICDetails struct {
	// Fingerprint is version|DCID length,SCID length|first packet number|
	// size of the first datagram|frame types in the first flight, sorted|
	// packet number spaces.
	Fingerprint     string       `json:"fingerprint"`
	FingerprintHash string       `json:"fingerprint_hash"`
	Initial         *QUICInitial `json:"initial,omitempty"`
	// PacketNumberSpaces is "shared" if the client numbers all its packets
	// with one counter, "separate" if it counts per packet number space.
	PacketNumberSpaces string       `json:"packet_number_spaces,omitempty"`
	Packets            []QUICPacket `json:"packets"`
	MinRTTMs           float64      `json:"min_rtt_ms"`
	SmoothedRTTMs      float64      `json:"smoothed_rtt_ms"`
}

// QUICInitial is the header of the client's first Initial packet.
type QUICInitial struct {
	Version            string `json:"version"`
	DCIDLength         int    `json:"dcid_length"`
	SCIDLength         int    `json:"scid_length"`
	TokenLength        int    `json:"token_length"`
	PacketNumber       int64  `json:"packet_number"`
	PacketNumberLength int    `json:"packet_number_length"`
	DatagramSize       int    `json:"datagram_size"`
	// Packets is the number of Initial packets in the client's first flight,
	// sent before it heard from the server.
	Packets int `json:"packets"`
}

type QUICPacket struct {
	Type         string `json:"type"`
	PacketNumber int64  `json:"packet_number"`
	Size         int    `json:"size"`
	DatagramSize int    `json:"datagram_size"`
	// CoalescedIndex is the packet's position in its UDP datagram.
	CoalescedIndex int     `json:"coalesced_index,omitempty"`
	ECN            string  `json:"ecn"`
	TimeMs         float64 `json:"time_ms"`
	// SpinBit and KeyPhase are only set for 1-RTT packets.
	SpinBit  *bool       `json:"spin_bit,omitempty"`
	KeyPhase *int        `json:"key_phase,omitempty"`
	Frames   []QUICFrame `json:"frames"`
}

// QUICFrame is a frame as received, with the fields that tell clients
// apart. Consecutive PADDING bytes are one frame whose length is their count.
type QUICFrame struct {
	Type     string  `json:"type"`
	StreamID *uint64 `json:"stream_id,omitempty"`
	Offset   *uint64 `json:"offset,omitempty"`
	Length   int     `json:"length,omitempty"`
	Fin      bool    `json:"fin,omitempty"`
	// Maximum is the limit in MAX_* and *_BLOCKED frames.
	Maximum *uint64 `json:"maximum,omitempty"`

	LargestAcked *uint64  `json:"largest_acked,omitempty"`
	AckDelay     *uint64  `json:"ack_delay,omitempty"`
	AckRanges    int      `json:"ack_ranges,omitempty"`
	ECNCounts    []uint64 `json:"ecn_counts,omitempty"` // ECT(0), ECT(1), CE

	Sequence           *uint64 `json:"sequence,omitempty"`
	RetirePriorTo      *uint64 `json:"retire_prior_to,omitempty"`
	ConnectionIDLength int     `json:"connection_id_length,omitempty"`

	ErrorCode *uint64 `json:"error_code,omitempty"`
}

type Http3UniStream struct {
	StreamID uint64 `json:"stream_id"`
	Type     string `json:"type"`
	ID       uint64 `json:"id"`
}

type Http3Frame struct {
	Type   string `json:"type"`
	ID     uint64 `json:"id"`
	Length uint64 `json:"length"`
	// PRIORITY_UPDATE
	PrioritizedElementID *uint64 `json:"prioritized_element_id,omitempty"`
	Priority             string  `json:"priority,omitempty"`
	// GOAWAY, MAX_PUSH_ID, CANCEL_PUSH
	Value *uint64 `json:"value,omitempty"`
}

type QPACKDetails struct {
	RequiredInsertCount uint64       `json:"required_insert_count"`
	Base                int64        `json:"base"`
	Fields              []QPACKField `json:"fields"`
	// Huffman is "all", "none", "if_shorter" (whichever encoding of each
	// string is shorter) or "mixed".
	Huffman string `json:"huffman"`
}

// QPACKField is one field line of a header block, RFC 9204 4.5.
type QPACKField struct {
	Name string `json:"name,omitempty"`
	// Representation is "indexed", "name_reference", "literal",
	// "post_base_indexed" or "post_base_name_reference".
	Representation string  `json:"representation"`
	Dynamic        bool    `json:"dynamic,omitempty"`
	Index          *uint64 `json:"index,omitempty"`
	NeverIndexed   bool    `json:"never_indexed,omitempty"`
	HuffmanName    bool    `json:"huffman_name,omitempty"`
	HuffmanValue   bool    `json:"huffman_value,omitempty"`
}

// Http3SettingPair represents a single HTTP/3 setting for fingerprinting
type Http3SettingPair struct {
	ID    uint64 `json:"id"`
	Name  string `json:"name"`
	Value uint64 `json:"value"`
}

type Http3Settings struct {
	EnableDatagrams       bool               `json:"enable_datagrams"`
	EnableExtendedConnect bool               `json:"enable_extended_connect"`
	Other                 map[uint64]uint64  `json:"other,omitempty"`
	RawSettings           []Http3SettingPair `json:"settings,omitempty"`
}

type IPDetails struct {
	DF          int    `json:"df,omitempty"`
	HDRLength   int    `json:"hdr_length,omitempty"`
	ID          int    `json:"id,omitempty"`
	MF          int    `json:"mf,omitempty"`
	NXT         int    `json:"nxt,omitempty"`
	OFF         int    `json:"off,omitempty"`
	PLEN        int    `json:"plen,omitempty"`
	Protocol    int    `json:"protocol,omitempty"`
	RF          int    `json:"rf,omitempty"`
	TOS         int    `json:"tos,omitempty"`
	TotalLength int    `json:"total_length,omitempty"`
	TTL         int    `json:"ttl,omitempty"`
	IPVersion   int    `json:"ip_version,omitempty"`
	DstIp       string `json:"dst_ip,omitempty"`
	SrcIP       string `json:"src_ip,omitempty"`
}
type TCPDetails struct {
	Ack                int    `json:"ack,omitempty"`
	Checksum           int    `json:"checksum,omitempty"`
	Flags              int    `json:"flags,omitempty"`
	HeaderLength       int    `json:"header_length,omitempty"`
	MSS                int    `json:"mss,omitempty"`
	OFF                int    `json:"off,omitempty"`
	Options            string `json:"options,omitempty"`
	OptionsOrder       string `json:"options_order,omitempty"`
	Seq                int    `json:"seq,omitempty"`
	Timestamp          int    `json:"timestamp,omitempty"`
	TimestampEchoReply int    `json:"timestamp_echo_reply,omitempty"`
	URP                int    `json:"urp,omitempty"`
	Window             int    `json:"window,omitempty"`
	PayloadLength      int    `json:"payload_length,omitempty"`
}

// TCPIPDetails describes the client's first packet after its SYN, which
// normally ends the TCP handshake.
type TCPIPDetails struct {
	CapLen    int            `json:"cap_length,omitempty"`
	DstPort   int            `json:"dst_port,omitempty"`
	SrcPort   int            `json:"src_port,omitempty"`
	HeaderLen int            `json:"header_length,omitempty"`
	TS        []int          `json:"ts,omitempty"`
	IP        IPDetails      `json:"ip,omitempty"`
	TCP       TCPDetails     `json:"tcp,omitempty"`
	TCPSyn    *TCPSynDetails `json:"tcp_syn,omitempty"`
	P0F       string         `json:"p0f,omitempty"`
	// Segments are the first segments with data the client sent.
	Segments []TCPSegment `json:"segments,omitempty"`
}

type TCPSegment struct {
	// Offset is where its data starts in the stream.
	Offset int  `json:"offset"`
	Length int  `json:"length"`
	PSH    bool `json:"psh,omitempty"`
	// TimeMs is the time since the first segment arrived.
	TimeMs float64 `json:"time_ms"`
	// Retransmission marks data that an earlier segment already carried,
	// in full or in part.
	Retransmission bool `json:"retransmission,omitempty"`
}

// TCPSynDetails contains the fields observed on the initial client SYN. Unlike
// TCPIPDetails, it is never populated from a later ACK or data packet.
type TCPSynDetails struct {
	IPVersion     int      `json:"ip_version"`
	SrcIP         string   `json:"src_ip"`
	DstIP         string   `json:"dst_ip"`
	SrcPort       int      `json:"src_port"`
	DstPort       int      `json:"dst_port"`
	Seq           uint32   `json:"seq"`
	TTL           int      `json:"ttl"`
	IPID          *int     `json:"ip_id,omitempty"`
	DF            *bool    `json:"df,omitempty"`
	ECN           bool     `json:"ecn"`
	Window        int      `json:"window"`
	MSS           int      `json:"mss"`
	WindowScale   *int     `json:"window_scale,omitempty"`
	SACKPermitted bool     `json:"sack_permitted"`
	Timestamps    bool     `json:"timestamps"`
	Options       []string `json:"options"`
	OptionsRaw    string   `json:"options_raw"`
	OptionOrder   string   `json:"option_order"`
	PayloadLen    int      `json:"payload_len"`
	PacketLen     int      `json:"packet_len"`
}

type Response struct {
	Donate      string         `json:"donate"`
	IP          string         `json:"ip"`
	HTTPVersion string         `json:"http_version"`
	Path        string         `json:"-"`
	Method      string         `json:"method"`
	UserAgent   string         `json:"user_agent,omitempty"`
	TLS         *TLSDetails    `json:"tls"`
	Http1       *Http1Details  `json:"http1,omitempty"`
	Http2       *Http2Details  `json:"http2,omitempty"`
	Http3       *Http3Details  `json:"http3,omitempty"`
	TCPIP       TCPIPDetails   `json:"tcpip,omitempty"`
	Timing      *TimingDetails `json:"timing,omitempty"`
}

// TimingDetails compares the TCP round trip time, which a TCP-terminating
// proxy answers itself, with the TLS one, which only the real client can.
type TimingDetails struct {
	TCPHandshakeRTTMs float64 `json:"tcp_handshake_rtt_ms,omitempty"`
	TCPMinRTTMs       float64 `json:"tcp_min_rtt_ms,omitempty"`
	TLSRTTMs          float64 `json:"tls_rtt_ms"`
	ProxySuspected    *bool   `json:"proxy_suspected,omitempty"`
}

func (res Response) ToJson() string {
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type SmallResponse struct {
	JA3           string `json:"ja3"`
	JA3Hash       string `json:"ja3_hash"`
	JA4           string `json:"ja4"`
	JA4_r         string `json:"ja4_r"`
	Akamai        string `json:"akamai"`
	AkamaiHash    string `json:"akamai_hash"`
	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`
	HTTPVersion   string `json:"http_version"`
}

func (res SmallResponse) ToJson() string {
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type Priority struct {
	Weight    int `json:"weight"`
	DependsOn int `json:"depends_on"`
	Exclusive int `json:"exclusive"`
}

type GoAway struct {
	LastStreamID uint32
	ErrCode      uint32
	DebugData    []byte
}

type ParsedFrame struct {
	Type      string    `json:"frame_type,omitempty"`
	Stream    uint32    `json:"stream_id,omitempty"`
	Length    uint32    `json:"length,omitempty"`
	Payload   []byte    `json:"payload,omitempty"`
	Headers   []string  `json:"headers,omitempty"`
	Settings  []string  `json:"settings,omitempty"`
	Increment uint32    `json:"increment,omitempty"`
	Flags     []string  `json:"flags,omitempty"`
	Priority  *Priority `json:"priority,omitempty"`
	GoAway    *GoAway   `json:"goaway,omitempty"`
	// HeaderBlock is the whole header block of a HEADERS frame, joined
	// with its CONTINUATION frames.
	HeaderBlock []byte `json:"-"`
}

type Config struct {
	TLSPort      string `json:"tls_port"`
	HTTPPort     string `json:"http_port"`
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
	Host         string `json:"host"`
	HTTPRedirect string `json:"http_redirect"`
	Device       string `json:"device"`
	CorsKey      string `json:"cors_key"`
	EnableQUIC   bool   `json:"enable_quic"`

	// LogToParquet enables persisting captured fingerprints to Parquet files.
	LogToParquet bool `json:"log_to_parquet"`
	// ParquetDir is the directory the Parquet files are written to.
	ParquetDir string `json:"parquet_dir"`
	// ParquetLogIPs controls whether the client IP is stored in the Parquet rows.
	ParquetLogIPs bool `json:"parquet_log_ips"`
}

func (c *Config) LoadFromFile() error {
	data, err := os.ReadFile("config.json")
	if err != nil {
		fmt.Println("No config file found: generating one", err)
		c.MakeDefault()
		return c.WriteToFile("config.json")
	}

	var tmp Config
	if err := json.Unmarshal(data, &tmp); err != nil {
		return fmt.Errorf("failed to parse config.json: %w", err)
	}

	c.Host = tmp.Host
	c.TLSPort = tmp.TLSPort
	c.HTTPPort = tmp.HTTPPort
	c.CertFile = tmp.CertFile
	c.KeyFile = tmp.KeyFile
	c.HTTPRedirect = tmp.HTTPRedirect
	c.Device = tmp.Device
	c.CorsKey = tmp.CorsKey
	c.EnableQUIC = tmp.EnableQUIC
	c.LogToParquet = tmp.LogToParquet
	c.ParquetDir = tmp.ParquetDir
	c.ParquetLogIPs = tmp.ParquetLogIPs
	if c.ParquetDir == "" {
		c.ParquetDir = "data"
	}
	return nil
}

func (c *Config) WriteToFile(file string) error {
	j, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	if err := os.WriteFile(file, j, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}
	return nil
}

func (c *Config) MakeDefault() {
	c.Host = ""
	c.TLSPort = "443"
	c.HTTPPort = "80"
	c.CertFile = "certs/chain.pem"
	c.KeyFile = "certs/key.pem"
	c.HTTPRedirect = "https://tls.peet.ws"
	c.CorsKey = "X-CORS"
	c.EnableQUIC = true
	c.LogToParquet = false
	c.ParquetDir = "data"
	c.ParquetLogIPs = false
}
