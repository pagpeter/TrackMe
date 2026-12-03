package server

import (
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pagpeter/trackme/pkg/parquet"
	"github.com/pagpeter/trackme/pkg/types"
)

const (
	maxTCPSynFingerprints = 10_000
	tcpSynFingerprintTTL  = 10 * time.Second
)

// State holds all the global state previously scattered across the application
type State struct {
	Config             *types.Config
	TCPSynFingerprints sync.Map
	tcpSynSlots        chan struct{}
	tcpSynTTL          time.Duration
	Local              bool
	Parquet            *parquet.Logger
}

// maxTCPSegments is how many of a connection's first data segments are kept.
// They cover a ClientHello cut into small pieces.
const maxTCPSegments = 16

type storedTCPSyn struct {
	details    types.TCPSynDetails
	p0f        string
	ack        atomic.Pointer[types.TCPIPDetails]
	capturedAt time.Time
	expiresAt  time.Time

	mu           sync.Mutex
	segments     []types.TCPSegment
	firstSegment time.Time
}

// TCPHandshake is what the capture saw of a connection's TCP handshake.
type TCPHandshake struct {
	SYN types.TCPSynDetails
	P0F string
	// ACK is the client's first packet after the SYN, which normally ends the
	// handshake. It is nil if the capture has not seen one.
	ACK *types.TCPIPDetails
	// Segments are the client's first segments with data.
	Segments []types.TCPSegment
}

// Server provides access to shared state and functionality
type Server struct {
	State *State
}

// NewServer creates a new server instance with initialized state
func NewServer() *Server {
	return newServerWithTCPSynLimits(maxTCPSynFingerprints, tcpSynFingerprintTTL)
}

func newServerWithTCPSynLimits(limit int, ttl time.Duration) *Server {
	return &Server{
		State: &State{
			Config:             &types.Config{},
			TCPSynFingerprints: sync.Map{},
			tcpSynSlots:        make(chan struct{}, limit),
			tcpSynTTL:          ttl,
		},
	}
}

// GetConfig returns the loaded configuration
func (s *Server) GetConfig() *types.Config {
	return s.State.Config
}

// InitParquet starts the Parquet logger if enabled in the config. It must be
// called after the config has been loaded.
func (s *Server) InitParquet() {
	if !s.State.Config.LogToParquet {
		return
	}
	l, err := parquet.New(s.State.Config.ParquetDir, s.State.Config.ParquetLogIPs)
	if err != nil {
		log.Println("Failed to start parquet logger:", err)
		return
	}
	s.State.Parquet = l
	log.Println("Logging captured fingerprints to parquet dir:", s.State.Config.ParquetDir)
}

// LogParquet persists a captured response if the Parquet logger is enabled.
func (s *Server) LogParquet(res types.Response) {
	s.State.Parquet.Log(res)
}

// CloseParquet flushes and stops the Parquet logger.
func (s *Server) CloseParquet() {
	s.State.Parquet.Close()
}

// StoreTCPSyn records an inbound SYN under the same remote-address string that
// net.Conn.RemoteAddr returns, allowing the HTTP handler to claim it later.
func (s *Server) StoreTCPSyn(remoteAddr string, details types.TCPSynDetails, p0f string) {
	select {
	case s.State.tcpSynSlots <- struct{}{}:
	default:
		return
	}

	now := time.Now()
	stored := &storedTCPSyn{
		details:    details,
		p0f:        p0f,
		capturedAt: now,
		expiresAt:  now.Add(s.State.tcpSynTTL),
	}

	// Preserve the first SYN when the client retransmits the same connection.
	if _, loaded := s.State.TCPSynFingerprints.LoadOrStore(remoteAddr, stored); loaded {
		s.releaseTCPSynSlot()
		return
	}

	time.AfterFunc(s.State.tcpSynTTL, func() {
		if s.State.TCPSynFingerprints.CompareAndDelete(remoteAddr, stored) {
			s.releaseTCPSynSlot()
		}
	})
}

// StoreTCPAck records the client's first packet after its SYN with the SYN
// stored for remoteAddr. parse is called only for that packet: later ones, and
// those of a connection whose SYN was not stored, are ignored.
func (s *Server) StoreTCPAck(remoteAddr string, parse func() types.TCPIPDetails) {
	v, ok := s.State.TCPSynFingerprints.Load(remoteAddr)
	if !ok {
		return
	}
	stored := v.(*storedTCPSyn)
	if stored.ack.Load() != nil {
		return
	}
	ack := parse()
	stored.ack.CompareAndSwap(nil, &ack)
}

// StoreTCPSegment records one of the client's first segments with data, with
// the SYN stored for remoteAddr.
func (s *Server) StoreTCPSegment(remoteAddr string, seq uint32, length int, psh bool, at time.Time) {
	v, ok := s.State.TCPSynFingerprints.Load(remoteAddr)
	if !ok {
		return
	}
	stored := v.(*storedTCPSyn)
	stored.mu.Lock()
	defer stored.mu.Unlock()
	if len(stored.segments) >= maxTCPSegments {
		return
	}
	if len(stored.segments) == 0 {
		stored.firstSegment = at
	}
	// The SYN takes up the first sequence number.
	seg := types.TCPSegment{
		Offset: int(seq - stored.details.Seq - 1),
		Length: length,
		PSH:    psh,
		TimeMs: float64(at.Sub(stored.firstSegment).Microseconds()) / 1000,
	}
	for _, earlier := range stored.segments {
		if seg.Offset < earlier.Offset+earlier.Length && earlier.Offset < seg.Offset+seg.Length {
			seg.Retransmission = true
		}
	}
	stored.segments = append(stored.segments, seg)
}

// TakeTCPHandshake returns and removes the handshake of one accepted
// connection.
func (s *Server) TakeTCPHandshake(remoteAddr string) (TCPHandshake, bool) {
	v, ok := s.State.TCPSynFingerprints.LoadAndDelete(remoteAddr)
	if !ok {
		return TCPHandshake{}, false
	}
	s.releaseTCPSynSlot()
	stored, ok := v.(*storedTCPSyn)
	if !ok || time.Now().After(stored.expiresAt) {
		return TCPHandshake{}, false
	}
	stored.mu.Lock()
	segments := slices.Clone(stored.segments)
	stored.mu.Unlock()
	return TCPHandshake{SYN: stored.details, P0F: stored.p0f, ACK: stored.ack.Load(), Segments: segments}, true
}

// PruneTCPSyn removes SYNs that never reached the HTTP handler (failed TLS
// handshakes, scans, and abandoned connections).
func (s *Server) PruneTCPSyn(before time.Time) {
	s.State.TCPSynFingerprints.Range(func(key, value any) bool {
		stored, ok := value.(*storedTCPSyn)
		if !ok || stored.capturedAt.Before(before) {
			if s.State.TCPSynFingerprints.CompareAndDelete(key, value) {
				s.releaseTCPSynSlot()
			}
		}
		return true
	})
}

func (s *Server) releaseTCPSynSlot() {
	select {
	case <-s.State.tcpSynSlots:
	default:
	}
}

// GetAdmin returns the CORS key configuration
func (s *Server) GetAdmin() (string, bool) {
	return s.State.Config.CorsKey, s.State.Config.CorsKey != ""
}

// GetUserAgent extracts the user agent from a response
func GetUserAgent(res types.Response) string {
	var headers []string
	var ua string

	if res.HTTPVersion == "h2" {
		return res.UserAgent
	} else {
		if res.Http1 == nil {
			return ""
		}
		headers = res.Http1.Headers
	}

	for _, header := range headers {
		lower := strings.ToLower(header)
		if strings.HasPrefix(lower, "user-agent: ") {
			ua = strings.Split(header, ": ")[1]
		}
	}

	return ua
}

// SetLocal sets the local development flag
func (s *Server) SetLocal(local bool) {
	s.State.Local = local
}

// IsLocal returns whether we're running in local development mode
func (s *Server) IsLocal() bool {
	return s.State.Local
}
