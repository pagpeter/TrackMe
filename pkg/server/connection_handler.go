package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pagpeter/quic-go"
	"github.com/pagpeter/quic-go/http3"
	trackmehttp "github.com/pagpeter/trackme/pkg/http"
	"github.com/pagpeter/trackme/pkg/quicfp"
	"github.com/pagpeter/trackme/pkg/timing"
	"github.com/pagpeter/trackme/pkg/tls"
	"github.com/pagpeter/trackme/pkg/types"
	"github.com/pagpeter/trackme/pkg/utils"
	"github.com/quic-go/qpack"
	utls "github.com/wwhtrbbtt/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const HTTP2_PREAMBLE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Limits on what an HTTP/2 client may send before its request ends. We never
// raise SETTINGS_MAX_FRAME_SIZE above its 16 KiB default, so the frame limit
// leaves slack for odd clients without allowing the framer's 16 MiB default.
const (
	maxH2FrameSize     = 1 << 16
	maxH2RequestFrames = 1000
	maxH2RequestBytes  = 1 << 20
)

// parseHeaderValue safely extracts the value from a header string "key: value"
func parseHeaderValue(header, prefix string) string {
	if !strings.HasPrefix(header, prefix) {
		return ""
	}
	parts := strings.SplitN(header, ": ", 2)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func parseHTTP1(request []byte) types.Response {
	// Split the request into lines
	lines := strings.Split(string(request), "\r\n")
	if len(lines) == 0 {
		return types.Response{
			HTTPVersion: "--",
			Method:      "--",
			Path:        "--",
		}
	}

	// Split the first line into the method, path and http version
	firstLine := strings.Split(lines[0], " ")

	// Split the headers into an array
	var headers []string
	var userAgent string
	for _, line := range lines {
		if strings.Contains(line, ":") {
			headers = append(headers, line)
			if strings.HasPrefix(strings.ToLower(line), "user-agent") {
				if val := parseHeaderValue(line, ""); val != "" {
					userAgent = strings.TrimSpace(val)
				}
			}
		}
	}

	if len(firstLine) != 3 {
		return types.Response{
			HTTPVersion: "--",
			Method:      "--",
			Path:        "--",
		}
	}
	return types.Response{
		HTTPVersion: firstLine[2],
		Path:        firstLine[1],
		Method:      firstLine[0],
		UserAgent:   userAgent,
		Http1: &types.Http1Details{
			Headers: headers,
		},
	}
}

// parseHTTP2 reads frames and passes them on c until reading fails. It stops
// as soon as done is closed, since nobody reads c after that: the handler
// stops at the request's END_STREAM, and a send nobody receives blocks for
// good.
//
// A header block split over HEADERS and CONTINUATION frames is passed on once
// it is complete, with the decoded headers on the HEADERS frame. The framer
// makes sure nothing else comes between them.
func parseHTTP2(f *http2.Framer, c chan<- types.ParsedFrame, done <-chan struct{}) {
	send := func(p types.ParsedFrame) bool {
		select {
		case c <- p:
			return true
		case <-done:
			return false
		}
	}
	// A panic in this goroutine is not covered by any recover up the stack.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic in HTTP/2 frame parser: %v\n%s", r, debug.Stack())
			send(types.ParsedFrame{Type: "ERROR_CLOSE"})
		}
	}()
	// The HPACK dynamic table lives as long as the connection.
	dec := hpack.NewDecoder(4096, nil)
	var block []byte                    // the header block read so far
	var blockFrames []types.ParsedFrame // its HEADERS and CONTINUATION frames
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			r := "ERROR_CLOSE"
			if strings.HasSuffix(err.Error(), "unknown certificate") {
				r = "ERROR"
			}
			send(types.ParsedFrame{Type: r})
			return
		}

		p := types.ParsedFrame{}
		p.Type = frame.Header().Type.String()
		p.Stream = frame.Header().StreamID
		p.Length = frame.Header().Length
		p.Flags = utils.GetAllFlags(frame)

		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			p.Settings = []string{}
			frame.ForeachSetting(func(s http2.Setting) error {
				setting := fmt.Sprintf("%q", s)
				setting = strings.Replace(setting, "\"", "", -1)
				setting = strings.Replace(setting, "[", "", -1)
				setting = strings.Replace(setting, "]", "", -1)

				// SETTINGS_NO_RFC7540_PRIORITIES
				// https://www.rfc-editor.org/rfc/rfc9218.html#section-2.1
				// https://github.com/golang/go/issues/69917
				// TODO: when net/http2 is updated to support it, remove this as it won't be needed (this is ugly code too)
				if strings.HasPrefix(setting, "UNKNOWN_SETTING_9 = ") {
					setting = strings.ReplaceAll(setting, "UNKNOWN_SETTING_9", "NO_RFC7540_PRIORITIES")
				}

				p.Settings = append(p.Settings, setting)
				return nil
			})
		case *http2.HeadersFrame:
			block = append(block[:0], frame.HeaderBlockFragment()...)
			if frame.HasPriority() {
				prio := types.Priority{}
				p.Priority = &prio
				// 6.2: Weight: An 8-bit weight for the stream; Add one to the value to obtain a weight between 1 and 256
				p.Priority.Weight = int(frame.Priority.Weight) + 1
				p.Priority.DependsOn = int(frame.Priority.StreamDep)
				if frame.Priority.Exclusive {
					p.Priority.Exclusive = 1
				}
			}
		case *http2.ContinuationFrame:
			block = append(block, frame.HeaderBlockFragment()...)
		case *http2.DataFrame:
			// Data is only valid until the next ReadFrame.
			p.Payload = append([]byte(nil), frame.Data()...)
		case *http2.WindowUpdateFrame:
			p.Increment = frame.Increment
		case *http2.PriorityFrame:
			prio := types.Priority{}
			p.Priority = &prio
			// 6.3: Weight: An 8-bit weight for the stream; Add one to the value to obtain a weight between 1 and 256
			p.Priority.Weight = int(frame.PriorityParam.Weight) + 1
			p.Priority.DependsOn = int(frame.PriorityParam.StreamDep)
			if frame.PriorityParam.Exclusive {
				p.Priority.Exclusive = 1
			}
		case *http2.GoAwayFrame:
			p.GoAway = &types.GoAway{}
			p.GoAway.LastStreamID = frame.LastStreamID
			p.GoAway.ErrCode = uint32(frame.ErrCode)
			p.GoAway.DebugData = append([]byte(nil), frame.DebugData()...)
		}

		var ended bool
		switch frame := frame.(type) {
		case *http2.HeadersFrame:
			ended = frame.HeadersEnded()
		case *http2.ContinuationFrame:
			ended = frame.HeadersEnded()
		default:
			if !send(p) {
				return
			}
			continue
		}
		blockFrames = append(blockFrames, p)
		if !ended {
			if len(block) > maxH2RequestBytes || len(blockFrames) > maxH2RequestFrames {
				send(types.ParsedFrame{Type: "ERROR_CLOSE"})
				return
			}
			continue
		}
		fields, err := dec.DecodeFull(block)
		if err != nil {
			send(types.ParsedFrame{Type: "ERROR_CLOSE"})
			return
		}
		for _, h := range fields {
			blockFrames[0].Headers = append(blockFrames[0].Headers, fmt.Sprintf("%s: %s", h.Name, h.Value))
		}
		blockFrames[0].HeaderBlock = append([]byte(nil), block...)
		for _, p := range blockFrames {
			if !send(p) {
				return
			}
		}
		blockFrames = blockFrames[:0]
	}
}

func (srv *Server) HandleTLSConnection(conn net.Conn) error {
	// Read the first line of the request
	// We only read the first line to determine if the connection is HTTP1 or HTTP2
	// If we know that it is not HTTP2, we can read the rest of the request and then start processing it
	// If we know that it is HTTP2, we start the HTTP2 handler

	l := len([]byte(HTTP2_PREAMBLE))
	request := make([]byte, l)

	n, err := conn.Read(request)
	if err != nil {
		if strings.HasSuffix(err.Error(), "unknown certificate") && srv.IsLocal() {
			// Local development error - don't close connection
			return nil
		}
		return fmt.Errorf("failed to read request: %w", err)
	}
	// The preface can arrive split across reads.
	if n < l && strings.HasPrefix(HTTP2_PREAMBLE, string(request[:n])) {
		m, err := io.ReadFull(conn, request[n:])
		if err != nil {
			return fmt.Errorf("failed to read HTTP/2 preface: %w", err)
		}
		n += m
	}
	request = request[:n]

	hs := conn.(*utls.Conn).ClientHello

	var timingDetails *types.TimingDetails
	var records []types.TLSRecord
	if tc, ok := conn.(*utls.Conn).NetConn().(*timing.Conn); ok {
		timingDetails = tc.Details()
		records = tc.Records()
		// uTLS keeps only the part of a ClientHello in its first record.
		if ch := tc.ClientHello(); ch != nil {
			hs = hex.EncodeToString(ch)
		}
	}

	parsedClientHello := tls.ParseClientHello(hs)
	JA3Data := tls.CalculateJA3(parsedClientHello)
	peetfp, peetprintHash := tls.CalculatePeetPrint(parsedClientHello, JA3Data)

	// Convert raw bytes to hex and base64
	rawBytes, err := hex.DecodeString(hs)
	if err != nil {
		return fmt.Errorf("failed to decode hex: %w", err)
	}
	rawB64 := base64.StdEncoding.EncodeToString(rawBytes)

	tlsDetails := types.TLSDetails{
		Ciphers:           JA3Data.ReadableCiphers,
		Extensions:        parsedClientHello.Extensions,
		RecordVersion:     JA3Data.Version,
		NegotiatedVersion: fmt.Sprintf("%v", conn.(*utls.Conn).ConnectionState().Version),
		JA3:               JA3Data.JA3,
		JA3Hash:           JA3Data.JA3Hash,
		PeetPrint:         peetfp,
		PeetPrintHash:     peetprintHash,
		SessionID:         parsedClientHello.SessionID,
		ClientRandom:      parsedClientHello.ClientRandom,
		RawBytes:          hs,
		RawB64:            rawB64,
		Records:           records,
	}

	// Check if the first line is HTTP/2
	if string(request) == HTTP2_PREAMBLE {
		srv.handleHTTP2(conn, &tlsDetails, timingDetails)
	} else {
		// Read the rest of the request
		r2 := make([]byte, 1024-l)
		m, err := conn.Read(r2)
		if err != nil {
			return fmt.Errorf("failed to read HTTP/1 request: %w", err)
		}
		// Append it to the first line
		request = append(request, r2[:m]...)

		// Parse and handle the request
		details := parseHTTP1(request)
		details.IP = conn.RemoteAddr().String()
		details.TLS = &tlsDetails
		details.Timing = timingDetails
		srv.respondToHTTP1(conn, details)
	}
	return nil
}

func (srv *Server) respondToHTTP1(conn net.Conn, resp types.Response) {
	defer conn.Close()
	var isAdmin bool
	var res []byte
	var ctype = "text/plain"
	if resp.Method != "OPTIONS" {
		var err error
		res, ctype, err = Router(resp.Path, resp, srv)
		if err != nil {
			log.Println("Router error:", err)
			res = []byte(fmt.Sprintf(`{"error": "%s"}`, err.Error()))
			ctype = "application/json"
		}
	} else {
		isAdmin = true
	}

	key, isKeySet := srv.GetAdmin()
	if isKeySet && resp.Http1 != nil {
		for _, a := range resp.Http1.Headers {
			if strings.HasPrefix(a, key) {
				isAdmin = true
			}
		}
	}

	res1 := "HTTP/1.1 200 OK\r\n"
	res1 += "Content-Length: " + fmt.Sprintf("%v\r\n", len(res))
	res1 += "Content-Type: " + ctype + "; charset=utf-8\r\n"
	if isAdmin {
		res1 += "Access-Control-Allow-Origin: *\r\n"
		res1 += "Access-Control-Allow-Methods: *\r\n"
		res1 += "Access-Control-Allow-Headers: *\r\n"
	}
	res1 += "Server: TrackMe\r\n"
	res1 += "Alt-Svc: h3=\":443\"; ma=86400\r\n"
	res1 += "\r\n"
	res1 += string(res)
	res1 += "\r\n\r\n"

	if _, err := conn.Write([]byte(res1)); err != nil {
		log.Println("Error writing HTTP/1 data:", err)
	}
}

// https://stackoverflow.com/questions/52002623/golang-tcp-server-how-to-write-http2-data
func (srv *Server) handleHTTP2(conn net.Conn, tlsFingerprint *types.TLSDetails, timingDetails *types.TimingDetails) {
	// Every return closes the connection, which also ends parseHTTP2's read.
	defer conn.Close()

	// make a new framer to encode/decode frames
	fr := http2.NewFramer(conn, conn)
	fr.SetMaxReadFrameSize(maxH2FrameSize)
	c := make(chan types.ParsedFrame)
	var frames []types.ParsedFrame

	// Same settings that google uses
	if err := fr.WriteSettings(
		http2.Setting{
			ID: http2.SettingInitialWindowSize, Val: 1048576,
		},
		http2.Setting{
			ID: http2.SettingMaxConcurrentStreams, Val: 100,
		},
		http2.Setting{
			ID: http2.SettingMaxHeaderListSize, Val: 65536,
		},
	); err != nil {
		log.Println("Error writing settings:", err)
		return
	}

	var frame types.ParsedFrame
	var headerFrame types.ParsedFrame
	var received int
	var isAdmin bool
	// The request ends with END_STREAM, but a header block that carries it
	// goes on in CONTINUATION frames until END_HEADERS.
	var endStream, inHeaderBlock bool

	done := make(chan struct{})
	defer close(done)
	go parseHTTP2(fr, c, done)

	for {
		frame = <-c
		if frame.Type == "ERROR_CLOSE" || frame.Type == "ERROR" {
			return
		}
		frames = append(frames, frame)
		received += int(frame.Length)
		if len(frames) > maxH2RequestFrames || received > maxH2RequestBytes {
			return
		}
		switch frame.Type {
		case "HEADERS":
			// Trailers come in a later HEADERS frame.
			if headerFrame.Type == "" {
				headerFrame = frame
			}
			fallthrough
		case "CONTINUATION":
			inHeaderBlock = !slices.Contains(frame.Flags, "EndHeaders (0x4)")
		}
		if frame.Type == "HEADERS" || frame.Type == "DATA" {
			endStream = endStream || slices.Contains(frame.Flags, "EndStream (0x1)")
		}
		if endStream && !inHeaderBlock {
			break
		}
	}

	// get method, path and user-agent from the header frame
	var path string
	var method string
	var userAgent string
	var names []string
	key, isKeySet := srv.GetAdmin()

	for _, h := range headerFrame.Headers {
		name, _, _ := strings.Cut(h, ": ")
		names = append(names, name)
		if val := parseHeaderValue(h, ":method"); val != "" {
			method = val
		}
		if val := parseHeaderValue(h, ":path"); val != "" {
			path = val
		}
		if val := parseHeaderValue(h, "user-agent"); val != "" {
			userAgent = val
		}
		if isKeySet && strings.HasPrefix(h, key) {
			isAdmin = true
		}
	}

	resp := types.Response{
		IP:          conn.RemoteAddr().String(),
		HTTPVersion: "h2",
		Path:        path,
		Method:      method,
		UserAgent:   userAgent,
		Http2: &types.Http2Details{
			SendFrames:            frames,
			AkamaiFingerprint:     trackmehttp.GetAkamaiFingerprint(frames),
			AkamaiFingerprintHash: utils.GetMD5Hash(trackmehttp.GetAkamaiFingerprint(frames)),
			HPACK:                 trackmehttp.HPACK(headerFrame.HeaderBlock, names),
		},
		TLS:    tlsFingerprint,
		Timing: timingDetails,
	}

	var res []byte
	var ctype = "text/plain"
	if method != "OPTIONS" {
		var err error
		res, ctype, err = Router(path, resp, srv)
		if err != nil {
			log.Println("Router error:", err)
			res = []byte(fmt.Sprintf(`{"error": "%s"}`, err.Error()))
			ctype = "application/json"
		}
	} else {
		isAdmin = true
	}

	// Prepare HEADERS
	hbuf := bytes.NewBuffer([]byte{})
	encoder := hpack.NewEncoder(hbuf)
	encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	encoder.WriteField(hpack.HeaderField{Name: "server", Value: "TrackMe.peet.ws"})
	encoder.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(res))})
	encoder.WriteField(hpack.HeaderField{Name: "content-type", Value: ctype})
	encoder.WriteField(hpack.HeaderField{Name: "alt-svc", Value: "h3=\":443\"; ma=86400"})
	if isAdmin {
		encoder.WriteField(hpack.HeaderField{Name: "access-control-allow-origin", Value: "*"})
		encoder.WriteField(hpack.HeaderField{Name: "access-control-allow-methods", Value: "*"})
		encoder.WriteField(hpack.HeaderField{Name: "access-control-allow-headers", Value: "*"})
	}

	// Write HEADERS frame
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: headerFrame.Stream, BlockFragment: hbuf.Bytes(), EndHeaders: true}); err != nil {
		log.Println("Error writing headers:", err)
		return
	}

	chunks := utils.SplitBytesIntoChunks(res, 1024)
	for _, chunk := range chunks {
		if err := fr.WriteData(headerFrame.Stream, false, chunk); err != nil {
			log.Println("Error writing data chunk:", err)
			return
		}
	}
	if err := fr.WriteData(headerFrame.Stream, true, []byte{}); err != nil {
		log.Println("Error writing final data frame:", err)
	}
	if err := fr.WriteGoAway(headerFrame.Stream, http2.ErrCodeNo, []byte{}); err != nil {
		log.Println("Error writing GoAway:", err)
	}

	time.Sleep(time.Millisecond * 500)
}

// HandleHTTP3 handles HTTP/3 requests
// http3Recordings is what the HTTP/3 server's ResponseWriter tells about the
// client's streams.
type http3Recordings interface {
	ReceivedSettings() <-chan struct{}
	UnidirectionalStreams() []http3.ReceivedUniStream
	ControlStreamData() []byte
}

type quicConnKey struct{}

// QUICConnContext is an http3.Server ConnContext that lets HandleHTTP3 reach
// the QUIC connection.
func QUICConnContext(ctx context.Context, c *quic.Conn) context.Context {
	return context.WithValue(ctx, quicConnKey{}, c)
}

func (srv *Server) HandleHTTP3() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h3w, ok := w.(http3Recordings)
		conn, _ := r.Context().Value(quicConnKey{}).(*quic.Conn)
		if !ok || conn == nil {
			http.Error(w, "No HTTP/3 connection", http.StatusInternalServerError)
			return
		}

		// The control stream usually arrives with the request, but is read
		// on its own goroutine.
		select {
		case <-h3w.ReceivedSettings():
		case <-time.After(100 * time.Millisecond):
		}
		h3state := conn.ConnectionState()
		control := h3w.ControlStreamData()

		// Extract TLS fingerprint from QUIC ClientHello
		var tlsDetails *types.TLSDetails
		if len(h3state.ClientHello) > 0 {
			clientHelloHex := hex.EncodeToString(h3state.ClientHello)
			parsedClientHello := tls.ParseClientHello(clientHelloHex)
			JA3Data := tls.CalculateJA3(parsedClientHello)
			peetfp, peetprintHash := tls.CalculatePeetPrint(parsedClientHello, JA3Data)

			rawB64 := base64.StdEncoding.EncodeToString(h3state.ClientHello)

			tlsDetails = &types.TLSDetails{
				Ciphers:           JA3Data.ReadableCiphers,
				Extensions:        parsedClientHello.Extensions,
				RecordVersion:     JA3Data.Version,
				NegotiatedVersion: fmt.Sprintf("%v", h3state.TLS.Version),
				JA3:               JA3Data.JA3,
				JA3Hash:           JA3Data.JA3Hash,
				PeetPrint:         peetfp,
				PeetPrintHash:     peetprintHash,
				SessionID:         parsedClientHello.SessionID,
				ClientRandom:      parsedClientHello.ClientRandom,
				RawBytes:          clientHelloHex,
				RawB64:            rawB64,
			}
		}

		// Settings in the order they were sent
		settings := quicfp.Settings(control)
		for i := range settings {
			settings[i].Name = trackmehttp.GetHTTP3SettingName(settings[i].ID)
		}

		// Headers in the order they were sent
		block, _ := r.Context().Value(http3.RawHeaderBlockContextKey).([]byte)
		var headers, names []string
		decode := qpack.NewDecoder().Decode(block)
		for {
			f, err := decode()
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, "Invalid header block", http.StatusBadRequest)
				return
			}
			headers = append(headers, f.Name+": "+f.Value)
			names = append(names, f.Name)
		}

		uniStreams := quicfp.UniStreams(h3w.UnidirectionalStreams())
		controlStream := quicfp.ControlStream(control)
		qpackDetails := quicfp.QPACK(block, names)
		quicDetails := quicfp.Packets(conn.ReceivedPackets())
		if quicDetails != nil {
			stats := conn.ConnectionStats()
			quicDetails.MinRTTMs = float64(stats.MinRTT.Microseconds()) / 1000
			quicDetails.SmoothedRTTMs = float64(stats.SmoothedRTT.Microseconds()) / 1000
		}

		// Generate fingerprint
		headerOrder := trackmehttp.GetHTTP3HeaderOrder(headers)
		fingerprint := trackmehttp.GetHTTP3SettingsFingerprint(settings, headerOrder)
		fingerprintHash := trackmehttp.GetHTTP3FingerprintHash(fingerprint)

		resp := types.Response{
			IP:          r.RemoteAddr,
			HTTPVersion: "h3",
			Path:        r.URL.Path,
			Method:      r.Method,
			UserAgent:   r.Header.Get("User-Agent"),
			TLS:         tlsDetails,
			Http3: &types.Http3Details{
				Used0RTT:                           h3state.Used0RTT,
				SupportsDatagrams:                  h3state.SupportsDatagrams.Remote,
				SupportsStreamResetPartialDelivery: h3state.SupportsStreamResetPartialDelivery.Remote,
				Version:                            uint32(h3state.Version),
				Settings:                           settings,
				AkamaiFingerprint:                  fingerprint,
				AkamaiFingerprintHash:              fingerprintHash,
				Headers:                            headers,
				QUIC:                               quicDetails,
				UniStreams:                         uniStreams,
				ControlStream:                      controlStream,
				QPACK:                              qpackDetails,
				StreamFingerprint:                  quicfp.StreamFingerprint(uniStreams, controlStream, qpackDetails),
			},
		}

		res, ctype, err := Router(r.URL.Path, resp, srv)
		if err != nil {
			log.Println("Router error:", err)
			res = []byte(fmt.Sprintf(`{"error": "%s"}`, err.Error()))
			ctype = "application/json"
		}

		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Server", "TrackMe")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		if _, err := w.Write(res); err != nil {
			log.Println("Error writing HTTP/3 response:", err)
		}
	})

	return mux
}
