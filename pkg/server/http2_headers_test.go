package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pagpeter/trackme/pkg/types"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// readResponse reads the server's frames until the response body ends.
func readResponse(t *testing.T, fr *http2.Framer) types.Response {
	t.Helper()
	var body []byte
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("no complete response: %v", err)
		}
		if d, ok := f.(*http2.DataFrame); ok {
			body = append(body, d.Data()...)
			if d.StreamEnded() {
				break
			}
		}
	}
	var res types.Response
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return res
}

func encode(enc *hpack.Encoder, buf *bytes.Buffer, fields ...hpack.HeaderField) []byte {
	buf.Reset()
	for _, f := range fields {
		enc.WriteField(f)
	}
	return append([]byte(nil), buf.Bytes()...)
}

var allRequest = []hpack.HeaderField{
	{Name: ":method", Value: "GET"},
	{Name: ":authority", Value: "tls.peet.ws"},
	{Name: ":scheme", Value: "https"},
	{Name: ":path", Value: "/api/all"},
	{Name: "user-agent", Value: "test"},
}

// A header block larger than one frame goes on in CONTINUATION frames, and
// END_STREAM on the HEADERS frame ends the request only after them.
func TestHTTP2JoinsContinuationFrames(t *testing.T) {
	addr, done := serveH2(t, NewServer())
	conn, fr := dialRaw(t, addr)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer waitForHandler(t, done, "the handler did not return")

	var buf bytes.Buffer
	cookie := strings.Repeat("a", 100)
	block := encode(hpack.NewEncoder(&buf), &buf, append(allRequest, hpack.HeaderField{Name: "cookie", Value: cookie})...)
	third := len(block) / 3
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block[:third], EndStream: true}); err != nil {
		t.Fatal(err)
	}
	fr.WriteContinuation(1, false, block[third:2*third])
	fr.WriteContinuation(1, true, block[2*third:])

	res := readResponse(t, fr)
	if res.Method != "GET" || res.Http2 == nil {
		t.Fatalf("response %+v", res)
	}
	var kinds []string
	var headers []string
	for _, f := range res.Http2.SendFrames {
		kinds = append(kinds, f.Type)
		if f.Type == "HEADERS" {
			headers = f.Headers
		}
	}
	if got := strings.Join(kinds, ","); !strings.HasSuffix(got, "HEADERS,CONTINUATION,CONTINUATION") {
		t.Errorf("frames %s", got)
	}
	if len(headers) != 6 || headers[5] != "cookie: "+cookie {
		t.Errorf("headers %q", headers)
	}
	// The fields of the joined block, as Go's encoder wrote them. Huffman
	// coding makes every string shorter, so it can't tell its policy.
	if h := res.Http2.HPACK; h == nil || h.Fingerprint != "undetermined|iaiaaa" || h.Fields[5].Name != "cookie" {
		t.Errorf("HPACK %+v", h)
	}
}

// Trailers are a second header block on the request stream. They may refer to
// the HPACK dynamic table the first block filled, and they are not the request
// headers.
func TestHTTP2KeepsTheRequestHeadersOverTrailers(t *testing.T) {
	addr, done := serveH2(t, NewServer())
	conn, fr := dialRaw(t, addr)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer waitForHandler(t, done, "the handler did not return")

	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: encode(enc, &buf, allRequest...), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	fr.WriteData(1, false, []byte("body"))
	// "user-agent: test" is in the dynamic table now, so this is one byte.
	trailers := encode(enc, &buf, hpack.HeaderField{Name: "user-agent", Value: "test"})
	if len(trailers) != 1 {
		t.Fatalf("trailer block %x does not refer to the dynamic table", trailers)
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: trailers, EndHeaders: true, EndStream: true})

	res := readResponse(t, fr)
	if res.Method != "GET" || res.UserAgent != "test" {
		t.Errorf("method %q, user agent %q", res.Method, res.UserAgent)
	}
	last := res.Http2.SendFrames[len(res.Http2.SendFrames)-1]
	if last.Type != "HEADERS" || len(last.Headers) != 1 || last.Headers[0] != "user-agent: test" {
		t.Errorf("trailers %+v", last)
	}
}

// A header block that never ends must not be buffered without limit.
func TestHTTP2LimitsAnUnendedHeaderBlock(t *testing.T) {
	addr, done := serveH2(t, NewServer())
	_, fr := dialRaw(t, addr)
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82}})
	chunk := make([]byte, 16384)
	for i := 0; i <= maxH2RequestBytes/len(chunk)+1; i++ {
		if fr.WriteContinuation(1, false, chunk) != nil {
			break
		}
	}
	waitForHandler(t, done, "the handler kept buffering a header block past the limit")
}
