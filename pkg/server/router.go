package server

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pagpeter/trackme/pkg/tls"
	"github.com/pagpeter/trackme/pkg/tlslayout"
	"github.com/pagpeter/trackme/pkg/types"
	"github.com/pagpeter/trackme/pkg/utils"
)

func Log(msg string) {
	t := time.Now()
	formatted := t.Format("2006-01-02 15:04:05")
	fmt.Printf("[%v] %v\n", formatted, msg)
}

func cleanIP(ip string) string {
	return strings.Replace(strings.Replace(ip, "]", "", -1), "[", "", -1)
}

// Router returns bytes, content type, and error that should be sent to the client
func Router(path string, res types.Response, srv *Server) ([]byte, string, error) {
	if hs, ok := srv.TakeTCPHandshake(res.IP); ok {
		if hs.ACK != nil {
			res.TCPIP = *hs.ACK
		}
		res.TCPIP.TCPSyn = &hs.SYN
		res.TCPIP.P0F = hs.P0F
		res.TCPIP.Segments = hs.Segments
	}
	if res.TLS != nil && len(res.TLS.Records) > 0 {
		if ch, err := hex.DecodeString(res.TLS.RawBytes); err == nil {
			res.TLS.ClientHelloLayout = tlslayout.ClientHello(res.TLS.Records, ch, res.TCPIP.Segments)
		}
	}
	res.Donate = "Please consider donating to keep this API running. Visit https://tls.peet.ws"
	if res.TLS != nil {
		// Use QUIC JA4 for HTTP/3 connections
		if res.HTTPVersion == "h3" {
			res.TLS.JA4 = tls.CalculateJa4QUIC(res.TLS)
			res.TLS.JA4_r = tls.CalculateJa4QUIC_r(res.TLS)
		} else {
			res.TLS.JA4 = tls.CalculateJa4(res.TLS)
			res.TLS.JA4_r = tls.CalculateJa4_r(res.TLS)
		}
		Log(fmt.Sprintf("%v %v %v %v %v", cleanIP(res.IP), res.Method, res.HTTPVersion, res.Path, res.TLS.JA3Hash))
	} else {
		Log(fmt.Sprintf("%v %v %v %v %v", cleanIP(res.IP), res.Method, res.HTTPVersion, res.Path, "-"))
	}

	srv.LogParquet(res)

	u, err := url.Parse("https://tls.peet.ws" + path)
	var m map[string][]string
	if err != nil || u == nil {
		m = make(map[string][]string)
	} else {
		m, err = url.ParseQuery(u.RawQuery)
		if err != nil {
			m = make(map[string][]string)
		}
	}

	paths := getAllPaths()
	if u != nil {
		if val, ok := paths[u.Path]; ok {
			return val(res, m)
		}
	}
	// 404
	b, err := utils.ReadFile("static/404.html")
	if err != nil {
		return []byte(`{"error": "page not found"}`), "application/json", nil
	}
	return []byte(b), "text/html", nil
}
