//go:build !linux

package timing

import (
	"net"
	"time"
)

// kernelRTT is only implemented on Linux; elsewhere only the TLS RTT is known.
func kernelRTT(net.Conn) (rtt, minRTT time.Duration) { return 0, 0 }
