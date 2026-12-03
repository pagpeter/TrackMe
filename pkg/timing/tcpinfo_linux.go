//go:build linux

package timing

import (
	"math"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// kernelRTT returns the kernel's smoothed and minimum RTT for the connection,
// or zero for whichever it has no sample for.
func kernelRTT(c net.Conn) (rtt, minRTT time.Duration) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, 0
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, 0
	}
	var info *unix.TCPInfo
	if cerr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); cerr != nil || err != nil {
		return 0, 0
	}
	rtt = time.Duration(info.Rtt) * time.Microsecond
	// Without a sample the kernel reports ~0 as the minimum.
	if info.Min_rtt != math.MaxUint32 {
		minRTT = time.Duration(info.Min_rtt) * time.Microsecond
	}
	return rtt, minRTT
}
