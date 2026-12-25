package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"eproxy/internal/acl"
)

const (
	socksVersion5 = 0x05
	socksNoAuth   = 0x00
	socksUserPass = 0x02
	socksNoAccept = 0xff

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess       = 0x00
	repGeneralFail   = 0x01
	repNotAllowed    = 0x02
	repHostUnreach   = 0x04
	repConnRefused   = 0x05
	repCmdNotSupport = 0x07
	repAddrNotSup    = 0x08
)

type socksServer struct {
	srv *Server
}

func (s *socksServer) handle(conn net.Conn) {
	defer conn.Close()
	srcIP, srcPort := splitAddr(conn.RemoteAddr())
	srcMAC := ResolveMAC(srcIP)
	br := bufio.NewReader(conn)

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// Greeting.
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	if header[0] != socksVersion5 {
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	needAuth := s.srv.auth.Enabled()
	selected := byte(socksNoAccept)
	for _, m := range methods {
		if needAuth && m == socksUserPass {
			selected = socksUserPass
			break
		}
		if !needAuth && m == socksNoAuth {
			selected = socksNoAuth
			break
		}
	}
	if selected == socksNoAccept {
		_, _ = conn.Write([]byte{socksVersion5, socksNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socksVersion5, selected}); err != nil {
		return
	}

	username := ""
	if selected == socksUserPass {
		u, ok := s.authenticate(br, conn, srcIP)
		if !ok {
			return
		}
		username = s.srv.auth.CurrentUser(u)
	}

	// Request.
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHeader); err != nil {
		return
	}
	if reqHeader[0] != socksVersion5 {
		return
	}
	cmd := reqHeader[1]
	atyp := reqHeader[3]

	host, dstIP, err := readAddr(br, atyp)
	if err != nil {
		writeSocksReply(conn, repAddrNotSup, nil, 0)
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	dstPort := int(binary.BigEndian.Uint16(portBuf))

	start := time.Now()
	meta := &reqMeta{
		protocol: "socks5",
		srcIP:    srcIP,
		srcPort:  srcPort,
		srcMAC:   srcMAC,
		dstHost:  host,
		dstIP:    dstIP,
		dstPort:  dstPort,
		start:    start,
		username: username,
	}

	if cmd != cmdConnect {
		meta.decision = acl.Decision{Action: "deny", Reason: "unsupported command"}
		s.srv.stats.MarkDenied()
		s.srv.finish(meta, 0, 0, "denied", "unsupported SOCKS5 command")
		writeSocksReply(conn, repCmdNotSupport, nil, 0)
		return
	}

	lim := s.srv.resolveLimits(meta.username)
	if !s.srv.acquire(ipString(srcIP), meta.username, lim) {
		meta.decision = acl.Decision{Action: "deny", Reason: "connection limit"}
		s.srv.stats.MarkDenied()
		s.srv.finish(meta, 0, 0, "denied", "connection limit reached")
		writeSocksReply(conn, repGeneralFail, nil, 0)
		return
	}
	defer s.srv.release(ipString(srcIP), meta.username)

	if meta.dstIP == nil && net.ParseIP(host) == nil {
		if ips := s.srv.lookupIP(host); len(ips) > 0 {
			meta.dstIP = ips[0]
		}
	}

	if s.srv.blockPrivateDest() && meta.dstIP != nil && isPrivateIP(meta.dstIP) {
		meta.decision = acl.Decision{Action: "deny", Reason: "private destination blocked"}
		s.srv.stats.MarkDenied()
		s.srv.finish(meta, 0, 0, "denied", "private destination blocked")
		writeSocksReply(conn, repNotAllowed, nil, 0)
		return
	}
	meta.decision = s.srv.evaluate(meta)
	if meta.decision.Action != "allow" {
		s.srv.stats.MarkDenied()
		s.srv.finish(meta, 0, 0, "denied", "blocked by ACL")
		writeSocksReply(conn, repNotAllowed, nil, 0)
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(dstPort))
	up := s.srv.upstreamConfig()
	upstream, err := up.dialContext(context.Background(), "tcp", target)
	if err != nil {
		s.srv.stats.MarkDenied()
		s.srv.finish(meta, 0, 0, "error", err.Error())
		writeSocksReply(conn, repHostUnreach, nil, 0)
		return
	}
	defer upstream.Close()

	if meta.dstIP == nil {
		if uip, _ := splitAddr(upstream.RemoteAddr()); uip != nil {
			meta.dstIP = uip
		}
	}

	s.srv.stats.Begin("socks5")
	defer s.srv.stats.End()
	s.srv.stats.MarkAllowed()

	if err := writeSocksReply(conn, repSuccess, upstream.LocalAddr(), 0); err != nil {
		s.srv.finish(meta, 0, 0, "error", err.Error())
		return
	}

	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})
	// Flush any buffered client bytes before switching to raw tunneling.
	bytesIn, bytesOut := tunnel(s.srv, &bufferedConn{Conn: conn, r: br}, upstream, ipString(srcIP), meta.username, lim.userRateKbps, lim.sessionTTL)
	result := "allowed"
	if bytesIn == 0 && bytesOut == 0 {
		result = "closed"
	}
	s.srv.finish(meta, bytesIn, bytesOut, result, "")
}

func (s *socksServer) authenticate(br *bufio.Reader, conn net.Conn, srcIP net.IP) (string, bool) {
	ver := make([]byte, 2)
	if _, err := io.ReadFull(br, ver); err != nil {
		return "", false
	}
	if ver[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return "", false
	}
	ulen := int(ver[1])
	user := make([]byte, ulen)
	if _, err := io.ReadFull(br, user); err != nil {
		return "", false
	}
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(br, plenBuf); err != nil {
		return "", false
	}
	pass := make([]byte, int(plenBuf[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return "", false
	}
	if err := s.srv.VerifyProxyAuth(ipString(srcIP), string(user), string(pass)); err != nil {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return "", false
	}
	_, _ = conn.Write([]byte{0x01, 0x00})
	return string(user), true
}

func readAddr(br *bufio.Reader, atyp byte) (string, net.IP, error) {
	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", nil, err
		}
		ip := net.IP(buf)
		return ip.String(), ip, nil
	case atypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", nil, err
		}
		ip := net.IP(buf)
		return ip.String(), ip, nil
	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(br, lenBuf); err != nil {
			return "", nil, err
		}
		buf := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", nil, err
		}
		return string(buf), nil, nil
	default:
		return "", nil, fmt.Errorf("unsupported address type %d", atyp)
	}
}

func writeSocksReply(w io.Writer, rep byte, addr net.Addr, _ int) error {
	buf := []byte{socksVersion5, rep, 0x00}
	host := "0.0.0.0"
	port := 0
	if addr != nil {
		if ta, ok := addr.(*net.TCPAddr); ok {
			host = ta.IP.String()
			port = ta.Port
		} else {
			h, p, err := net.SplitHostPort(addr.String())
			if err == nil {
				host = h
				port, _ = strconv.Atoi(p)
			}
		}
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		buf = append(buf, atypIPv4, 0, 0, 0, 0)
	} else {
		buf = append(buf, atypIPv4)
		buf = append(buf, ip.To4()...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, uint16(port))
	buf = append(buf, pb...)
	_, err := w.Write(buf)
	return err
}

// bufferedConn serves buffered bytes before reading from the underlying conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
