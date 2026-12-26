// Package socks implements an embedded SOCKS4/SOCKS5 CONNECT and BIND proxy
// server, re-implementing (not vendoring) the filter/feature set of
// github.com/nmaguiar/socksd -- itself a JVM/OpenAF stack, not a Go library
// -- so an ntwire tunnel can act as a governed egress proxy. See filter.go
// for the ported filter semantics and asn.go for the ASN index.
package socks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// Config configures a Server. Only Filter is required; everything else has
// a sensible default.
type Config struct {
	// AllowDestinationBinding validates the current authenticated native tunnel grant.
	AllowDestinationBinding func(context.Context) bool
	Filter                  FilterConfig

	// ASNLookup resolves destination IPs to ASNs for Filter.ASNs. Pass an
	// *ASNIndex kept warm by ASNIndex.Refresh. A nil lookup produces no ASN match, so an
	// ASN-only network restriction cannot allow a destination.
	ASNLookup ASNLookup

	// Authorize, when supplied, is called after DNS resolution and before the
	// exact resolved address is dialled.  It lets a host application compose
	// SOCKS' legacy filter with a single destination-policy implementation.
	// A false result is fail-closed.  The legacy Filter remains the default.
	Authorize func(context.Context, string, netip.Addr, uint16, string) bool
	// AuthorizeDestination can evaluate both interpretations atomically. The
	// second string is the original domain field for a numeric literal.
	AuthorizeDestination func(context.Context, string, string, netip.Addr, uint16, string) bool

	// DNSTimeout bounds resolution of SOCKS5 domain requests. Matches
	// socksd's DNSTIMEOUT, reinterpreted as a resolution timeout rather
	// than a JVM DNS-cache TTL (Go has no equivalent cache to size).
	// Default: 10s.
	DNSTimeout time.Duration

	// DialTimeout bounds the outbound connection to the destination.
	// Default: 10s (matching pkg/server's existing tunnel dial timeout).
	DialTimeout time.Duration

	// BindTimeout bounds how long a BIND command's listening socket waits
	// for the single inbound peer it accepts. Default: 2m.
	BindTimeout time.Duration

	// AllowBind explicitly enables SOCKS4/5 BIND. BIND creates a temporary
	// host-network listener that an external peer can reach, unlike CONNECT.
	AllowBind bool
	// DialRemoteHostname keeps a SOCKS5 domain name in the outbound dial
	// address after it has been locally resolved and authorized. It is for a
	// trusted socks5h upstream, which must perform the final DNS resolution.
	// The local resolution is still required to apply this server's filters and
	// destination policy before proxying the request.
	DialRemoteHostname bool
	// UDPAssociate creates a tunnel-owned UDP relay for SOCKS5 UDP ASSOCIATE.
	// It is deliberately supplied by the host: UDP needs the authenticated
	// netstack that accepted the TCP control connection.
	UDPAssociate func(context.Context, string, netip.Addr, uint16) (*UDPAssociation, bool)

	Resolver *net.Resolver                                                     // default: net.DefaultResolver
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error) // default: (&net.Dialer{}).DialContext
	Logger   *slog.Logger                                                      // default: slog.Default()
}

type UDPAssociation struct {
	Addr  netip.Addr
	Port  uint16
	Close func()
	// Lifetime, when supplied, closes the TCP control stream when the relay ends.
	Lifetime context.Context
}

// Server serves SOCKS4/SOCKS5 CONNECT and BIND on accepted connections,
// gating each destination through a Filter. When the host provides an
// UDPAssociate handler, it also supports SOCKS5 UDP ASSOCIATE.
type Server struct {
	allowDestinationBinding func(context.Context) bool
	filter                  *Filter
	dnsTimeout              time.Duration
	dialTimeout             time.Duration
	bindTimeout             time.Duration
	allowBind               bool
	dialRemoteHostname      bool
	udpAssociate            func(context.Context, string, netip.Addr, uint16) (*UDPAssociation, bool)
	resolver                *net.Resolver
	dial                    func(ctx context.Context, network, addr string) (net.Conn, error)
	log                     *slog.Logger
	authorize               func(context.Context, string, netip.Addr, uint16, string) bool
	authorizeDestination    func(context.Context, string, string, netip.Addr, uint16, string) bool
}

// New builds a Server from cfg.
func New(cfg Config) (*Server, error) {
	if cfg.DialRemoteHostname && cfg.AllowDestinationBinding != nil {
		return nil, errors.New("cannot offer bound destinations with remote upstream DNS")
	}
	f, err := NewFilter(cfg.Filter, cfg.ASNLookup)
	if err != nil {
		return nil, err
	}
	s := &Server{
		filter:                  f,
		allowDestinationBinding: cfg.AllowDestinationBinding,
		dnsTimeout:              cfg.DNSTimeout,
		dialTimeout:             cfg.DialTimeout,
		bindTimeout:             cfg.BindTimeout,
		allowBind:               cfg.AllowBind,
		dialRemoteHostname:      cfg.DialRemoteHostname,
		udpAssociate:            cfg.UDPAssociate,
		resolver:                cfg.Resolver,
		dial:                    cfg.Dial,
		log:                     cfg.Logger,
		authorize:               cfg.Authorize,
		authorizeDestination:    cfg.AuthorizeDestination,
	}
	if s.dnsTimeout <= 0 {
		s.dnsTimeout = 10 * time.Second
	}
	if s.dialTimeout <= 0 {
		s.dialTimeout = 10 * time.Second
	}
	if s.bindTimeout <= 0 {
		s.bindTimeout = 2 * time.Minute
	}
	if s.resolver == nil {
		s.resolver = net.DefaultResolver
	}
	if s.dial == nil {
		s.dial = (&net.Dialer{}).DialContext
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s, nil
}

// ServeConn runs a single SOCKS session (handshake + relay) on an already
// accepted connection. It blocks until the session ends and closes conn
// before returning.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if ctx.Err() != nil {
		return
	}
	br := bufio.NewReaderSize(conn, 4096)
	ver, err := br.ReadByte()
	if err != nil {
		return
	}
	switch ver {
	case socks4Version:
		s.serveSocks4(ctx, conn, br)
	case socks5Version:
		s.serveSocks5(ctx, conn, br)
	default:
		s.log.Debug("socks: unrecognized version byte", "version", ver)
	}
}

// outcome is a protocol-neutral connect result; socks4.go/socks5.go map it
// to their respective reply codes.
type outcome int

const (
	outcomeGranted outcome = iota
	outcomeGeneralFailure
	outcomeNotAllowed
	outcomeHostUnreachable
	outcomeConnRefused
	outcomeTTLExpired
	outcomeCommandNotSupported
	outcomeAddressTypeNotSupported
)

// filterDestination resolves (if needed) and filters a client-supplied
// destination. hostname is set for SOCKS5 domain requests and empty
// otherwise, in which case ip must already be valid. This backs CONNECT,
// and also BIND: upstream (java-socks-proxy-server's getClientCommand)
// filters a BIND request's DST.ADDR/DST.PORT exactly like a CONNECT
// destination before dispatching, since it names the remote host the
// session expects to accept a connection back from.
func (s *Server) filterDestination(ctx context.Context, hostname string, ip netip.Addr, port uint16) (netip.Addr, outcome) {
	return s.filterDestinationProtocol(ctx, hostname, "", ip, port, "tcp")
}

// AuthorizeUDP resolves and applies the same legacy SOCKS filters and host
// authorization callback used by CONNECT, selecting protocol udp.
func (s *Server) AuthorizeUDP(ctx context.Context, hostname string, ip netip.Addr, port uint16) (netip.Addr, bool) {
	resolved, o := s.filterDestinationProtocol(ctx, hostname, "", ip, port, "udp")
	return resolved, o == outcomeGranted
}

// AuthorizeDatagram checks a validated UDP destination before use.
func (s *Server) AuthorizeDatagram(ctx context.Context, dst Destination) (netip.Addr, bool) {
	ip := dst.IP()
	hostname, literal := dst.Host, ""
	if ip.IsValid() {
		hostname = ""
		if dst.AddressType == socks5AtypDomain {
			literal = dst.Host
		}
	}
	resolved, o := s.filterDestinationProtocol(ctx, hostname, literal, ip, dst.Port, "udp")
	return resolved, o == outcomeGranted
}

func (s *Server) filterDestinationProtocol(ctx context.Context, hostname, literal string, ip netip.Addr, port uint16, protocol string) (netip.Addr, outcome) {
	resolved := ip
	if !resolved.IsValid() {
		rctx, cancel := context.WithTimeout(ctx, s.dnsTimeout)
		addrs, err := s.resolver.LookupNetIP(rctx, "ip", hostname)
		cancel()
		if err != nil || len(addrs) == 0 {
			s.log.Debug("socks: dns resolution failed", "hostname", hostname, "error", err)
			return netip.Addr{}, outcomeHostUnreachable
		}
		resolved = addrs[0]
	}

	allowed := s.filter.AllowedDestination(hostname, literal, resolved)
	if allowed && s.authorize != nil {
		allowed = s.authorize(ctx, hostname, resolved, port, protocol) &&
			(literal == "" || s.authorize(ctx, literal, resolved, port, protocol))
	}
	if allowed && s.authorizeDestination != nil {
		allowed = s.authorizeDestination(ctx, hostname, literal, resolved, port, protocol)
	}
	s.logDecision(allowed, hostname, resolved, port)
	if !allowed {
		return resolved, outcomeNotAllowed
	}
	return resolved, outcomeGranted
}

// connect resolves, filters, and dials the requested destination.
func (s *Server) connect(ctx context.Context, hostname string, ip netip.Addr, port uint16) (net.Conn, outcome) {
	return s.connectDestination(ctx, hostname, "", ip, port)
}

func (s *Server) connectDestination(ctx context.Context, hostname, literal string, ip netip.Addr, port uint16) (net.Conn, outcome) {
	resolved, o := s.filterDestinationProtocol(ctx, hostname, literal, ip, port, "tcp")
	if o != outcomeGranted {
		return nil, o
	}

	target := netip.AddrPortFrom(resolved.Unmap(), port).String()
	if s.dialRemoteHostname && hostname != "" {
		target = net.JoinHostPort(hostname, fmt.Sprint(port))
	}
	dctx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	out, err := s.dial(dctx, "tcp", target)
	if err != nil {
		s.log.Debug("socks: dial failed", "target", target, "error", err)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, outcomeTTLExpired
		}
		return nil, outcomeGeneralFailure
	}
	return out, outcomeGranted
}

// bindListener is the ephemeral, real-network TCP listener a BIND command
// opens: unlike CONNECT, BIND traffic isn't reachable over the WireGuard
// tunnel -- the remote host named by the client's DST.ADDR is expected to
// dial back to this listener over the ordinary network, so it must be a
// real host-network socket. There is no NAT traversal here, matching
// upstream: the reported address is whatever the OS bound to.
type bindListener struct {
	ln   net.Listener
	addr netip.Addr
	port uint16
}

// startBind opens a BIND listener on an OS-chosen port.
func (s *Server) startBind() (*bindListener, outcome) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		s.log.Debug("socks: bind failed to open listener", "error", err)
		return nil, outcomeGeneralFailure
	}
	a, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		ln.Close()
		return nil, outcomeGeneralFailure
	}
	addr, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		ln.Close()
		return nil, outcomeGeneralFailure
	}
	return &bindListener{ln: ln, addr: addr.Unmap(), port: uint16(a.Port)}, outcomeGranted
}

// acceptBind waits for the single peer connection a BIND command relays,
// bounded by s.bindTimeout, and always closes the listener before
// returning -- matching upstream's one-shot ServerSocket.accept().
func (s *Server) acceptBind(ctx context.Context, bl *bindListener) (net.Conn, outcome) {
	defer bl.ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = bl.ln.Close() })
	defer stop()
	if tl, ok := bl.ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(s.bindTimeout))
	}
	c, err := bl.ln.Accept()
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, outcomeTTLExpired
		}
		return nil, outcomeGeneralFailure
	}
	return c, outcomeGranted
}

func remoteAddrParts(c net.Conn) (netip.Addr, uint16) {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap(), uint16(a.Port)
		}
	}
	return netip.IPv4Unspecified(), 0
}

func (s *Server) logDecision(allowed bool, hostname string, ip netip.Addr, port uint16) {
	dest := hostname
	if dest == "" {
		dest = ip.String()
	}
	if allowed {
		s.log.Info("socks connect allowed", "destination", dest, "resolved_ip", ip.String(), "port", port)
	} else {
		s.log.Warn("socks connect denied", "destination", dest, "resolved_ip", ip.String(), "port", port, "reason", "filtered")
	}
}

// relay preserves a clean half-close so the peer can finish its response.
// A failed copy or unsupported half-close must unblock both directions.
func (s *Server) relay(ctx context.Context, client net.Conn, clientReader io.Reader, target net.Conn) {
	defer target.Close()
	// ServeConn closes the client on cancellation. A blocked target write
	// or read also needs to be interrupted independently.
	stop := context.AfterFunc(ctx, func() { _ = target.Close() })
	defer stop()
	copyStream := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				return
			}
		}
		_ = client.Close()
		_ = target.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(target, clientReader)
	}()
	copyStream(client, target)
	<-done
}
