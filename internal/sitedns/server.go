// Package sitedns is a site server's DNS: it answers for the site's domain
// from the nodes' signed machine configs, and forwards every other name to
// the site's resolvers. It does A records and forwarding, over UDP and TCP,
// and nothing else. See docs/self-managed.md, "The site servers do them".
package sitedns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"hyperspike.io/crucible/internal/site"
)

const (
	// maxUDP and maxTCP are how many queries are answered at once. More
	// are dropped (UDP) or wait to be accepted (TCP).
	maxUDP = 256
	maxTCP = 64
	// tcpIdle is how long a TCP connection may wait for its next query.
	tcpIdle = 10 * time.Second
)

// Server answers DNS queries.
type Server struct {
	// Domain is the site's, such as site.example.com. Names under it are
	// answered here, and never forwarded.
	Domain string
	// Nodes returns the nodes' leases; each node's primary one is its name.
	Nodes func() ([]site.Lease, error)
	// APIName and APIAddress are the API server's: <APIName>.<Domain>.
	// Optional.
	APIName    string
	APIAddress netip.Addr
	// Forward are the resolvers that every other name goes to. Without
	// any, other names are refused.
	Forward []netip.AddrPort
	// Clients are the networks whose queries for other names are forwarded.
	// Anyone may ask for names under Domain, but forwarding for anyone would
	// make an open resolver.
	Clients []netip.Prefix
	// TTL is the answers', in seconds.
	TTL uint32
	// Timeout is how long a resolver gets to answer.
	Timeout time.Duration
	Log     *slog.Logger

	mu      sync.Mutex
	lastErr string
}

// Check says what's wrong with the configuration, if anything.
func (s *Server) Check() error {
	if _, err := dnsmessage.NewName(s.fqdn()); err != nil || s.Domain == "" || strings.HasSuffix(s.Domain, ".") {
		return fmt.Errorf("domain %q isn't a domain name without its final dot", s.Domain)
	}
	if (s.APIName == "") != !s.APIAddress.IsValid() {
		return errors.New("the API server's name and address go together")
	}
	if s.APIName != "" && (strings.Contains(s.APIName, ".") || !s.APIAddress.Is4()) {
		return errors.New("the API server's name is one label, and its address IPv4")
	}
	if s.Nodes == nil || s.Timeout <= 0 {
		return errors.New("DNS needs the nodes' leases and a timeout")
	}
	return nil
}

func (s *Server) fqdn() string { return strings.ToLower(s.Domain) + "." }

// Run serves on each address, over UDP and TCP, until ctx is done.
func (s *Server) Run(ctx context.Context, addresses []string) error {
	if err := s.Check(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var config net.ListenConfig
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	done := make(chan error, 2*len(addresses))
	for _, a := range addresses {
		packets, err := config.ListenPacket(ctx, "udp", a)
		if err != nil {
			return err
		}
		closers = append(closers, packets)
		stream, err := config.Listen(ctx, "tcp", a)
		if err != nil {
			return err
		}
		closers = append(closers, stream)
		go func() { done <- s.ServeUDP(ctx, packets) }()
		go func() { done <- s.ServeTCP(ctx, stream) }()
		s.Log.Info("serving DNS", "address", a, "domain", s.Domain)
	}
	context.AfterFunc(ctx, func() {
		for _, c := range closers {
			_ = c.Close()
		}
	})
	// Any one ending is a fault, so it ends the rest.
	var err error
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	if ctx.Err() == nil {
		return err
	}
	return nil
}

// ServeUDP answers queries on a packet connection until it's closed.
func (s *Server) ServeUDP(ctx context.Context, conn net.PacketConn) error {
	busy := make(chan struct{}, maxUDP)
	for {
		buf := make([]byte, 65535)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case busy <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-busy }()
			if reply := s.Answer(ctx, buf[:n], addrOf(from), false); reply != nil {
				_, _ = conn.WriteTo(reply, from)
			}
		}()
	}
}

// ServeTCP answers queries on a listener until it's closed.
func (s *Server) ServeTCP(ctx context.Context, l net.Listener) error {
	busy := make(chan struct{}, maxTCP)
	for {
		select {
		case busy <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer func() { <-busy }()
			defer func() { _ = conn.Close() }()
			s.serveConn(ctx, conn)
		}()
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	from := addrOf(conn.RemoteAddr())
	for {
		if err := conn.SetDeadline(time.Now().Add(tcpIdle)); err != nil {
			return
		}
		query, err := readTCP(conn)
		if err != nil {
			return
		}
		reply := s.Answer(ctx, query, from, true)
		if reply == nil {
			return
		}
		if err := writeTCP(conn, reply); err != nil {
			return
		}
	}
}

func addrOf(a net.Addr) netip.Addr {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

func readTCP(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeTCP(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("a DNS message over 64 KiB")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)) //nolint:gosec // checked just above
	return err
}

// Answer is the reply to a query from an address, or nil if there's to be
// none.
func (s *Server) Answer(ctx context.Context, query []byte, from netip.Addr, tcp bool) []byte {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil || header.Response {
		return nil
	}
	questions, err := p.AllQuestions()
	switch {
	case err != nil:
		return s.fail(header, nil, dnsmessage.RCodeFormatError)
	case header.OpCode != 0:
		return s.fail(header, nil, dnsmessage.RCodeNotImplemented)
	case len(questions) != 1:
		return s.fail(header, questions, dnsmessage.RCodeFormatError)
	}
	q := questions[0]
	name := strings.ToLower(q.Name.String())
	if q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY {
		return s.fail(header, questions, dnsmessage.RCodeRefused)
	}
	if name == s.fqdn() || strings.HasSuffix(name, "."+s.fqdn()) {
		return s.authoritative(header, q, name)
	}
	if len(s.Forward) == 0 || !s.isClient(from) {
		return s.fail(header, questions, dnsmessage.RCodeRefused)
	}
	if reply := s.forward(ctx, query, header.ID, tcp); reply != nil {
		return reply
	}
	return s.fail(header, questions, dnsmessage.RCodeServerFailure)
}

func (s *Server) isClient(a netip.Addr) bool {
	for _, p := range s.Clients {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// authoritative answers for a name under the domain.
func (s *Server) authoritative(header dnsmessage.Header, q dnsmessage.Question, name string) []byte {
	address, exists := s.lookup(name)
	reply := s.replyHeader(header, dnsmessage.RCodeSuccess)
	reply.Authoritative = true
	if !exists {
		reply.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, reply)
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAnswers() != nil {
		return nil
	}
	if address.IsValid() && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL) {
		h := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: s.TTL}
		if b.AResource(h, dnsmessage.AResource{A: address.As4()}) != nil {
			return nil
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil
	}
	return msg
}

// lookup is a name's address. The domain itself exists, with no address.
func (s *Server) lookup(name string) (netip.Addr, bool) {
	if name == s.fqdn() {
		return netip.Addr{}, true
	}
	label, _ := strings.CutSuffix(name, "."+s.fqdn())
	if s.APIName != "" && label == strings.ToLower(s.APIName) {
		return s.APIAddress, true
	}
	for _, l := range s.nodes() {
		if l.Primary && label == l.Hostname {
			return l.Address.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// nodes are the nodes' leases. A machine config that's wrong is logged when
// it first is, not at every query.
func (s *Server) nodes() []site.Lease {
	nodes, err := s.Nodes()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if msg != s.lastErr {
		if err != nil {
			s.Log.Error("machine configs left out", "error", err)
		} else {
			s.Log.Info("every machine config is good again")
		}
		s.lastErr = msg
	}
	return nodes
}

func (s *Server) replyHeader(query dnsmessage.Header, rcode dnsmessage.RCode) dnsmessage.Header {
	return dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode, RCode: rcode,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: len(s.Forward) > 0,
	}
}

func (s *Server) fail(query dnsmessage.Header, questions []dnsmessage.Question, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, s.replyHeader(query, rcode))
	if b.StartQuestions() != nil {
		return nil
	}
	for _, q := range questions {
		if b.Question(q) != nil {
			return nil
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil
	}
	return msg
}

// forward asks each resolver in turn, the way the query came: a reply
// truncated over UDP is passed on, and the client asks again over TCP.
func (s *Server) forward(ctx context.Context, query []byte, id uint16, tcp bool) []byte {
	for _, upstream := range s.Forward {
		reply, err := s.ask(ctx, upstream, query, tcp)
		if err != nil {
			s.Log.Warn("a resolver didn't answer", "resolver", upstream.String(), "error", err)
			continue
		}
		var p dnsmessage.Parser
		if h, err := p.Start(reply); err != nil || !h.Response || h.ID != id {
			s.Log.Warn("a resolver's answer wasn't one", "resolver", upstream.String())
			continue
		}
		return reply
	}
	return nil
}

func (s *Server) ask(ctx context.Context, upstream netip.AddrPort, query []byte, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	network := "udp"
	if tcp {
		network = "tcp"
	}
	// A socket of its own each time: a new port, so an answer is harder to
	// forge.
	conn, err := new(net.Dialer).DialContext(ctx, network, upstream.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if tcp {
		if err := writeTCP(conn, query); err != nil {
			return nil, err
		}
		return readTCP(conn)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
