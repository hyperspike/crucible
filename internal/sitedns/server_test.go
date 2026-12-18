package sitedns

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"golang.org/x/net/dns/dnsmessage"

	"hyperspike.io/crucible/internal/site"
)

var (
	lan   = netip.MustParseAddr("10.0.0.50")
	nodes = []site.Lease{
		{Hostname: "cp1", Address: netip.MustParsePrefix("10.0.0.11/24"), Primary: true},
		// Its storage NIC: not its name.
		{Hostname: "cp1", Address: netip.MustParsePrefix("10.1.0.11/24")},
		{Hostname: "cp2", Address: netip.MustParsePrefix("10.0.0.12/24"), Primary: true},
	}
)

func server(forward ...netip.AddrPort) *Server {
	return &Server{
		Domain:     "Site.Example.com",
		Nodes:      func() ([]site.Lease, error) { return nodes, nil },
		APIName:    "prod",
		APIAddress: netip.MustParseAddr("10.0.0.100"),
		Forward:    forward,
		Clients:    []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		TTL:        60,
		Timeout:    time.Second,
		Log:        slog.New(slog.DiscardHandler),
	}
}

func query(g Gomega, name string, t dnsmessage.Type) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, RecursionDesired: true})
	g.Expect(b.StartQuestions()).To(Succeed())
	g.Expect(b.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName(name), Type: t, Class: dnsmessage.ClassINET,
	})).To(Succeed())
	msg, err := b.Finish()
	g.Expect(err).NotTo(HaveOccurred())
	return msg
}

func parse(g Gomega, reply []byte) dnsmessage.Message {
	g.Expect(reply).NotTo(BeNil())
	var m dnsmessage.Message
	g.Expect(m.Unpack(reply)).To(Succeed())
	g.Expect(m.ID).To(Equal(uint16(4242)))
	g.Expect(m.Response).To(BeTrue())
	return m
}

func addresses(m dnsmessage.Message) []string {
	var got []string
	for _, a := range m.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			got = append(got, netip.AddrFrom4(r.A).String())
		}
	}
	return got
}

func TestAnswersForTheSite(t *testing.T) {
	g := NewWithT(t)
	s := server()
	g.Expect(s.Check()).To(Succeed())
	ctx := context.Background()
	for name, want := range map[string]string{
		"cp1.site.example.com.":  "10.0.0.11",
		"CP2.Site.Example.Com.":  "10.0.0.12",
		"prod.site.example.com.": "10.0.0.100",
	} {
		m := parse(g, s.Answer(ctx, query(g, name, dnsmessage.TypeA), lan, false))
		g.Expect(m.RCode).To(Equal(dnsmessage.RCodeSuccess), name)
		g.Expect(m.Authoritative).To(BeTrue())
		g.Expect(addresses(m)).To(Equal([]string{want}), name)
		g.Expect(m.Answers[0].Header.TTL).To(Equal(uint32(60)))
	}

	// A name that exists, but not as AAAA.
	m := parse(g, s.Answer(ctx, query(g, "cp1.site.example.com.", dnsmessage.TypeAAAA), lan, false))
	g.Expect(m.RCode).To(Equal(dnsmessage.RCodeSuccess))
	g.Expect(m.Answers).To(BeEmpty())

	// Names under the domain are answered here for anyone, and never
	// forwarded, so a name that isn't there doesn't exist.
	outsider := netip.MustParseAddr("192.0.2.1")
	for _, name := range []string{"nope.site.example.com.", "a.cp1.site.example.com."} {
		m := parse(g, s.Answer(ctx, query(g, name, dnsmessage.TypeA), outsider, false))
		g.Expect(m.RCode).To(Equal(dnsmessage.RCodeNameError), name)
		g.Expect(m.Authoritative).To(BeTrue())
	}
	m = parse(g, s.Answer(ctx, query(g, "site.example.com.", dnsmessage.TypeA), outsider, false))
	g.Expect(m.RCode).To(Equal(dnsmessage.RCodeSuccess))
	g.Expect(m.Answers).To(BeEmpty())
}

// upstream is a resolver on loopback that answers every A query with
// 192.0.2.7, over UDP and TCP.
func upstream(g Gomega, t *testing.T) netip.AddrPort {
	answer := func(q []byte) []byte {
		var m dnsmessage.Message
		g.Expect(m.Unpack(q)).To(Succeed())
		m.Response = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}},
		}}
		reply, err := m.Pack()
		g.Expect(err).NotTo(HaveOccurred())
		return reply
	}
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	address := packets.LocalAddr().(*net.UDPAddr).AddrPort()
	stream, err := net.Listen("tcp", address.String())
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = packets.Close(); _ = stream.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = packets.WriteTo(answer(buf[:n]), from)
		}
	}()
	go func() {
		for {
			conn, err := stream.Accept()
			if err != nil {
				return
			}
			if q, err := readTCP(conn); err == nil {
				_ = writeTCP(conn, answer(q))
			}
			_ = conn.Close()
		}
	}()
	return address
}

func TestForwardsTheRest(t *testing.T) {
	g := NewWithT(t)
	// The first resolver is down: the second answers.
	down := netip.MustParseAddrPort("127.0.0.1:1")
	s := server(down, upstream(g, t))
	ctx := context.Background()
	for _, tcp := range []bool{false, true} {
		m := parse(g, s.Answer(ctx, query(g, "example.org.", dnsmessage.TypeA), lan, tcp))
		g.Expect(m.RCode).To(Equal(dnsmessage.RCodeSuccess))
		g.Expect(addresses(m)).To(Equal([]string{"192.0.2.7"}))
	}

	// Not an open resolver.
	m := parse(g, s.Answer(ctx, query(g, "example.org.", dnsmessage.TypeA), netip.MustParseAddr("192.0.2.1"), false))
	g.Expect(m.RCode).To(Equal(dnsmessage.RCodeRefused))
	// Nowhere to forward to.
	m = parse(g, server().Answer(ctx, query(g, "example.org.", dnsmessage.TypeA), lan, false))
	g.Expect(m.RCode).To(Equal(dnsmessage.RCodeRefused))
	// Nobody answers.
	m = parse(g, server(down).Answer(ctx, query(g, "example.org.", dnsmessage.TypeA), lan, false))
	g.Expect(m.RCode).To(Equal(dnsmessage.RCodeServerFailure))
}

func TestServesUDPAndTCP(t *testing.T) {
	g := NewWithT(t)
	s := server()
	s.Clients = nil
	ctx, cancel := context.WithCancel(context.Background())
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	stream, err := net.Listen("tcp", packets.LocalAddr().String())
	g.Expect(err).NotTo(HaveOccurred())
	done := make(chan error, 2)
	go func() { done <- s.ServeUDP(ctx, packets) }()
	go func() { done <- s.ServeTCP(ctx, stream) }()

	for _, network := range []string{"udp", "tcp"} {
		conn, err := net.Dial(network, packets.LocalAddr().String())
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conn.SetDeadline(time.Now().Add(5 * time.Second))).To(Succeed())
		// Two on one connection, as TCP clients may send.
		for range 2 {
			q := query(g, "cp1.site.example.com.", dnsmessage.TypeA)
			var reply []byte
			if network == "tcp" {
				g.Expect(writeTCP(conn, q)).To(Succeed())
				reply, err = readTCP(conn)
			} else {
				_, err = conn.Write(q)
				g.Expect(err).NotTo(HaveOccurred())
				buf := make([]byte, 512)
				var n int
				n, err = conn.Read(buf)
				reply = buf[:n]
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(addresses(parse(g, reply))).To(Equal([]string{"10.0.0.11"}), network)
		}
		_ = conn.Close()
	}

	cancel()
	_ = packets.Close()
	_ = stream.Close()
	g.Expect(<-done).To(Succeed())
	g.Expect(<-done).To(Succeed())
}

func TestRefusesWhatItDoesntDo(t *testing.T) {
	g := NewWithT(t)
	s := server()
	ctx := context.Background()

	// A reply isn't answered, or two servers could loop.
	reply := s.Answer(ctx, query(g, "cp1.site.example.com.", dnsmessage.TypeA), lan, false)
	g.Expect(s.Answer(ctx, reply, lan, false)).To(BeNil())
	g.Expect(s.Answer(ctx, []byte{1, 2, 3}, lan, false)).To(BeNil())

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, OpCode: 5})
	update, err := b.Finish()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(parse(g, s.Answer(ctx, update, lan, false)).RCode).To(Equal(dnsmessage.RCodeNotImplemented))

	b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242})
	none, err := b.Finish()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(parse(g, s.Answer(ctx, none, lan, false)).RCode).To(Equal(dnsmessage.RCodeFormatError))
}

func TestCheck(t *testing.T) {
	g := NewWithT(t)
	for name, change := range map[string]func(*Server){
		"no domain":          func(s *Server) { s.Domain = "" },
		"final dot":          func(s *Server) { s.Domain = "site.example.com." },
		"API name alone":     func(s *Server) { s.APIAddress = netip.Addr{} },
		"API name of labels": func(s *Server) { s.APIName = "a.b" },
		"no timeout":         func(s *Server) { s.Timeout = 0 },
	} {
		s := server()
		change(s)
		g.Expect(s.Check()).To(HaveOccurred(), name)
	}
}

func FuzzAnswer(f *testing.F) {
	g := NewWithT(f)
	f.Add(query(g, "cp1.site.example.com.", dnsmessage.TypeA))
	f.Add(query(g, "example.org.", dnsmessage.TypeALL))
	s := server()
	f.Fuzz(func(t *testing.T, q []byte) {
		reply := s.Answer(context.Background(), q, lan, false)
		if reply == nil {
			return
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatalf("an answer that doesn't parse: %v", err)
		}
		if !m.Response {
			t.Fatal("an answer that isn't a response")
		}
	})
}
