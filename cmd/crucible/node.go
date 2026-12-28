package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/grpc"

	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

const nodeUsage = `usage: crucible node [flags] <command>

Calls nodes' agents directly, whether or not Kubernetes works.

Commands:
  status                      each node's release, boot slot and services that aren't up
  services                    each node's services
  logs <service|kernel> [-f]  one node's log of a service of crucible-init's, or the kernel's
  reboot [--slot a|b]         reboot one node, into a slot once if --slot
  etcd members                etcd's members, from one control-plane node
  etcd snapshot -o <file>     a snapshot of etcd, from one control-plane node: it holds every
                              Secret in the cluster, in the clear
  certificate --name <name> --key <file> -o <file> [--role viewer|admin] [--life 2160h]
                              a certificate from the machine CA, from one control-plane node
  revoke <cert file|serial>...
                              revoke certificates on the first control-plane node of --nodes,
                              and give the list to the others
  revocations                 each node's revocation list

Admins may make every call. Viewers may make status, services, logs, etcd members, support and
revocations.
  cat <path>                  one node's file, to stdout; --offset and --limit for one over 64 MiB
  ls <path>                   what one node's directory holds
  support -o <file>           one node's support bundle, a tar.gz of its status, logs and
                              diagnostic files, with no keys in it
  capture -i <interface> -o <file|->
                              one node's packets, as a pcap file; -o - writes it to stdout,
                              for wireshark -k -i -

Flags:
`

// nodeFlags are how the agents are reached. The credentials come from the
// site seed: <cluster>.node-ca.crt, <cluster>.node-admin.crt, and the admin's
// key.
type nodeFlags struct {
	nodes          []string
	ca, cert, key  string
	timeout        time.Duration
	credentials    nodeapi.Credentials
	openConnection func(address string, creds nodeapi.Credentials) (nodeapi.AgentClient, func(), error)
}

func runNode(ctx context.Context, args []string, out io.Writer) error {
	f := nodeFlags{openConnection: dialAgent}
	return f.run(ctx, args, out)
}

func dialAgent(address string, creds nodeapi.Credentials) (nodeapi.AgentClient, func(), error) {
	conn, err := nodeapi.Dial(address, creds)
	if err != nil {
		return nil, nil, err
	}
	return nodeapi.NewAgentClient(conn), func() { _ = conn.Close() }, nil
}

func (f *nodeFlags) run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		_, _ = fmt.Fprint(out, nodeUsage)
		fs.PrintDefaults()
	}
	nodes := fs.String("nodes", "", "the nodes, by address or name, with :port unless it's 7445, separated by commas")
	fs.StringVar(&f.ca, "ca", os.Getenv("CRUCIBLE_NODE_CA"),
		"the machine CA, <cluster>.node-ca.crt ($CRUCIBLE_NODE_CA)")
	fs.StringVar(&f.cert, "cert", os.Getenv("CRUCIBLE_NODE_CERT"),
		"your certificate from the machine CA: <cluster>.node-admin.crt, or one from crucible node certificate "+
			"($CRUCIBLE_NODE_CERT)")
	fs.StringVar(&f.key, "key", os.Getenv("CRUCIBLE_NODE_KEY"), "the admin's key ($CRUCIBLE_NODE_KEY)")
	fs.DurationVar(&f.timeout, "timeout", 30*time.Second, "how long a call may take, apart from logs -f and snapshots")
	fs.StringVar(nodes, "n", "", "short for --nodes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for n := range strings.SplitSeq(*nodes, ",") {
		if n = strings.TrimSpace(n); n != "" {
			f.nodes = append(f.nodes, n)
		}
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return errors.New("crucible node needs a command")
	}
	if len(f.nodes) == 0 {
		return errors.New("crucible node needs --nodes")
	}
	if err := f.load(); err != nil {
		return err
	}
	switch rest[0] {
	case "status":
		return f.status(ctx, out, false)
	case "services":
		return f.status(ctx, out, true)
	case "logs":
		return f.logs(ctx, rest[1:], out)
	case "reboot":
		return f.reboot(ctx, rest[1:], out)
	case "etcd":
		if len(rest) > 1 && rest[1] == "members" {
			return f.etcdMembers(ctx, out)
		}
		if len(rest) > 1 && rest[1] == "snapshot" {
			return f.etcdSnapshot(ctx, rest[2:], out)
		}
		return errors.New("usage: crucible node etcd members|snapshot")
	case "certificate":
		return f.certificate(ctx, rest[1:], out)
	case "revoke":
		return f.revoke(ctx, rest[1:], out)
	case "revocations":
		return f.revocations(ctx, out)
	case "cat":
		return f.cat(ctx, rest[1:], out)
	case "ls":
		return f.ls(ctx, rest[1:], out)
	case "support":
		return f.support(ctx, rest[1:], out)
	case "capture":
		return f.capture(ctx, rest[1:], out)
	}
	fs.Usage()
	return fmt.Errorf("unknown command %q", rest[0])
}

func (f *nodeFlags) load() error {
	if f.ca == "" || f.cert == "" || f.key == "" {
		return errors.New("crucible node needs --ca, --cert and --key, or $CRUCIBLE_NODE_CA, $CRUCIBLE_NODE_CERT " +
			"and $CRUCIBLE_NODE_KEY")
	}
	for path, into := range map[string]*[]byte{
		f.ca: &f.credentials.CA, f.cert: &f.credentials.Certificate, f.key: &f.credentials.Key,
	} {
		content, err := os.ReadFile(path) //nolint:gosec // the person's own files
		if err != nil {
			return err
		}
		*into = content
	}
	return nil
}

// one is the only node a command is for.
func (f *nodeFlags) one(command string) (nodeapi.AgentClient, func(), error) {
	if len(f.nodes) != 1 {
		return nil, nil, fmt.Errorf("%s is for one node at a time, not %d", command, len(f.nodes))
	}
	return f.openConnection(f.nodes[0], f.credentials)
}

func (f *nodeFlags) status(ctx context.Context, out io.Writer, services bool) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if services {
		_, _ = fmt.Fprintln(w, "NODE\tSERVICE\tSTATE\tPID\tRESTARTS")
	} else {
		_, _ = fmt.Fprintln(w, "NODE\tHOSTNAME\tROLE\tSLOT\tUPTIME\tNOT UP")
	}
	var failed []error
	for _, node := range f.nodes {
		answer, err := f.statusOf(ctx, node)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", node, err))
			continue
		}
		if services {
			for _, s := range answer.GetServices() {
				pid := "-"
				if s.GetPid() != 0 {
					pid = fmt.Sprint(s.GetPid())
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", node, s.GetName(), s.GetState(), pid, s.GetRestarts())
			}
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", node, answer.GetHostname(), role(answer), slot(answer),
			uptime(answer.GetUptimeSeconds()), notUp(answer))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return errors.Join(failed...)
}

func (f *nodeFlags) statusOf(ctx context.Context, node string) (*nodeapi.StatusResponse, error) {
	agent, done, err := f.openConnection(node, f.credentials)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	return agent.Status(ctx, &nodeapi.StatusRequest{})
}

func uptime(seconds uint64) time.Duration {
	return time.Duration(min(seconds, uint64(math.MaxInt64/int64(time.Second)))) * time.Second
}

func role(s *nodeapi.StatusResponse) string {
	if s.GetControlPlane() {
		return "control-plane"
	}
	return "worker"
}

func slot(s *nodeapi.StatusResponse) string {
	r := s.GetRelease()
	switch {
	case r == nil:
		return "unknown"
	case r.GetSlots() < 2:
		return r.GetSlot() + " (one slot)"
	case !r.GetCommitted():
		return r.GetSlot() + " (not committed)"
	}
	return r.GetSlot()
}

func notUp(s *nodeapi.StatusResponse) string {
	var down []string
	for _, service := range s.GetServices() {
		if state := service.GetState(); state != "running" && state != "done" {
			down = append(down, service.GetName()+" "+state)
		}
	}
	if len(down) == 0 {
		return "-"
	}
	return strings.Join(down, ", ")
}

func (f *nodeFlags) logs(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "go on with what's added, until stopped")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: crucible node logs <service|kernel> [-f]")
	}
	service := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	agent, done, err := f.one("logs")
	if err != nil {
		return err
	}
	defer done()
	if !*follow {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	stream, err := agent.Logs(ctx, &nodeapi.LogsRequest{Service: service, Follow: *follow})
	if err != nil {
		return err
	}
	for {
		piece, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if ctx.Err() != nil && *follow {
				return nil
			}
			return err
		}
		if _, err := out.Write(piece.GetData()); err != nil {
			return err
		}
	}
}

func (f *nodeFlags) reboot(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node reboot", flag.ContinueOnError)
	slot := fs.String("slot", "",
		"boot this slot, a or b, once; the reboot after goes back to the one the firmware starts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	agent, done, err := f.one("reboot")
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	if _, err := agent.Reboot(ctx, &nodeapi.RebootRequest{Slot: *slot}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s is rebooting\n", f.nodes[0])
	return nil
}

func (f *nodeFlags) etcdMembers(ctx context.Context, out io.Writer) error {
	agent, done, err := f.one("etcd members")
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	answer, err := agent.EtcdMembers(ctx, &nodeapi.EtcdMembersRequest{})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tPEER URLS\tCLIENT URLS\tLEARNER")
	for _, m := range answer.GetMembers() {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%t\n", m.GetId(), orDefault(m.GetName(), "(not started)"),
			strings.Join(m.GetPeerUrls(), ","), strings.Join(m.GetClientUrls(), ","), m.GetLearner())
	}
	return w.Flush()
}

func (f *nodeFlags) etcdSnapshot(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node etcd snapshot", flag.ContinueOnError)
	path := fs.String("o", "", "the file to write it to; it's kept only if the whole snapshot came")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("usage: crucible node etcd snapshot -o <file>")
	}
	agent, done, err := f.one("etcd snapshot")
	if err != nil {
		return err
	}
	defer done()
	stream, err := agent.EtcdSnapshot(ctx, &nodeapi.EtcdSnapshotRequest{})
	if err != nil {
		return err
	}
	size, err := whole(*path, func(to io.Writer) (int64, error) {
		return receive(stream, (*nodeapi.EtcdSnapshotChunk).GetData, to)
	})
	if err != nil {
		return fmt.Errorf("the snapshot didn't all come: %w", err)
	}
	_, _ = fmt.Fprintf(out, "wrote a snapshot of etcd, %d bytes, to %s\n", size, *path)
	return nil
}

// whole writes a file through path.partial, and keeps it only if write
// succeeds, so that a file that's there is all of it.
func whole(path string, write func(io.Writer) (int64, error)) (int64, error) {
	partial := path + ".partial"
	file, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // the person's own
	if err != nil {
		return 0, err
	}
	size, err := write(file)
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(partial)
		return size, err
	}
	return size, os.Rename(partial, path)
}

func receive[T any](stream grpc.ServerStreamingClient[T], data func(*T) []byte, to io.Writer) (int64, error) {
	var size int64
	for {
		piece, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return size, nil
		}
		if err != nil {
			return size, err
		}
		n, err := to.Write(data(piece))
		size += int64(n)
		if err != nil {
			return size, err
		}
	}
}

func (f *nodeFlags) cat(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node cat", flag.ContinueOnError)
	offset := fs.Uint64("offset", 0, "where to start, in bytes")
	limit := fs.Uint64("limit", 0, "how much to read at most, up to 64 MiB; 0 for up to 64 MiB")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: crucible node cat <path> [--offset N] [--limit N]")
	}
	path := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	agent, done, err := f.one("cat")
	if err != nil {
		return err
	}
	defer done()
	stream, err := agent.ReadFile(ctx, &nodeapi.ReadFileRequest{Path: path, Offset: *offset, Limit: *limit})
	if err != nil {
		return err
	}
	_, err = receive(stream, (*nodeapi.FileChunk).GetData, out)
	return err
}

func (f *nodeFlags) ls(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: crucible node ls <path>")
	}
	agent, done, err := f.one("ls")
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	answer, err := agent.ListDirectory(ctx, &nodeapi.ListDirectoryRequest{Path: args[0]})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "MODE\tSIZE\tMODIFIED\tNAME")
	for _, e := range answer.GetEntries() {
		name := e.GetName()
		if e.GetType() == nodeapi.FileType_FILE_TYPE_SYMLINK {
			name += " -> " + e.GetTarget()
		}
		modified := time.Unix(e.GetModifiedSeconds(), 0).UTC().Format(time.DateTime)
		_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", fileMode(e), e.GetSize(), modified, name)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if answer.GetTruncated() {
		_, _ = fmt.Fprintf(out, "(and more: the agent lists %d at most)\n", len(answer.GetEntries()))
	}
	return nil
}

// fileMode is an entry's mode as ls -l writes it.
func fileMode(e *nodeapi.DirectoryEntry) string {
	mode := os.FileMode(e.GetMode() & 0o777)
	if e.GetMode()&0o4000 != 0 {
		mode |= os.ModeSetuid
	}
	if e.GetMode()&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	if e.GetMode()&0o1000 != 0 {
		mode |= os.ModeSticky
	}
	switch e.GetType() {
	case nodeapi.FileType_FILE_TYPE_DIRECTORY:
		mode |= os.ModeDir
	case nodeapi.FileType_FILE_TYPE_SYMLINK:
		mode |= os.ModeSymlink
	case nodeapi.FileType_FILE_TYPE_OTHER, nodeapi.FileType_FILE_TYPE_UNSPECIFIED:
		mode |= os.ModeIrregular
	case nodeapi.FileType_FILE_TYPE_FILE:
	}
	return mode.String()
}

func (f *nodeFlags) support(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node support", flag.ContinueOnError)
	path := fs.String("o", "", "the file to write it to, a tar.gz; it's kept only if all of it came")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("usage: crucible node support -o <file>")
	}
	agent, done, err := f.one("support")
	if err != nil {
		return err
	}
	defer done()
	stream, err := agent.SupportBundle(ctx, &nodeapi.SupportBundleRequest{})
	if err != nil {
		return err
	}
	size, err := whole(*path, func(to io.Writer) (int64, error) {
		return receive(stream, (*nodeapi.SupportBundleChunk).GetData, to)
	})
	if err != nil {
		return fmt.Errorf("the support bundle didn't all come: %w", err)
	}
	_, _ = fmt.Fprintf(out, "wrote %s's support bundle, %d bytes, to %s\n", f.nodes[0], size, *path)
	return nil
}

// The agent's limits on a capture.
const (
	maxCapture  = 10 * time.Minute
	maxPackets  = 100_000
	maxSnaplen  = 65_535
	maxBPFInsns = 4096
)

func (f *nodeFlags) capture(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node capture", flag.ContinueOnError)
	fs.SetOutput(out)
	iface := fs.String("i", "", "the interface, as ip link names it")
	duration := fs.Duration("duration", 30*time.Second, "how long to capture for, at most 10m")
	count := fs.Uint("count", 0, "stop after this many packets; 0 for the agent's default, 10000, and at most 100000")
	snaplen := fs.Uint("snaplen", 0, "how much of each packet to keep; 0 for all of it")
	bpf := fs.String("bpf", "", "a file (or - for stdin) with a filter, as tcpdump -ddd '<filter>' prints it. "+
		"Without one the agent leaves out TCP port 7445, its own API's traffic; with one, add "+
		"'and not port 7445' to the filter, or a capture on the interface the call comes in on captures itself")
	path := fs.String("o", "", "the file to write it to, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *path == "" {
		return errors.New("usage: crucible node capture -i <interface> [--duration 30s] [--count N] " +
			"[--snaplen N] [--bpf <file|->] -o <file|->")
	}
	if *duration < time.Second || *duration > maxCapture {
		return fmt.Errorf("a capture takes 1s to %s, not %s", maxCapture, *duration)
	}
	if *count > maxPackets || *snaplen > maxSnaplen {
		return fmt.Errorf("a capture takes at most %d packets of at most %d bytes", maxPackets, maxSnaplen)
	}
	request := &nodeapi.PacketCaptureRequest{
		Interface:       *iface,
		DurationSeconds: uint32((*duration + time.Second - 1) / time.Second), //nolint:gosec // at most 600
		MaxPackets:      uint32(*count),                                      //nolint:gosec // checked above
		Snaplen:         uint32(*snaplen),                                    //nolint:gosec // checked above
	}
	if *bpf != "" {
		program, err := readBPF(*bpf)
		if err != nil {
			return err
		}
		request.Bpf = program
	}
	agent, done, err := f.one("capture")
	if err != nil {
		return err
	}
	defer done()
	stream, err := agent.PacketCapture(ctx, request)
	if err != nil {
		return err
	}
	if *path == "-" {
		_, err := receive(stream, (*nodeapi.PacketCaptureChunk).GetData, out)
		return err
	}
	// A capture that's cut short still has the packets before.
	file, err := os.OpenFile(*path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // the person's own
	if err != nil {
		return err
	}
	size, err := receive(stream, (*nodeapi.PacketCaptureChunk).GetData, file)
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "wrote a capture of %s on %s, %d bytes, to %s\n", *iface, f.nodes[0], size, *path)
	return nil
}

func readBPF(path string) ([]*nodeapi.BpfInstruction, error) {
	var in io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path) //nolint:gosec // the person's own
		if err != nil {
			return nil, err
		}
		defer func() { _ = file.Close() }()
		in = file
	}
	text, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	program, err := parseBPF(string(text))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return program, nil
}

// parseBPF reads a classic BPF program as tcpdump -ddd prints it: the count
// of instructions, then "code jt jf k" for each, in decimal, a line each.
// Commas may stand for newlines, as in iptables' --bytecode.
func parseBPF(text string) ([]*nodeapi.BpfInstruction, error) {
	var lines []string
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '\n' || r == ',' }) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil, errors.New("no BPF program: make one with tcpdump -ddd '<filter>'")
	}
	count, err := strconv.Atoi(lines[0])
	if err != nil || count < 1 || count > maxBPFInsns {
		return nil, fmt.Errorf("%q isn't a count of instructions, 1 to %d, as tcpdump -ddd starts with", lines[0],
			maxBPFInsns)
	}
	if count != len(lines)-1 {
		return nil, fmt.Errorf("it says it has %d instructions, and has %d", count, len(lines)-1)
	}
	program := make([]*nodeapi.BpfInstruction, 0, count)
	for at, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, fmt.Errorf("instruction %d, %q, isn't code jt jf k", at, line)
		}
		var values [4]uint64
		for i, bits := range [4]int{16, 8, 8, 32} {
			if values[i], err = strconv.ParseUint(fields[i], 10, bits); err != nil {
				return nil, fmt.Errorf("instruction %d, %q: %w", at, line, err)
			}
		}
		// Each was parsed to fit its bits.
		program = append(program, &nodeapi.BpfInstruction{
			Code: uint32(values[0]), //nolint:gosec // 16 bits
			Jt:   uint32(values[1]), //nolint:gosec // 8 bits
			Jf:   uint32(values[2]), //nolint:gosec // 8 bits
			K:    uint32(values[3]), //nolint:gosec // 32 bits
		})
	}
	return program, nil
}
