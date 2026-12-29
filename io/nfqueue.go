package io

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	goio "io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/florianl/go-nfqueue"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	nfqueueNum              = 100
	nfqueueMaxPacketLen     = 0xFFFF
	nfqueueDefaultQueueSize = 128

	nfqueueConnMarkAccept = 1001
	nfqueueConnMarkDrop   = 1002

	nftFamily = "inet"
	nftTable  = "omgfw"
)

// nftRulesConfig is what the nftables rules are generated from.
type nftRulesConfig struct {
	Local      bool
	RST        bool
	Interfaces []string
	FailClosed bool
}

// nftChainPriority places the chains after the system's own filter chains
// (priority filter), whatever order the tables were loaded in: only what the
// firewall lets through is inspected, so a stream logged as let through was
// not dropped by the firewall in the same hook.
const nftChainPriority = "priority filter + 10"

func generateNftRules(config nftRulesConfig) (*nftTableSpec, error) {
	if config.Local && config.RST {
		return nil, errors.New("tcp rst is not supported in local mode")
	}
	for _, name := range config.Interfaces {
		if err := checkInterfaceName(name); err != nil {
			return nil, err
		}
	}
	table := &nftTableSpec{
		Family: nftFamily,
		Table:  nftTable,
	}
	table.Defines = append(table.Defines, fmt.Sprintf("define ACCEPT_CTMARK=%d", nfqueueConnMarkAccept))
	table.Defines = append(table.Defines, fmt.Sprintf("define DROP_CTMARK=%d", nfqueueConnMarkDrop))
	table.Defines = append(table.Defines, fmt.Sprintf("define QUEUE_NUM=%d", nfqueueNum))
	scoped := len(config.Interfaces) > 0
	if scoped {
		quoted := make([]string, len(config.Interfaces))
		for i, name := range config.Interfaces {
			quoted[i] = strconv.Quote(name)
		}
		table.Defines = append(table.Defines, fmt.Sprintf("define INTERFACES={ %s }", strings.Join(quoted, ", ")))
	}
	// outOfScope matches, in each chain, the packets that neither come from
	// nor go to one of the interfaces.
	var outOfScope []string
	if config.Local {
		table.Chains = []nftChainSpec{
			{Chain: "INPUT", Header: "type filter hook input " + nftChainPriority + "; policy accept;"},
			{Chain: "OUTPUT", Header: "type filter hook output " + nftChainPriority + "; policy accept;"},
		}
		outOfScope = []string{"iifname != $INTERFACES", "oifname != $INTERFACES"}
	} else {
		table.Chains = []nftChainSpec{
			{Chain: "FORWARD", Header: "type filter hook forward " + nftChainPriority + "; policy accept;"},
		}
		outOfScope = []string{"iifname != $INTERFACES oifname != $INTERFACES"}
	}
	queue := "counter queue num $QUEUE_NUM"
	if !config.FailClosed {
		// Let packets pass while no program listens on the queue
		queue += " bypass"
	}
	for i := range table.Chains {
		c := &table.Chains[i]
		if scoped {
			// Leave everything else alone, before any other rule sees it
			c.Rules = append(c.Rules, outOfScope[i]+" accept")
		}
		c.Rules = append(c.Rules, "meta mark $ACCEPT_CTMARK ct mark set $ACCEPT_CTMARK") // Bypass protected connections
		c.Rules = append(c.Rules, "ct mark $ACCEPT_CTMARK counter accept")
		if config.RST {
			c.Rules = append(c.Rules, "ip protocol tcp ct mark $DROP_CTMARK counter reject with tcp reset")
		}
		c.Rules = append(c.Rules, "ct mark $DROP_CTMARK counter drop")
		c.Rules = append(c.Rules, queue)
	}
	return table, nil
}

// checkInterfaceName accepts the interface names that can be written into the
// rules as they are: 1 to 15 letters, digits, '_', '-' and '.'. The kernel
// allows a few more characters, which have a meaning in an nftables rule.
func checkInterfaceName(name string) error {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return fmt.Errorf("invalid interface name %q: only letters, digits, '_', '-' and '.' are supported", name)
		}
	}
	return nil
}

var _ PacketIO = (*nfqueuePacketIO)(nil)

var errNotNFQueuePacket = errors.New("not an NFQueue packet")

type nfqueuePacketIO struct {
	n     *nfqueue.Nfqueue
	rules nftRulesConfig
	rSet  bool // whether the nftables rules have been set
	ids   packetIDs

	status *os.File // the kernel's status file when the program was started with it open

	protectedDialer *net.Dialer
}

type NFQueuePacketIOConfig struct {
	QueueSize   uint32
	ReadBuffer  int
	WriteBuffer int
	Local       bool
	RST         bool
	// Interfaces limits the packets that are queued to those received on or
	// sent to one of these interfaces. Empty means every interface.
	Interfaces []string
	// FailClosed makes the kernel drop the packets it would queue while no
	// program listens on the queue, instead of letting them pass. The rules
	// then stay in place when the packet IO is closed, so that the traffic
	// stays blocked until the program runs again or the table is deleted
	// ("nft delete table inet omgfw").
	FailClosed bool
}

func NewNFQueuePacketIO(config NFQueuePacketIOConfig) (PacketIO, error) {
	if config.QueueSize == 0 {
		config.QueueSize = nfqueueDefaultQueueSize
	}
	rules := nftRulesConfig{
		Local:      config.Local,
		RST:        config.RST,
		Interfaces: config.Interfaces,
		FailClosed: config.FailClosed,
	}
	// Find a mistake in the configuration before anything is opened
	if _, err := generateNftRules(rules); err != nil {
		return nil, err
	}
	if err := nftCheck(); err != nil {
		return nil, fmt.Errorf("the rules are set with nftables, and its nft command was not found: %w", err)
	}
	n, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      nfqueueNum,
		MaxPacketLen: nfqueueMaxPacketLen,
		MaxQueueLen:  config.QueueSize,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagConntrack,
	})
	if err != nil {
		return nil, err
	}
	if config.ReadBuffer > 0 {
		err = n.Con.SetReadBuffer(config.ReadBuffer)
		if err != nil {
			_ = n.Close()
			return nil, err
		}
	}
	if config.WriteBuffer > 0 {
		err = n.Con.SetWriteBuffer(config.WriteBuffer)
		if err != nil {
			_ = n.Close()
			return nil, err
		}
	}
	return &nfqueuePacketIO{
		n:      n,
		rules:  rules,
		status: inheritedFile(nfqueueStatusName, os.Getenv, os.Getpid()),
		protectedDialer: &net.Dialer{
			Control: func(network, address string, c syscall.RawConn) error {
				var err error
				cErr := c.Control(func(fd uintptr) {
					err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, nfqueueConnMarkAccept)
				})
				if cErr != nil {
					return cErr
				}
				return err
			},
		},
	}, nil
}

func (n *nfqueuePacketIO) Register(ctx context.Context, cb PacketCallback) error {
	err := n.n.RegisterWithErrorFunc(ctx,
		func(a nfqueue.Attribute) int {
			if a.PacketID != nil {
				n.ids.see(*a.PacketID)
			}
			if ok, verdict := n.packetAttributeSanityCheck(a); !ok {
				if a.PacketID != nil {
					_ = n.n.SetVerdict(*a.PacketID, verdict)
				}
				return 0
			}
			p := &nfqueuePacket{
				id:       *a.PacketID,
				streamID: ctIDFromCtBytes(*a.Ct),
				reply:    a.CtInfo != nil && isReply(*a.CtInfo),
				data:     *a.Payload,
			}
			return okBoolToInt(cb(p, nil))
		},
		func(e error) int {
			if opErr := (*netlink.OpError)(nil); errors.As(e, &opErr) {
				if errors.Is(opErr.Err, unix.ENOBUFS) {
					// The socket's buffer was full; packetIDs counts what was lost
					return 0
				}
			}
			return okBoolToInt(cb(nil, e))
		})
	if err != nil {
		return err
	}
	if !n.rSet {
		err = n.setupNft(false)
		if err != nil {
			return err
		}
		n.rSet = true
	}
	return nil
}

func (n *nfqueuePacketIO) packetAttributeSanityCheck(a nfqueue.Attribute) (ok bool, verdict int) {
	if a.PacketID == nil {
		// Re-inject to NFQUEUE is actually not possible in this condition
		return false, -1
	}
	if a.Payload == nil || len(*a.Payload) < 20 {
		// 20 is the minimum possible size of an IP packet
		return false, nfqueue.NfDrop
	}
	if a.Ct == nil {
		// Multicast packets may not have a conntrack, but only appear in local mode
		if n.rules.Local {
			return false, nfqueue.NfAccept
		}
		return false, nfqueue.NfDrop
	}
	return true, -1
}

func (n *nfqueuePacketIO) SetVerdict(p Packet, v Verdict, newPacket []byte) error {
	nP, ok := p.(*nfqueuePacket)
	if !ok {
		return &ErrInvalidPacket{Err: errNotNFQueuePacket}
	}
	switch v {
	case VerdictAccept:
		return n.n.SetVerdict(nP.id, nfqueue.NfAccept)
	case VerdictAcceptModify:
		return n.n.SetVerdictModPacket(nP.id, nfqueue.NfAccept, newPacket)
	case VerdictAcceptStream:
		return n.n.SetVerdictWithConnMark(nP.id, nfqueue.NfAccept, nfqueueConnMarkAccept)
	case VerdictDrop:
		return n.n.SetVerdict(nP.id, nfqueue.NfDrop)
	case VerdictDropStream:
		return n.n.SetVerdictWithConnMark(nP.id, nfqueue.NfDrop, nfqueueConnMarkDrop)
	default:
		// Invalid verdict, ignore for now
		return nil
	}
}

// nfqueueStatusFile has a line of numbers for each queue: queue, port of the
// program, packets waiting, copy mode, copy range, packets dropped because the
// queue was full, packets dropped because the socket was, last packet's ID, 1.
// Only root may open it, or a program with CAP_DAC_READ_SEARCH. A program that
// runs as another user can be handed it open by what starts it, in the way of
// systemd's socket activation (sd_listen_fds), under the name nfqueueStatusName:
//
//	OpenFile=/proc/net/netfilter/nfnetlink_queue:nfqueue-status:read-only,graceful
const (
	nfqueueStatusFile = "/proc/net/netfilter/nfnetlink_queue"
	nfqueueStatusName = "nfqueue-status"
)

// inheritedFile returns the file that the program was started with under name,
// nil when there is none. The environment is systemd's: LISTEN_PID is this
// process, LISTEN_FDS counts the files from descriptor 3 on, and LISTEN_FDNAMES
// has their names with colons between.
func inheritedFile(name string, getenv func(string) string, pid int) *os.File {
	if p, err := strconv.Atoi(getenv("LISTEN_PID")); err != nil || p != pid {
		return nil
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	if err != nil {
		return nil
	}
	for i, have := range strings.Split(getenv("LISTEN_FDNAMES"), ":") {
		if have == name && i < n {
			syscall.CloseOnExec(3 + i) // not for the nft command to inherit
			return os.NewFile(uintptr(3+i), name)
		}
	}
	return nil
}

// readStatus reads the status file: the one handed over, from its beginning
// each time, or else the one in /proc.
func readStatus(inherited *os.File) (string, error) {
	if inherited == nil {
		status, err := os.ReadFile(nfqueueStatusFile)
		return string(status), err
	}
	buf := make([]byte, 16<<10) // a line a queue, each under 100 bytes
	n, err := inherited.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, goio.EOF) {
		return "", err
	}
	return string(buf[:n]), nil
}

var _ DropCounter = (*nfqueuePacketIO)(nil)

func (n *nfqueuePacketIO) Dropped() (socket, queue uint64, err error) {
	socket = n.ids.missing.Load()
	status, err := readStatus(n.status)
	if err != nil {
		return socket, 0, err
	}
	queue, err = parseNFQueueStatus(status)
	return socket, queue, err
}

func parseNFQueueStatus(status string) (queueFull uint64, err error) {
	for line := range strings.Lines(status) {
		if f := strings.Fields(line); len(f) > 5 && f[0] == strconv.Itoa(nfqueueNum) {
			return strconv.ParseUint(f[5], 10, 64)
		}
	}
	return 0, fmt.Errorf("queue %d is not in %s", nfqueueNum, nfqueueStatusFile)
}

// packetIDs counts the packets that never arrived. The kernel numbers the
// packets of a queue from 1, before it hands them to the program's socket, and
// drops those that find its buffer full: their numbers are missing.
type packetIDs struct {
	last    uint32
	missing atomic.Uint64
}

func (p *packetIDs) see(id uint32) {
	if gap := id - p.last; gap > 1 && gap < 1<<31 {
		p.missing.Add(uint64(gap - 1))
	}
	p.last = id
}

func (n *nfqueuePacketIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.protectedDialer.DialContext(ctx, network, address)
}

func (n *nfqueuePacketIO) Close() error {
	n.removeRules()
	return n.n.Close()
}

// removeRules takes the rules away when the packet IO is closed, unless it
// fails closed: then they stay, and the kernel drops what they would queue.
func (n *nfqueuePacketIO) removeRules() {
	if n.rSet && !n.rules.FailClosed {
		_ = n.setupNft(true)
	}
	n.rSet = false
}

func (n *nfqueuePacketIO) setupNft(remove bool) error {
	rules, err := generateNftRules(n.rules)
	if err != nil {
		return err
	}
	if remove {
		return nftDelete(nftFamily, nftTable)
	}
	// Replace whatever table an earlier run left, in the same transaction as
	// the new one is added, so that no packet passes between the two.
	return nftAdd(fmt.Sprintf("table %s %s\ndelete table %s %s\n%s",
		nftFamily, nftTable, nftFamily, nftTable, rules.String()))
}

var _ Packet = (*nfqueuePacket)(nil)

type nfqueuePacket struct {
	id       uint32
	streamID uint32
	reply    bool
	data     []byte
}

func (p *nfqueuePacket) StreamID() uint32 {
	return p.streamID
}

func (p *nfqueuePacket) Reply() bool {
	return p.reply
}

func (p *nfqueuePacket) Data() []byte {
	return p.data
}

// isReply reads what connection tracking says of a packet, the kernel's enum
// ip_conntrack_info: 3 and 4 are an established and a related connection's
// packets in the direction opposite to its first; 0 to 2 are in the first's.
func isReply(ctInfo uint32) bool {
	return ctInfo == 3 || ctInfo == 4
}

func okBoolToInt(ok bool) int {
	if ok {
		return 0
	} else {
		return 1
	}
}

func nftCheck() error {
	_, err := exec.LookPath("nft")
	if err != nil {
		return err
	}
	return nil
}

// nftRun runs the nft command. Tests replace it.
var nftRun = func(input string, args ...string) error {
	cmd := exec.Command("nft", args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) > 0 {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return err
}

func nftAdd(input string) error {
	return nftRun(input, "-f", "-")
}

func nftDelete(family, table string) error {
	return nftRun("", "delete", "table", family, table)
}

type nftTableSpec struct {
	Defines       []string
	Family, Table string
	Chains        []nftChainSpec
}

func (t *nftTableSpec) String() string {
	chains := make([]string, 0, len(t.Chains))
	for _, c := range t.Chains {
		chains = append(chains, c.String())
	}

	return fmt.Sprintf(`
%s

table %s %s {
%s
}
`, strings.Join(t.Defines, "\n"), t.Family, t.Table, strings.Join(chains, ""))
}

type nftChainSpec struct {
	Chain  string
	Header string
	Rules  []string
}

func (c *nftChainSpec) String() string {
	return fmt.Sprintf(`
  chain %s {
    %s
    %s
  }
`, c.Chain, c.Header, strings.Join(c.Rules, "\n\x20\x20\x20\x20"))
}

func ctIDFromCtBytes(ct []byte) uint32 {
	ctAttrs, err := netlink.UnmarshalAttributes(ct)
	if err != nil {
		return 0
	}
	for _, attr := range ctAttrs {
		if attr.Type == 12 { // CTA_ID
			return binary.BigEndian.Uint32(attr.Data)
		}
	}
	return 0
}
