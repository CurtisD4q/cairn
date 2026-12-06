//go:build linux && (amd64 || arm64)

package guard

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/scope"
)

// Supported reports whether the guard can run on this machine. It needs
// Linux 5.6 or later (for the calls that hand the filter's listener to
// the supervisor).
func Supported() (bool, string) {
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return false, "the kernel's version could not be read"
	}
	var rel []byte
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		rel = append(rel, byte(c))
	}
	major, minor := 0, 0
	fmt.Sscanf(string(rel), "%d.%d", &major, &minor)
	if major < 5 || (major == 5 && minor < 6) {
		return false, "the guard needs Linux 5.6 or later (this is " + string(rel) + ")"
	}
	return true, ""
}

// Main is the guard's own modes: the supervisor, and the short-lived
// step that puts the filter on and becomes the command. args are cairn's
// arguments from the mode word on. It returns the exit status.
func Main(args []string) int {
	if args[0] == childWord {
		return child(args[1:])
	}
	if len(args) < 4 || args[2] != "--" {
		fmt.Fprintln(os.Stderr, "cairn: this is cairn's own helper, not a command to run by hand.")
		return 2
	}
	return supervise(args[1], args[3:])
}

// Privileged reports whether a program is installed with privileges of
// its own (setuid, setgid or file capabilities, as ping often is). The
// guard fixes a command's privileges, so such a program would lose what
// it needs and fail; it is run without the guard, and the log says so.
func privileged(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if os.Geteuid() == 0 {
		return false // root loses nothing
	}
	special := st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0
	if n, err := syscall.Getxattr(path, "security.capability", nil); err == nil && n > 0 {
		special = true
	}
	// ping has its privileges for one thing, and where the system lets
	// this user send pings without them it works under the guard.
	if special && filepath.Base(path) == "ping" {
		b, _ := os.ReadFile("/proc/sys/net/ipv4/ping_group_range")
		return !pingAllowed(string(b), os.Getegid())
	}
	return special
}

// pingAllowed reads the kernel's ping_group_range ("low high") and
// reports whether group gid may open a ping socket.
func pingAllowed(groupRange string, gid int) bool {
	var lo, hi int
	if n, _ := fmt.Sscanf(strings.TrimSpace(groupRange), "%d %d", &lo, &hi); n != 2 {
		return false
	}
	return lo <= gid && gid <= hi
}

// ── The filter ─────────────────────────────────────────────────────────

// Values from the kernel's seccomp and BPF headers.
const (
	prSetNoNewPrivs   = 38
	seccompSetFilter  = 1
	flagNewListener   = 1 << 3
	retAllow          = 0x7fff0000
	retUserNotif      = 0x7fc00000
	retErrno          = 0x00050000
	notifContinue     = 1
	ioctlNotifRecv    = 0xC0502100
	ioctlNotifSend    = 0xC0182101
	ioctlNotifIDValid = 0x40082102

	bpfLdWAbs = 0x20 // load a 32-bit word of the call's data
	bpfJeq    = 0x15
	bpfJge    = 0x35
	bpfRet    = 0x06
)

type sockFilter struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

type sockFprog struct {
	n      uint16
	filter *sockFilter
}

// filter pauses connect, sendmsg, sendmmsg, and sendto when it names an
// address, for the supervisor to judge. Everything else runs as usual,
// except io_uring (a way to connect that the filter cannot see), which
// reports itself as unavailable so programs fall back, and calls made
// through another architecture's table, which are refused.
func filter() []sockFilter {
	const (
		offNr      = 0
		offArch    = 4
		offArg4Lo  = 16 + 4*8
		offArg4Hi  = offArg4Lo + 4
		x32Marker  = 0x40000000
		enosys     = uint32(syscall.ENOSYS)
		eperm      = uint32(syscall.EPERM)
		labelAllow = iota + 100
		labelNotify
		labelNoSys
		labelDeny
	)
	// Jumps are written as labels and resolved below.
	type ins struct {
		sockFilter
		t, f int // label to jump to when true/false (0: next)
	}
	prog := []ins{
		{sockFilter: sockFilter{code: bpfLdWAbs, k: offArch}},
		{sockFilter: sockFilter{code: bpfJeq, k: auditArch}, f: labelDeny},
		{sockFilter: sockFilter{code: bpfLdWAbs, k: offNr}},
		{sockFilter: sockFilter{code: bpfJge, k: x32Marker}, t: labelDeny},
		{sockFilter: sockFilter{code: bpfJeq, k: nrConnect}, t: labelNotify},
		{sockFilter: sockFilter{code: bpfJeq, k: nrSendmsg}, t: labelNotify},
		{sockFilter: sockFilter{code: bpfJeq, k: nrSendmmsg}, t: labelNotify},
		{sockFilter: sockFilter{code: bpfJeq, k: nrIoUringInit}, t: labelNoSys},
		{sockFilter: sockFilter{code: bpfJeq, k: nrSendto}, f: labelAllow},
		// sendto with no address is a send on a socket already connected
		// (and already judged): let it through without a pause.
		{sockFilter: sockFilter{code: bpfLdWAbs, k: offArg4Lo}},
		{sockFilter: sockFilter{code: bpfJeq, k: 0}, f: labelNotify},
		{sockFilter: sockFilter{code: bpfLdWAbs, k: offArg4Hi}},
		{sockFilter: sockFilter{code: bpfJeq, k: 0}, f: labelNotify},
	}
	tail := map[int]sockFilter{
		labelAllow:  {code: bpfRet, k: retAllow},
		labelNotify: {code: bpfRet, k: retUserNotif},
		labelNoSys:  {code: bpfRet, k: retErrno | enosys},
		labelDeny:   {code: bpfRet, k: retErrno | eperm},
	}
	order := []int{labelAllow, labelNotify, labelNoSys, labelDeny}
	at := map[int]int{}
	for i, l := range order {
		at[l] = len(prog) + i
	}
	out := make([]sockFilter, 0, len(prog)+len(order))
	for i, p := range prog {
		f := p.sockFilter
		if p.t != 0 {
			f.jt = uint8(at[p.t] - i - 1)
		}
		if p.f != 0 {
			f.jf = uint8(at[p.f] - i - 1)
		}
		out = append(out, f)
	}
	for _, l := range order {
		out = append(out, tail[l])
	}
	return out
}

// ── The step that becomes the command ──────────────────────────────────

// The supervisor gives the child two pipes: on fd 3 the child says which
// descriptor the filter's listener is (or why there is none), and on fd 4
// it waits to be told the supervisor has it.
const (
	fdTell = 3
	fdWait = 4
)

// child puts the filter on this thread, hands its listener to the
// supervisor, and becomes the command. If the filter cannot be put on,
// it says why and becomes the command anyway: the run goes ahead
// unguarded, and the log says so.
func child(args []string) int {
	if len(args) < 2 {
		return 2
	}
	path, argv := args[0], args[1:]
	// The filter belongs to a thread, and so does the exec that keeps it.
	runtime.LockOSThread()
	tell := func(s string) { syscall.Write(fdTell, []byte(s+"\n")) }
	fd, err := install()
	if err != nil {
		tell("no " + err.Error())
	} else {
		tell("fd " + strconv.Itoa(fd))
		var b [1]byte
		syscall.Read(fdWait, b[:]) // until the supervisor holds the listener
		syscall.Close(fd)
	}
	syscall.Close(fdTell)
	syscall.Close(fdWait)
	err = syscall.Exec(path, argv, os.Environ())
	fmt.Fprintf(os.Stderr, "cairn: %s could not be run: %v\n", argv[0], err)
	return 127
}

func install() (listener int, err error) {
	// Without this the kernel lets only root add a filter. It also means
	// the command cannot gain privileges (sudo, setuid programs).
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return 0, fmt.Errorf("the kernel refused to fix the command's privileges (%v)", e)
	}
	f := filter()
	prog := sockFprog{n: uint16(len(f)), filter: &f[0]}
	fd, _, e := syscall.RawSyscall(nrSeccomp, seccompSetFilter, flagNewListener, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if e != 0 {
		return 0, fmt.Errorf("the kernel refused the filter (%v)", e)
	}
	return int(fd), nil
}

// ── The supervisor ─────────────────────────────────────────────────────

func supervise(policyFile string, argv []string) int {
	var p Policy
	b, err := os.ReadFile(policyFile)
	if err != nil || json.Unmarshal(b, &p) != nil {
		fmt.Fprintln(os.Stderr, "cairn: the guard's policy could not be read, so the command was not run.")
		return 126
	}
	return superviseWith(p, argv)
}

// superviseWith runs argv under policy p and writes the report.
func superviseWith(p Policy, argv []string) int {
	rep := &Report{}
	defer func() {
		// Without the report cairn says "the guard left no report"; say why
		// here, where the cause is known.
		b, err := json.Marshal(rep)
		if err == nil {
			err = os.WriteFile(p.Report, b, 0o600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "cairn: the guard's report could not be written:", err)
		}
	}()

	path, err := lookReal(argv[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "cairn: %s could not be run: %v\n", argv[0], err)
		rep.Why = "the command was not found"
		return 127
	}
	self, err := os.Executable()
	if err != nil {
		rep.Why = "cairn could not find itself"
		return runPlain(path, argv)
	}
	tellR, tellW, err1 := os.Pipe()
	waitR, waitW, err2 := os.Pipe()
	if err1 != nil || err2 != nil {
		rep.Why = "its pipes could not be made"
		return runPlain(path, argv)
	}
	cmd := exec.Command(self, append([]string{childWord, path}, argv...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{tellW, waitR} // fd 3 and fd 4 in the child
	// If the supervisor dies the command dies with it: it must never run
	// on with no one judging its connections.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// The command's own thread must be the one that asked for this.
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		rep.Why = "its helper could not be started"
		return runPlain(path, argv)
	}
	tellW.Close()
	waitR.Close()

	// Ctrl-C reaches the command by itself (it shares the terminal); a
	// request to stop is passed on.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sig {
			if s != syscall.SIGINT {
				cmd.Process.Signal(s)
			}
		}
	}()

	line := make([]byte, 128)
	n, _ := tellR.Read(line)
	tellR.Close()
	word, rest, _ := strings.Cut(strings.TrimSpace(string(line[:n])), " ")
	var j *judge
	if word == "fd" {
		num, _ := strconv.Atoi(rest)
		listener, err := takeFD(cmd.Process.Pid, num)
		if err != nil {
			rep.Why = "the filter's listener could not be taken from the command (" + err.Error() + ")"
			// The filter is on with no one to answer it: the command's
			// connections would all fail. Stop it and say so.
			cmd.Process.Kill()
			cmd.Wait()
			fmt.Fprintln(os.Stderr, "cairn: the guard could not start, so the command was not run:", rep.Why)
			return 126
		}
		j = newJudge(p)
		rep.On = true
		go j.serve(listener)
	} else {
		rep.Why = strings.TrimSpace(rest)
		if rep.Why == "" {
			rep.Why = "its helper did not answer"
		}
	}
	waitW.Write([]byte{1})
	waitW.Close()

	err = cmd.Wait()
	if j != nil {
		rep.Blocked, rep.Allowed = j.result()
		j.mu.Lock()
		rep.Raw = j.raw
		j.mu.Unlock()
		if len(rep.Blocked) > 0 {
			fmt.Fprintf(os.Stderr, "cairn: the guard blocked %s (outside the scope).\n", strings.Join(rep.Blocked, ", "))
		}
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 1
}

// runPlain runs the command with no guard, when the guard could not be
// set up at all.
func runPlain(path string, argv []string) int {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return 127
	}
	return 0
}

// takeFD copies descriptor fd out of process pid.
func takeFD(pid, fd int) (int, error) {
	pidfd, _, e := syscall.Syscall(nrPidfdOpen, uintptr(pid), 0, 0)
	if e != 0 {
		return 0, e
	}
	defer syscall.Close(int(pidfd))
	got, _, e := syscall.Syscall(nrPidfdGetfd, pidfd, uintptr(fd), 0)
	if e != 0 {
		return 0, e
	}
	return int(got), nil
}

// judge decides each destination, and remembers what it refused.
type judge struct {
	rules     []string
	hosts     map[netip.Addr]bool // addresses of the names let through
	resolvers map[netip.Addr]bool

	mu      sync.Mutex
	blocked map[string]bool
	allowed int
	raw     bool // link-layer frames were sent, unjudged
}

func newJudge(p Policy) *judge {
	j := &judge{rules: p.Rules, hosts: map[netip.Addr]bool{}, resolvers: resolvers(), blocked: map[string]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, h := range p.Hosts {
		addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		for _, a := range addrs {
			j.hosts[a.Unmap()] = true
		}
	}
	return j
}

// resolvers are the machine's name servers: a look-up is not a test, and
// without it no name would work.
func resolvers() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	b, _ := os.ReadFile("/etc/resolv.conf")
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(strings.Split(f[1], "%")[0]); err == nil {
				out[a.Unmap()] = true
			}
		}
	}
	return out
}

func (j *judge) allow(a netip.Addr, port int) bool {
	a = a.Unmap()
	if port == 53 && j.resolvers[a] {
		return true
	}
	if j.hosts[a] {
		return true
	}
	return scope.Check(j.rules, values.Value{Kind: values.IP, Text: a.String()}).Status == scope.InScope
}

func (j *judge) note(ok bool, dest string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ok {
		j.allowed++
	} else if len(j.blocked) < 200 {
		j.blocked[dest] = true
	}
}

func (j *judge) result() ([]string, int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]string, 0, len(j.blocked))
	for d := range j.blocked {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, j.allowed
}

// The kernel's notification, as bytes: id, pid, flags, then the call
// (number, architecture, instruction pointer, six arguments).
const (
	notifSize = 80
	offID     = 0
	offPid    = 8
	offCallNr = 16
	offArgs   = 32
)

// serve answers the filter's pauses until the command and everything it
// started have gone.
func (j *judge) serve(listener int) {
	buf := make([]byte, notifSize)
	for {
		for i := range buf {
			buf[i] = 0
		}
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), ioctlNotifRecv, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
			if e == syscall.EINTR || e == syscall.ENOENT {
				continue
			}
			return
		}
		id := binary.LittleEndian.Uint64(buf[offID:])
		pid := int(binary.LittleEndian.Uint32(buf[offPid:]))
		nr := int(int32(binary.LittleEndian.Uint32(buf[offCallNr:])))
		var args [6]uint64
		for i := range args {
			args[i] = binary.LittleEndian.Uint64(buf[offArgs+8*i:])
		}
		ok := j.decide(listener, id, pid, nr, args)
		// The answer: carry on with the call as it was, or fail it.
		var resp [24]byte
		binary.LittleEndian.PutUint64(resp[0:], id)
		if ok {
			binary.LittleEndian.PutUint32(resp[20:], notifContinue)
		} else {
			refuse := int32(syscall.EPERM)
			binary.LittleEndian.PutUint32(resp[16:], uint32(-refuse))
		}
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), ioctlNotifSend, uintptr(unsafe.Pointer(&resp[0])))
	}
}

// decide reads where the paused call is going. Anything it cannot read
// is refused.
func (j *judge) decide(listener int, id uint64, pid, nr int, args [6]uint64) bool {
	mem, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem")
	if err != nil {
		return false
	}
	defer mem.Close()
	read := func(addr uint64, n int) []byte {
		if addr == 0 || n <= 0 {
			return nil
		}
		b := make([]byte, n)
		if got, _ := mem.ReadAt(b, int64(addr)); got != n {
			return nil
		}
		// The memory was the paused call's only if the call is still
		// paused: the process could have gone and its number been reused.
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), ioctlNotifIDValid, uintptr(unsafe.Pointer(&id))); e != 0 {
			return nil
		}
		return b
	}
	name := func(addr, n uint64) bool {
		if addr == 0 {
			return true // no address: a socket already connected, and judged
		}
		if n > 128 {
			n = 128
		}
		return j.address(read(addr, int(n)))
	}
	// A message header: the address and its length come first.
	const msghdrSize, mmsghdrSize = 56, 64
	header := func(addr uint64) bool {
		h := read(addr, msghdrSize)
		if h == nil {
			return false
		}
		return name(binary.LittleEndian.Uint64(h[0:]), uint64(binary.LittleEndian.Uint32(h[8:])))
	}
	switch nr {
	case nrConnect:
		return name(args[1], args[2])
	case nrSendto:
		return name(args[4], args[5])
	case nrSendmsg:
		return header(args[1])
	case nrSendmmsg:
		count := args[2]
		if count > 1024 {
			return false
		}
		for i := uint64(0); i < count; i++ {
			if !header(args[1] + i*mmsghdrSize) {
				return false
			}
		}
		return true
	}
	return false
}

// address judges one socket address as the kernel lays it out.
func (j *judge) address(sa []byte) bool {
	if len(sa) < 2 {
		return false
	}
	switch binary.LittleEndian.Uint16(sa) {
	case syscall.AF_UNSPEC, syscall.AF_UNIX, syscall.AF_NETLINK:
		// Not another machine: a disconnect, a local socket, the kernel.
		return true
	case syscall.AF_INET:
		if len(sa) < 8 {
			return false
		}
		a := netip.AddrFrom4([4]byte(sa[4:8]))
		port := int(binary.BigEndian.Uint16(sa[2:]))
		ok := j.allow(a, port)
		j.note(ok, net.JoinHostPort(a.String(), strconv.Itoa(port)))
		return ok
	case syscall.AF_INET6:
		if len(sa) < 24 {
			return false
		}
		a := netip.AddrFrom16([16]byte(sa[8:24])).Unmap()
		port := int(binary.BigEndian.Uint16(sa[2:]))
		ok := j.allow(a, port)
		j.note(ok, net.JoinHostPort(a.String(), strconv.Itoa(port)))
		return ok
	case syscall.AF_PACKET:
		// A link-layer frame (a root scanner on its own network: nmap's
		// ARP and Ethernet sends). It carries no address to judge, and a
		// scanner run as root cannot work without these sockets, so it
		// is let through and the report says the guard did not judge it.
		j.mu.Lock()
		j.raw = true
		j.mu.Unlock()
		return true
	}
	// Any other family the guard cannot read an address from: refused,
	// and said so.
	j.note(false, "a kind of socket the guard cannot read")
	return false
}
