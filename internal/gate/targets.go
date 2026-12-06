package gate

import (
	"bufio"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/CurtisD4q/min-base/values"
	"github.com/CurtisD4q/min-tools/scope"
)

// networkTools reach other machines even when nothing else says so.
var networkTools = map[string]bool{
	"curl": true, "wget": true, "ssh": true, "scp": true, "sftp": true, "rsync": true, "nc": true, "ncat": true,
	"netcat": true, "socat": true, "telnet": true, "ftp": true, "ping": true, "ping6": true, "traceroute": true,
	"tracepath": true, "mtr": true, "dig": true, "host": true, "nslookup": true, "whois": true, "nmap": true,
	"masscan": true, "zmap": true, "nikto": true, "gobuster": true, "ffuf": true, "dirb": true, "sqlmap": true,
	"hydra": true, "medusa": true, "wfuzz": true, "httpx": true, "http": true, "openssl": true, "sslscan": true,
	"testssl.sh": true, "smbclient": true, "rpcclient": true, "enum4linux": true, "snmpwalk": true, "ldapsearch": true,
	"arping": true, "hping3": true, "fping": true, "wpscan": true, "nuclei": true, "amass": true, "subfinder": true,
}

// Network reports whether a program, by its name, reaches other machines.
func Network(program string) bool { return networkTools[filepath.Base(program)] }

// listFlags are the options that name a file of targets, by program.
var listFlags = map[string][]string{
	"nmap": {"-iL"}, "masscan": {"-iL"}, "nuclei": {"-l", "-list"}, "httpx": {"-l", "-list"},
	"fping": {"-f", "--file"}, "wget": {"-i", "--input-file"}, "subfinder": {"-dL"},
}

// Limits on a file of targets: past these cairn does not vouch for it.
const (
	maxListBytes   = 1 << 20
	maxListTargets = 20000
)

// Target is one machine, network or set of machines a command names.
type Target struct {
	Text  string
	Value values.Value // zero when the target is a span
	// Lo and Hi bound a set of addresses written in a scanner's own form
	// (192.168.1.*, 10.0.0.1-50). The set is in scope when one rule
	// covers both ends.
	Lo, Hi netip.Addr
	// From is the file the target was read from, if it was.
	From string
}

func (t Target) span() bool { return t.Lo.IsValid() }

// check judges one target against the rules.
func (t Target) check(rules []string) scope.Status {
	if !t.span() {
		return scope.Check(rules, t.Value).Status
	}
	lo := values.Value{Kind: values.IP, Text: t.Lo.String()}
	hi := values.Value{Kind: values.IP, Text: t.Hi.String()}
	if scope.Check(rules, lo).Status == scope.NoScope {
		return scope.NoScope
	}
	for _, r := range rules {
		one := []string{r}
		if scope.Check(one, lo).Status == scope.InScope && scope.Check(one, hi).Status == scope.InScope {
			return scope.InScope
		}
	}
	return scope.OutScope
}

// Found is what a command line names.
type Found struct {
	Targets []Target
	// Unknown are words that look like targets but that cairn cannot
	// read, so cannot judge.
	Unknown []string
}

// Targets finds the machines a command names: addresses, networks, names
// and web addresses among its arguments, in --option=value, joined to a
// short option (-xhttp://…), in a scanner's own forms (192.168.1.*,
// 10.0.0.1-50, 10.0.0.5,9, an address as one number), and in a file of
// targets (nmap -iL). A file that exists here is not a machine.
func Targets(argv []string) Found {
	var f Found
	if len(argv) == 0 {
		return f
	}
	seen := map[string]bool{}
	add := func(t Target) {
		if !seen[t.Text] {
			seen[t.Text] = true
			f.Targets = append(f.Targets, t)
		}
	}
	lists := listFlags[filepath.Base(argv[0])]
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		// A file of targets: every line is a target.
		if file, used, ok := listFile(lists, args, i); ok {
			i += used
			ts, unknown := readList(file)
			for _, t := range ts {
				add(t)
			}
			f.Unknown = append(f.Unknown, unknown...)
			continue
		}
		cand := arg
		if strings.HasPrefix(arg, "-") {
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				cand = arg[eq+1:]
			} else if t, ok := joined(arg); ok {
				add(t)
				continue
			} else {
				continue
			}
		}
		if at := strings.LastIndexByte(cand, '@'); at > 0 && !strings.Contains(cand, "://") {
			cand = cand[at+1:] // user@host
		}
		if c := strings.IndexByte(cand, ':'); c > 0 && !strings.Contains(cand, "://") {
			if _, ok := values.Parse(cand); !ok {
				cand = cand[:c] // host:path (scp, rsync)
			}
		}
		if cand == "" || seen[cand] {
			continue
		}
		t, known := one(cand)
		// A word that could be a name is a file if there is one called
		// that here (notes.txt). An address is an address whatever files
		// there are.
		if !known || (!t.span() && t.Value.Kind == values.Domain) {
			if _, err := os.Stat(cand); err == nil {
				continue
			}
		}
		switch {
		case known:
			add(t)
		case addressLike(cand):
			f.Unknown = append(f.Unknown, cand)
		}
	}
	return f
}

// one reads a single word as a target.
func one(s string) (Target, bool) {
	// A scanner's own forms first: 10.0.0.1-50 and 0x08080808 would
	// otherwise read as names.
	if lo, hi, ok := span(s); ok {
		return Target{Text: s, Lo: lo, Hi: hi}, true
	}
	if a, ok := numberAddr(s); ok {
		return Target{Text: s, Value: values.Value{Kind: values.IP, Text: a.String()}}, true
	}
	if v, ok := values.Parse(s); ok {
		switch v.Kind {
		case values.IP, values.Range, values.Domain, values.Host, values.URL, values.Endpoint:
			return Target{Text: v.Text, Value: v}, true
		}
	}
	return Target{}, false
}

// joined reads a value written against a short option, such as
// -xhttp://proxy:3128. Only forms that cannot be an ordinary option value
// are taken: a web address, an address, a network, a host and port.
func joined(arg string) (Target, bool) {
	if strings.HasPrefix(arg, "--") || len(arg) < 4 {
		return Target{}, false
	}
	v, ok := values.Parse(arg[2:])
	if !ok {
		return Target{}, false
	}
	switch v.Kind {
	case values.URL, values.IP, values.Range, values.Endpoint:
		return Target{Text: v.Text, Value: v}, true
	}
	return Target{}, false
}

// span reads a scanner's octet form: four parts, each a number, a range
// (1-50), a list (5,9) or *. It returns the lowest and highest address.
func span(s string) (lo, hi netip.Addr, ok bool) {
	if !strings.ContainsAny(s, "*-,") {
		return lo, hi, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return lo, hi, false
	}
	var l, h [4]byte
	for i, p := range parts {
		min, max := 255, 0
		for _, item := range strings.Split(p, ",") {
			a, b, ok := octets(item)
			if !ok {
				return lo, hi, false
			}
			if a < min {
				min = a
			}
			if b > max {
				max = b
			}
		}
		l[i], h[i] = byte(min), byte(max)
	}
	return netip.AddrFrom4(l), netip.AddrFrom4(h), true
}

func octets(item string) (a, b int, ok bool) {
	if item == "*" || item == "-" {
		return 0, 255, true
	}
	from, to, isRange := strings.Cut(item, "-")
	a, b = 0, 255
	var err error
	if from != "" {
		if a, err = strconv.Atoi(from); err != nil {
			return 0, 0, false
		}
	}
	if !isRange {
		b = a
	} else if to != "" {
		if b, err = strconv.Atoi(to); err != nil {
			return 0, 0, false
		}
	}
	return a, b, a >= 0 && b <= 255 && a <= b
}

// numberAddr reads an address written as one number (134744072 or
// 0x08080808 is 8.8.8.8). Small numbers are left alone: they are ports,
// counts and timeouts.
func numberAddr(s string) (netip.Addr, bool) {
	var n uint64
	var err error
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok && len(h) == 8 {
		n, err = strconv.ParseUint(h, 16, 32)
	} else if strings.Trim(s, "0123456789") == "" && len(s) >= 8 {
		n, err = strconv.ParseUint(s, 10, 32)
		if err == nil && n < 1<<24 {
			return netip.Addr{}, false
		}
	} else {
		return netip.Addr{}, false
	}
	if err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b), true
}

// addressLike reports whether a word cairn could not read still looks
// like an address or a set of them: four dotted parts made of digits and
// a scanner's marks. Such a word must not be waved through.
func addressLike(s string) bool {
	if strings.Count(s, ".") != 3 {
		return false
	}
	return strings.Trim(s, "0123456789.*-,/") == ""
}

// listFile reports whether args[i] names a file of targets, and how many
// further words it used.
func listFile(flags, args []string, i int) (file string, used int, ok bool) {
	for _, f := range flags {
		if args[i] == f && i+1 < len(args) {
			return args[i+1], 1, true
		}
		if v, found := strings.CutPrefix(args[i], f+"="); found {
			return v, 0, true
		}
	}
	return "", 0, false
}

// readList reads a file of targets. Anything it cannot read as a target
// comes back as unknown, as does a file it cannot open or one too large
// to vouch for.
func readList(path string) (ts []Target, unknown []string) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxListBytes {
		return nil, []string{path}
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, []string{path}
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		for _, w := range strings.Fields(line) {
			if len(ts) >= maxListTargets {
				return ts, append(unknown, path)
			}
			if t, ok := one(w); ok {
				t.From = path
				ts = append(ts, t)
			} else {
				unknown = append(unknown, w)
			}
		}
	}
	if sc.Err() != nil {
		unknown = append(unknown, path)
	}
	return ts, unknown
}

// asksNothing reports whether a command only asks the program about
// itself (its help or version), so it reaches no machine.
func asksNothing(argv []string) bool {
	for _, a := range argv[1:] {
		switch a {
		case "-h", "--help", "-?", "help", "-V", "--version", "version":
		default:
			return false
		}
	}
	return true
}
