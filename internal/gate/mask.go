package gate

import (
	"path/filepath"
	"regexp"
	"strings"
)

// masked stands in for a secret wherever a command is written down.
const masked = "••••••"

var (
	// secretName matches the options whose value is a secret whatever
	// the program: --password, --token, --api-key, …
	secretName = regexp.MustCompile(`(?i)^--?(pass(word|wd|phrase)?|pw|token|secret|api[-_]?key|auth[-_]?token|access[-_]?token|bearer|private[-_]?key)$`)
	// userInfo is the password in scheme://user:password@host.
	userInfo = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*://[^/:@\s]+:)[^@/\s]+@`)
	// secretHeader is a request header that carries a credential.
	secretHeader = regexp.MustCompile(`(?i)^((proxy-)?authorization|cookie|x-api-key|x-auth-token)\s*:`)
	// userFlags take user:password, in the programs that have them.
	// Elsewhere -u is often a target (nuclei -u host:port), which must be
	// read, not masked.
	userFlags = map[string]map[string]bool{
		"curl": {"-u": true, "--user": true, "--proxy-user": true, "-U": true},
	}
)

// Mask returns argv as it may be written to the log: values that are
// secrets are replaced. secretFlags are options this program is known to
// take a secret after (from its description); the common ones are known
// already. The command that runs is not changed.
func Mask(argv []string, secretFlags []string) []string {
	isSecret := func(flag string) bool {
		if secretName.MatchString(flag) {
			return true
		}
		for _, f := range secretFlags {
			if f == flag {
				return true
			}
		}
		return false
	}
	out := make([]string, len(argv))
	var users map[string]bool
	if len(argv) > 0 {
		users = userFlags[filepath.Base(argv[0])]
	}
	hide, user := false, false
	for i, a := range argv {
		switch {
		case i == 0:
			out[i] = a
		case hide:
			out[i], hide = masked, false
		case user:
			out[i], user = maskAfterColon(a), false
		case isSecret(a):
			out[i], hide = a, true
		case users[a]:
			out[i], user = a, true
		default:
			out[i] = maskWord(a, isSecret, users)
		}
	}
	return out
}

func maskWord(a string, isSecret func(string) bool, users map[string]bool) string {
	if flag, _, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
		if isSecret(flag) {
			return flag + "=" + masked
		}
		if users[flag] {
			return flag + "=" + maskAfterColon(a[len(flag)+1:])
		}
	}
	if loc := secretHeader.FindStringIndex(a); loc != nil {
		return a[:loc[1]] + " " + masked
	}
	return hideUserInfo(a)
}

// hideUserInfo masks the password in a web address that carries one.
func hideUserInfo(s string) string { return userInfo.ReplaceAllString(s, "${1}"+masked+"@") }

func maskAfterColon(a string) string {
	if user, _, ok := strings.Cut(a, ":"); ok {
		return user + ":" + masked
	}
	return a
}
