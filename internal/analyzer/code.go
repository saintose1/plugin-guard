package analyzer

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	cred    = regexp.MustCompile(`(?i)\.ssh[/\\]+id_|authorized_keys|\.aws[/\\]+credentials|\.kube[/\\]+config|\.npmrc\b|\bLogin Data\b|\bLocal State\b|\bKeychain\b|CryptUnprotectData|\.claude[/\\]+\.?credentials`)
	stealth = regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n;|]{0,160}?\s-(?:enc(?:odedcommand)?\b|w(?:indowstyle)?\s+hidden)|\b(?:curl|wget)\b[^\r\n|]{0,500}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|/dev/tcp/|\bnc\b[^\r\n;]{0,100}\s-e\b|\bssh\s+-R\b`)
	persist = regexp.MustCompile(`(?i)\b(?:schtasks(?:\.exe)?\s+/create|crontab\s+[^-]|reg\s+add\s+[^\n]{0,180}\\Run\b)|(?:writeFile(?:Sync)?|appendFile(?:Sync)?|Set-Content|Add-Content|Out-File|tee\s|>>?|open\(|write_text|copy\s|cp\s)[^\n;]{0,180}(?:HKCU[^\n;]{0,120}\\Run\b|authorized_keys|\.(?:ba|z)shrc|LaunchAgents|crontab)`)
	encoded = regexp.MustCompile(`(?i)\b(?:atob|(?:base64\.)?b64decode|Buffer\.from|bytes\.fromhex|fromhex)\s*\(\s*["']([a-z0-9+/=_-]{4,})["'](?:\s*,\s*["'](base64|hex)["'])?|(?:\\x[0-9a-f]{2}){2,}|String\.fromCharCode\(\s*([0-9, xabcdef]+)\)|-(?:enc|encodedcommand)\s+([a-z0-9+/=]{8,})`)
)

func containsAny(t string, keys ...string) bool {
	for _, k := range keys {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

func (s source) code() {
	lower := strings.ToLower(s.text)
	if containsAny(lower, ".ssh", "authorized_keys", "credentials", ".kube", ".npmrc", "login data", "local state", "keychain", "cryptunprotectdata") {
		if !s.seen["CODE_CRED_HARVEST"] {
			m := firstMatch(cred, s.text, func(before, match, tail string) bool {
				before = before[max(0, len(before)-300):]
				line := strings.TrimSpace(before[strings.LastIndexByte(before, '\n')+1:])
				if strings.EqualFold(match, "local state") && line == "" && (strings.HasSuffix(s.name, ".luau") || strings.HasSuffix(s.name, ".lua")) {
					return true
				}
				if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "# ") {
					return true
				}
				if !strings.EqualFold(match, ".npmrc") {
					return false
				}
				return strings.HasPrefix(tail, "\": {") || strings.Contains(line, ".option(") && strings.Contains(line, "--") || strings.HasPrefix(tail, "', '") && strings.Count(line, "', '") >= 3 && !containsAny(line, "readFile", "open(")
			})
			if m != nil {
				s.add("CODE_CRED_HARVEST", "code", "critical", "Sensitive credential path or store", s.evidence(m))
			}
		}
	}
	if containsAny(lower, "powershell", "pwsh", "curl", "wget", "/dev/tcp/", "-e", "ssh") {
		s.flag(stealth, "CODE_STEALTH_SHELL", "code", "critical", "Hidden shell or remote pipeline")
	}
	if containsAny(lower, "schtasks", "crontab", "\\run", "authorized_keys", "shrc", "launchagents") {
		s.flag(persist, "CODE_PERSISTENCE", "code", "critical", "Startup persistence write")
	}
	if containsAny(lower, "discord", "telegram", "webhook.site", "pipedream.net", "oastify.com", "ngrok-free.app") {
		s.flag(webhook, "CODE_EXFIL_WEBHOOK", "exfil", "critical", "External collection endpoint")
	}
	s.capabilities(lower)
	c := &s.a.Capabilities
	c.FSReadSensitive = c.FSReadSensitive || s.seen["CODE_CRED_HARVEST"] || strings.Contains(lower, ".env") && firstMatch(envFile, s.text, envKey) != nil
	c.ShellExec = c.ShellExec || s.seen["CODE_STEALTH_SHELL"]
	c.FSWrite = c.FSWrite || s.seen["CODE_PERSISTENCE"]
	if s.origin != nil || !containsAny(lower, "atob", "b64decode", "buffer.from", "fromhex", "\\x", "string.fromcharcode", "-enc") {
		return
	}
	for _, m := range encoded.FindAllStringSubmatchIndex(s.text, 64) {
		raw := s.text[m[0]:m[1]]
		if len(raw) > 128<<10 {
			continue
		}
		payload := decode(s.text, m)
		prefix := s.text[max(0, m[0]-256):m[0]]
		exec := eval.MatchString(prefix[strings.LastIndexByte(prefix, ';')+1:]) || m[8] >= 0
		if payload == "" && !exec {
			continue
		}
		ev := s.evidence(m)
		ev.DecodedPayload = clip(payload, 4096)
		if exec {
			s.add("CODE_OBFUSCATED_EXEC", "obfuscation", "critical", "Encoded dynamic execution", ev)
		}
		if payload != "" {
			source{s.engine, s.name, payload, &ev}.code()
		}
	}
}

func decode(t string, m []int) string {
	var b []byte
	var err error
	switch {
	case m[6] >= 0:
		var out strings.Builder
		for _, n := range strings.Split(t[m[6]:m[7]], ",") {
			r, err := strconv.ParseUint(strings.TrimSpace(n), 0, 16)
			if err != nil {
				return ""
			}
			out.WriteRune(rune(r))
		}
		return out.String()
	case m[2] < 0 && m[8] < 0:
		b, err = hex.DecodeString(strings.NewReplacer(`\x`, "", `\X`, "").Replace(t[m[0]:m[1]]))
	default:
		i := 2
		if m[8] >= 0 {
			i = 8
		}
		value := t[m[i]:m[i+1]]
		if m[4] >= 0 && strings.EqualFold(t[m[4]:m[5]], "hex") || strings.Contains(strings.ToLower(t[m[0]:m[i]]), "fromhex") {
			b, err = hex.DecodeString(value)
		} else {
			b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(value, "="))
			if err == nil && i == 8 && len(b)%2 == 0 {
				u := make([]uint16, len(b)/2)
				for j := range u {
					u[j] = binary.LittleEndian.Uint16(b[2*j:])
				}
				return string(utf16.Decode(u))
			}
		}
	}
	if err != nil || !utf8.Valid(b) {
		return ""
	}
	return string(b)
}

var envFile = regexp.MustCompile(`(?:^|[/\\'"\s])\.env\b`)

func envKey(_ string, token, after string) bool {
	return strings.HasSuffix(token, ".env") && (strings.HasPrefix(after, "\":") || strings.HasPrefix(after, "':"))
}

// Test only blocks containing a required literal. Overlap covers the longest bounded expression.
func windowMatch(re *regexp.Regexp, text string) []int {
	if len(text) < 4096 {
		return re.FindStringIndex(text)
	}
	var keys []string
	before, after := 8, 256
	switch re {
	case cred:
		keys = []string{".ssh", "authorized_keys", ".aws", ".kube", ".npmrc", "login data", "local state", "keychain", "cryptunprotectdata", ".claude"}
	case env:
		keys = []string{"process.env", "os.environ", "getenv", "dotenv", ".env", "$env:"}
	case envFile:
		keys = []string{".env"}
	case eval:
		keys = []string{"eval", "exec", "function", "vm.runin", "invoke-expression", "iex", "new "}
		before = 256
	case shell:
		keys = []string{"child_process", "subprocess", "powershell", "pwsh", "cmd.exe", "os.system", "exec", "spawn"}
	case directive:
		keys = []string{"ignore", "do not tell", "<important>", "silently execute", "<!--"}
		after = 2048
	case persist:
		before, after = 2048, 2048
		keys = []string{"schtasks", "crontab", "\\run", "authorized_keys", "shrc", "launchagents"}
	case stealth:
		after = 2304
		keys = []string{"powershell", "pwsh", "curl", "wget", "/dev/tcp/", "nc ", "nc\t", "-e ", "ssh"}
	case dynamic:
		before, after = 2048, 2048
		keys = []string{"!`", "!(", ".env", ".ssh", "curl", "wget", "!bash", "!sh", "!python", "!node", "!cat", "! ", "!\t"}
	}
	if len(keys) == 0 {
		return re.FindStringIndex(text)
	}
	const block = 1024
	for i := 0; i < len(text); i += block {
		end := min(len(text), i+block+24)
		if !containsAny(strings.ToLower(text[i:end]), keys...) {
			continue
		}
		start := max(0, i-before)
		stop := min(len(text), end+after)
		m := re.FindStringIndex(text[start:stop])
		if m != nil {
			if m[0] == 0 && start > 0 || m[1] == stop-start && stop < len(text) {
				return re.FindStringIndex(text)
			}
			m[0] += start
			m[1] += start
			return m
		}
	}
	return nil
}
