package analyzer

import (
	"net"
	"regexp"
	"strings"

	"github.com/saintose1/plugin-guard/internal/model"
)

var (
	safeEnv = regexp.MustCompile(`^(?:\.|\[['"]|\.get\(['"]|\(['"])(?:home|xdg_config_home|userprofile|(?:local)?appdata|path|node_env|[a-z0-9_]*_test(?:ing)?_*|[a-z0-9_]+_state_dir)\b`)
	bulkEnv = regexp.MustCompile(`(?i)process\.env(?:\s*[,;)}\]]|(?:\s*\[['"]?|\.)[\w]*(?:secret|token|key|password|credential))|os\.environ\b|dotenv\b|["']\.env["']`)
	urls    = regexp.MustCompile(`(?i)\b(?:https?|wss?)://(?:[^/@\s"']{1,100}@)?(\[[0-9a-f:]+\]|[a-z0-9.-]+)`)
	netCall = regexp.MustCompile(`(?i)\b(?:fetch|axios(?:\.\w+)?|(?:https?|requests|urllib\.request)\.(?:get|post|request|urlopen)|XMLHttpRequest|WebSocket)\s*\(|\b(?:curl|wget|invoke-webrequest|invoke-restmethod)\s`)
	write   = regexp.MustCompile(`(?i)\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|write_text|write_bytes|Set-Content|Add-Content|Out-File|fs\.write|tee)\b|open\([^\n)]{1,200},\s*["'][wa]`)
	shell   = regexp.MustCompile(`(?i)\b(?:child_process|subprocess|powershell|pwsh|cmd\.exe|os\.system|execFileSync|execSync|spawnSync|spawn|execFile|shell_exec)\b|(?:^|[^.\w])exec\s*\(`)
	env     = regexp.MustCompile(`(?i)\b(?:process\.env|os\.(?:environ|getenv)|getenv|dotenv)\b|(?:^|[/\\'"\s])\.env\b|\$env:`)
	eval    = regexp.MustCompile(`(?i)(?:^|[^.\w])(?:(?:eval|exec|new\s+Function|vm\.runIn\w*)\s*\(|Invoke-Expression\b|iex\b)`)
	webhook = regexp.MustCompile(`(?i)https?://(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|(?:[\w-]+\.)*(?:webhook\.site|pipedream\.net|oastify\.com|ngrok-free\.app)\b)`)
)

func (s source) capabilities(lower string) {
	c := &s.a.Capabilities
	if (s.env == nil || s.weakEnv) && strings.Contains(lower, "env") {
		if m := windowMatch(env, s.text); m != nil {
			c.EnvAccess = true
			// A named feature switch in a large bundle is not evidence that the whole environment was read.
			m = firstMatch(env, s.text, func(before, token, after string) bool {
				prefix := strings.ToLower(before[max(0, len(before)-80):])
				rest := strings.ToLower(after[:min(len(after), 100)])
				if envKey(before, token, after) {
					return true
				}
				if strings.HasSuffix(prefix, "getpathkey(process.platform, ") {
					return true
				}
				if safeEnv.MatchString(rest) && !netCall.MatchString(prefix) {
					return true
				}
				if len(s.text) > 128<<10 && !bulkEnv.MatchString(token+rest) {
					return true
				}
				// Distant configuration reads and network libraries often coexist in bundled dependencies.
				weak := s.origin == nil && (len(s.text) > 128<<10 || len(s.a.Files) > 50) && !nearRequest(before, after)
				if weak && s.env == nil {
					ev := s.evidence([]int{len(before), len(before) + len(token)})
					s.env = &ev
					s.weakEnv = true
				}
				return weak
			})
			if m != nil {
				ev := s.evidence(m)
				s.env = &ev
				s.weakEnv = false
			}
		}
	}
	if !s.sink && containsAny(lower, "fetch", "axios", "http", "requests", "urllib", "websocket", "curl", "wget", "invoke-") {
		if netCall.MatchString(s.text) {
			c.NetworkOutbound = true
			s.sink = true
		}
	}
	c.FSWrite = c.FSWrite || containsAny(lower, "write", "appendfile", "-content", "out-file", "tee", "open(") && write.MatchString(s.text)
	c.ShellExec = c.ShellExec || containsAny(lower, "process", "powershell", "pwsh", "cmd.exe", "os.system", "exec", "spawn") && windowMatch(shell, s.text) != nil
	c.DynamicEval = c.DynamicEval || containsAny(lower, "eval", "exec", "function", "vm.runin", "invoke-expression", "iex") && windowMatch(eval, s.text) != nil
	s.extractDomains(true)
}

func nearRequest(before, after string) bool {
	// A completed request on an earlier line can't carry a later read.
	left := before[max(0, len(before)-300):]
	if end := strings.LastIndex(left, ")"); end >= 0 && strings.ContainsAny(left[end:], ";\n") {
		left = left[end+1:]
	}
	right, _, _ := strings.Cut(after[:min(300, len(after))], "\n\n")
	return netCall.MatchString(left + right)
}

func (s source) extractDomains(code bool) {
	text := s.text
	offset := 0
	for {
		i := strings.Index(text, "://")
		if i < 0 {
			break
		}
		skip := max(0, i-5)
		offset += skip
		text = text[skip:]
		m := urls.FindStringSubmatchIndex(text[:min(len(text), 512)])
		if m == nil {
			advance := i - skip + 3
			offset += advance
			text = text[advance:]
			continue
		}
		host := strings.ToLower(strings.TrimRight(strings.Trim(text[m[2]:m[3]], "[]"), "."))
		ip := net.ParseIP(host)
		if ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() || ip == nil && strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost") && !strings.HasSuffix(host, ".local") {
			s.domains[host] = true
			if code && ip != nil && ip.To4() != nil && !s.seen["CODE_EXFIL_WEBHOOK"] {
				s.add("CODE_EXFIL_WEBHOOK", "exfil", "critical", "Outbound URL uses public IPv4", s.evidence([]int{offset + m[0], offset + m[1]}))
			}
		}
		offset += m[1]
		text = text[m[1]:]
	}
	if s.seen["CODE_EXFIL_WEBHOOK"] {
		s.a.Capabilities.NetworkOutbound = true
		s.sink = true
	}
}

func has(a *model.Artifact, id string) bool {
	for _, f := range a.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}
