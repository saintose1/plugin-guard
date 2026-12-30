package analyzer

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/saintose1/plugin-guard/internal/model"
)

var popular = strings.Fields(`anthropic.claude-code ms-python.python esbenp.prettier-vscode nrwl.angular-console
ms-python.vscode-pylance ms-python.debugpy ms-vscode.cpptools ms-vscode.cpptools-extension-pack
ms-azuretools.vscode-docker ms-vscode-remote.remote-ssh ms-vscode-remote.remote-wsl ms-vscode-remote.remote-containers
ms-vscode.remote-explorer ms-toolsai.jupyter ms-dotnettools.csharp ms-dotnettools.csdevkit
dbaeumer.vscode-eslint eamodio.gitlens ritwickdey.liveserver formulahendry.code-runner
github.copilot github.copilot-chat github.vscode-pull-request-github github.github-vscode-theme
redhat.java redhat.vscode-yaml redhat.vscode-xml vscjava.vscode-java-pack
golang.go rust-lang.rust-analyzer bradlc.vscode-tailwindcss vue.volar
angular.ng-template dart-code.dart-code dart-code.flutter oderwat.indent-rainbow
pkief.material-icon-theme vscode-icons-team.vscode-icons streetsidesoftware.code-spell-checker christian-kohler.path-intellisense
usernamehw.errorlens gruntfuggly.todo-tree editorconfig.editorconfig yzhang.markdown-all-in-one
bierner.markdown-preview-github-styles davidanson.vscode-markdownlint humao.rest-client rangav.vscode-thunder-client
openai.chatgpt continue.continue`)

func resembles(id, pub string) bool {
	if pub == "" || len(id) > 128 {
		return false
	}
	for _, target := range popular {
		if target == id {
			return false
		}
	}
	for _, target := range popular {
		if strings.HasPrefix(target, pub+".") || len(target) > len(id)+2 || len(id) > len(target)+2 {
			continue
		}
		row := make([]int, len(target)+1)
		for i := range row {
			row[i] = i
		}
		for i := 0; i < len(id); i++ {
			prev := row[0]
			row[0] = i + 1
			for j := 0; j < len(target); j++ {
				cost := 1
				if id[i] == target[j] {
					cost = 0
				}
				prev, row[j+1] = row[j+1], min(row[j]+1, row[j+1]+1, prev+cost)
			}
		}
		if row[len(target)] <= 2 {
			return true
		}
	}
	return false
}

var (
	nativePlatform = regexp.MustCompile(`^(?:win32|darwin|linux|alpine)-(?:x64|arm64|ia32|armhf)$`)
	activate       = regexp.MustCompile(`"(?:\*|onStartupFinished)"`)
	lifecycle      = regexp.MustCompile(`(?i)\b(?:curl|wget|powershell|pwsh|cmd|bash\s+-c|node\s+-e|python3?\s+-c)\b`)
	folder         = regexp.MustCompile(`"runOn"\s*:\s*"folderOpen"`)
	command        = regexp.MustCompile(`"command"\s*:\s*"[^"]+`)
	hooks          = regexp.MustCompile(`"hooks"\s*:`)
	publisher      = regexp.MustCompile(`"publisher"\s*:\s*"[^"]+"`)
)

func (s source) manifest() {
	name := strings.ToLower(s.name)
	base := filepath.Base(name)
	c := &s.a.Capabilities
	switch {
	case base == "package.json":
		var p struct {
			Name, Publisher, Version string
			ActivationEvents         []string
			Scripts                  map[string]string
			OS, CPU                  []string
			TargetPlatform           string
			Metadata                 struct{ TargetPlatform string } `json:"__metadata"`
		}
		if json.Unmarshal([]byte(s.text), &p) != nil {
			return
		}
		if name == "package.json" || name == "extension/package.json" {
			if s.a.Kind == "npm_script" {
				s.a.Version = p.Version
			}
			platform := p.Metadata.TargetPlatform
			if platform == "" {
				platform = p.TargetPlatform
			}
			s.native = len(p.OS) > 0 || len(p.CPU) > 0 || nativePlatform.MatchString(platform)
			if resembles(strings.ToLower(p.Publisher+"."+p.Name), strings.ToLower(p.Publisher)) {
				s.flag(publisher, "MAN_TYPOSQUAT_ID", "manifest", "critical", "Publisher resembles a popular extension")
			}
		}
		for _, v := range p.ActivationEvents {
			if v == "*" || v == "onStartupFinished" {
				c.StartupHook = true
				s.flag(activate, "MAN_WILDCARD_ACTIVATE", "manifest", "medium", "Extension activates at startup")
			}
		}
		for _, key := range []string{"preinstall", "install", "postinstall"} {
			script := p.Scripts[key]
			if script == "" {
				continue
			}
			c.StartupHook = true
			if m := lifecycle.FindStringIndex(script); m != nil {
				c.ShellExec = true
				sev := "high"
				if stealth.MatchString(script) {
					sev = "critical"
				}
				token := script[m[0]:m[1]]
				pos := strings.Index(s.text, token)
				if pos < 0 {
					pos = 0
				}
				s.add("MAN_LIFECYCLE_EXEC", "manifest", model.Severity(sev), "Install script invokes a shell or downloader", s.evidence([]int{pos, pos + len(token)}))
			}
		}
	case base == "tasks.json":
		autorun := false
		var tasks struct {
			Tasks []struct {
				Command    any
				RunOptions struct{ RunOn string }
			}
		}
		if json.Unmarshal([]byte(s.text), &tasks) == nil {
			for _, t := range tasks.Tasks {
				if t.Command != nil && t.Command != "" && t.RunOptions.RunOn == "folderOpen" {
					autorun = true
				}
			}
		} else if folder.MatchString(s.text) && command.MatchString(s.text) {
			autorun = true
		}
		if autorun {
			c.StartupHook = true
			c.ShellExec = true
			s.flag(folder, "MAN_TASK_FOLDER_OPEN", "manifest", "critical", "Command runs on opening a folder")
		}
	case strings.Contains(name, ".git/hooks/") || strings.Contains(strings.ToLower(filepath.ToSlash(s.a.InstallPath)), "/.git/hooks/") || strings.HasPrefix(base, "settings") && hooks.MatchString(s.text):
		c.StartupHook = true
		for _, re := range []*regexp.Regexp{stealth, cred, envFile} {
			s.flag(re, "MAN_HOOK_DANGEROUS_CMD", "manifest", "critical", "Hook reads secrets or invokes a remote shell")
		}
	}
}

func DangerousHook(command string) bool {
	return stealth.MatchString(command) || cred.MatchString(command) || envFile.MatchString(command)
}
