package model

import "time"

type Severity string // "critical" | "high" | "medium" | "low" | "info"
type Grade string    // "A" | "B" | "C" | "D" | "F"
type PinState string // "verified" | "unpinned" | "drifted" | "tampered" | "quarantined" | "revoked"

type Artifact struct {
	Fingerprint string            `json:"-"`
	RepoPath    string            `json:"-"`
	Files       []string          `json:"-"`
	FileHashes  map[string]string `json:"-"`

	ID           string        `json:"id"`
	Ecosystem    string        `json:"ecosystem"`
	Kind         string        `json:"kind"` // ide_extension|agent_plugin|agent_skill|agent_rule|ide_hook|vsix
	Name         string        `json:"name"`
	Publisher    string        `json:"publisher,omitempty"`
	Version      string        `json:"version,omitempty"`
	InstallPath  string        `json:"install_path"`
	RootHash     string        `json:"root_hash"` // Canonical Merkle SHA-256 of tracked files
	FileCount    int           `json:"file_count"`
	TotalBytes   int64         `json:"total_bytes"`
	Score        int           `json:"score"` // 0 (clean) .. 100 (malicious)
	Grade        Grade         `json:"grade"`
	PinState     PinState      `json:"pin_state"`
	Capabilities CapabilitySet `json:"capabilities"`
	Findings     []Finding     `json:"findings"`
	Drift        *DriftDiff    `json:"drift,omitempty"`
	HasSnapshot  bool          `json:"has_snapshot"`
	ScannedAt    time.Time     `json:"scanned_at"`
}

type CapabilitySet struct {
	FSReadSensitive bool     `json:"fs_read_sensitive"` // .ssh, .aws, .env, keychain, browser DBs
	FSWrite         bool     `json:"fs_write"`
	NetworkOutbound bool     `json:"network_outbound"`
	ShellExec       bool     `json:"shell_exec"`
	EnvAccess       bool     `json:"env_access"`
	StartupHook     bool     `json:"startup_hook"`      // activationEvents:*, folderOpen, postinstall, hooks
	DynamicEval     bool     `json:"dynamic_eval"`      // eval, new Function, exec(), Invoke-Expression
	Domains         []string `json:"domains,omitempty"` // Sorted unique external domains/IPs
}

type Finding struct {
	RuleID      string   `json:"rule_id"`
	Category    string   `json:"category"` // manifest|code|obfuscation|exfil|prompt|unicode|drift
	Severity    Severity `json:"severity"`
	Confidence  string   `json:"confidence"` // high|medium
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Evidence    Evidence `json:"evidence"`
}

type Evidence struct {
	File           string   `json:"file"` // Relative path inside artifact
	Line           int      `json:"line"`
	Col            int      `json:"col"`
	Match          string   `json:"match"`                     // Exact matched token (bounded <= 240 chars)
	ContextLines   []string `json:"context_lines"`             // +/- 3 lines around finding (each bounded <= 240 chars)
	ContextStart   int      `json:"context_start"`             // 1-indexed line number of ContextLines[0]
	DecodedPayload string   `json:"decoded_payload,omitempty"` // Plaintext decoded Base64/Hex/Unicode Tag
	RawCodepoints  string   `json:"raw_codepoints,omitempty"`  // e.g. "U+E0065 U+E0078 ..." for Unicode X-Ray
}

type DriftDiff struct {
	NewFindings []Finding `json:"new_findings,omitempty"`

	PinnedHash      string          `json:"pinned_hash"`
	ObservedHash    string          `json:"observed_hash"`
	PinnedVersion   string          `json:"pinned_version"`
	ObservedVersion string          `json:"observed_version"`
	VersionChanged  bool            `json:"version_changed"` // false + hash changed => TAMPERED IN-PLACE
	AddedCaps       []string        `json:"added_caps,omitempty"`
	AddedDomains    []string        `json:"added_domains,omitempty"`
	AddedFiles      []string        `json:"added_files,omitempty"`
	RemovedFiles    []string        `json:"removed_files,omitempty"`
	ModifiedFiles   []FileDiffEntry `json:"modified_files,omitempty"` // Bounded unified diff per changed text file
}

type FileDiffEntry struct {
	Path        string `json:"path"`
	UnifiedDiff string `json:"unified_diff,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
}

type PinRecord struct {
	ID           string            `json:"id"`
	InstallPath  string            `json:"install_path"`
	RootHash     string            `json:"root_hash"`
	Version      string            `json:"version"`
	FileHashes   map[string]string `json:"file_hashes"`
	Capabilities CapabilitySet     `json:"capabilities"`
	Domains      []string          `json:"domains"`
	PinnedAt     time.Time         `json:"pinned_at"`
	State        PinState          `json:"state"`
	SnapshotPath string            `json:"snapshot_path,omitempty"`
	Findings     []Finding         `json:"findings,omitempty"`
}

type Event struct {
	Severity     Severity  `json:"severity,omitempty"`
	Action       string    `json:"action,omitempty"`
	State        PinState  `json:"state,omitempty"`
	Grade        Grade     `json:"grade,omitempty"`
	QuarantineID string    `json:"quarantine_id,omitempty"`
	Rules        []string  `json:"rules,omitempty"`
	Time         time.Time `json:"time"`
	Type         string    `json:"type"`
	ArtifactID   string    `json:"artifact_id"`
}

func (s Severity) Rank() int {
	return map[Severity]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}[s]
}

func (c CapabilitySet) Flags() map[string]bool {
	return map[string]bool{"fs_read_sensitive": c.FSReadSensitive, "fs_write": c.FSWrite, "network_outbound": c.NetworkOutbound, "shell_exec": c.ShellExec, "env_access": c.EnvAccess, "startup_hook": c.StartupHook, "dynamic_eval": c.DynamicEval}
}
