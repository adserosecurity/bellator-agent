package models

// Additional event types for endpoint protection
const (
	EventMalwareDetected    = "malware_detected"
	EventIOCMatch           = "ioc_match"
	EventSuspiciousBehavior = "suspicious_behavior"
	EventFIMChange          = "fim_change"
	EventQuarantineAction   = "quarantine_action"
)

// MalwareDetection is emitted when YARA or ClamAV detects a threat.
type MalwareDetection struct {
	FilePath   string `json:"file_path"`
	RuleName   string `json:"rule_name"`
	RuleSource string `json:"rule_source"` // Rule file or namespace
	Engine     string `json:"engine"`      // yara, clamav
	Severity   string `json:"severity"`    // critical, high, medium, low
	Action     string `json:"action"`      // detected, quarantined
	SHA256     string `json:"sha256,omitempty"`
}

// IOCMatchEvent is emitted when a file hash, domain, or IP matches an IOC database entry.
type IOCMatchEvent struct {
	MatchType string `json:"match_type"` // hash, domain, ip
	Indicator string `json:"indicator"`  // The matching value
	FilePath  string `json:"file_path,omitempty"`
	Source    string `json:"source"`    // Feed source (abuse.ch, otx, etc.)
	ThreatTag string `json:"threat_tag"` // e.g., "emotet", "cobalt_strike"
	Severity  string `json:"severity"`
}

// SuspiciousBehavior is emitted when a Sigma rule matches a behavioral pattern.
type SuspiciousBehavior struct {
	RuleID      string   `json:"rule_id"`
	RuleTitle   string   `json:"rule_title"`
	Level       string   `json:"level"`       // critical, high, medium, low, informational
	Description string   `json:"description"`
	MITRETags   []string `json:"mitre_tags"` // e.g., ["attack.execution", "attack.t1059"]
	ProcessName string   `json:"process_name,omitempty"`
	CommandLine string   `json:"command_line,omitempty"`
	ParentProc  string   `json:"parent_process,omitempty"`
	Username    string   `json:"username,omitempty"`
}

// FIMChangeEvent is emitted when a critical system file is modified.
type FIMChangeEvent struct {
	Path      string `json:"path"`
	Operation string `json:"operation"` // write, create, delete
	OldHash   string `json:"old_hash"`
	NewHash   string `json:"new_hash"`
}

// QuarantineEvent is emitted when a file is quarantined, restored, or deleted.
type QuarantineEvent struct {
	Action       string `json:"action"` // quarantined, restored, deleted
	FilePath     string `json:"file_path"`
	QuarantineID string `json:"quarantine_id"`
	Engine       string `json:"engine"`
	Rule         string `json:"rule"`
}

// ProcessInfo is used by the behavioral engine to evaluate Sigma rules.
type ProcessInfo struct {
	PID         int32  `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
	ParentPID   int32  `json:"parent_pid"`
	ParentName  string `json:"parent_name"`
	ParentPath  string `json:"parent_path"`
	Username    string `json:"username"`
}

// NetworkInfo is used by the behavioral engine and IOC matcher.
type NetworkInfo struct {
	SourceIP      string `json:"source_ip"`
	DestinationIP string `json:"destination_ip"`
	DestPort      int    `json:"dest_port"`
	Domain        string `json:"domain,omitempty"`
	Protocol      string `json:"protocol"` // tcp, udp
	PID           int32  `json:"pid,omitempty"`
	ProcessName   string `json:"process_name,omitempty"`
}

// FileInfo is used by the behavioral engine for file operation events.
type FileInfo struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	PID       int32  `json:"pid,omitempty"`
	Process   string `json:"process,omitempty"`
}
