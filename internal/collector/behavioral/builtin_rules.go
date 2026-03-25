package behavioral

import "regexp"

// builtinSigmaRules returns a set of built-in Sigma-style detection rules
// compiled as Go structs. These cover common attack patterns and don't require
// loading YAML files from disk.
func builtinSigmaRules() []*SigmaRule {
	return []*SigmaRule{
		suspiciousPowerShellDownload(),
		curlWgetPipedToShell(),
		base64EncodedCommand(),
		reverseShellPatterns(),
		credentialDumpingTools(),
		persistenceCrontab(),
		persistenceLaunchctl(),
		persistenceSchtasks(),
	}
}

// suspiciousPowerShellDownload detects PowerShell download cradles commonly used
// for initial access and payload delivery.
func suspiciousPowerShellDownload() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-001",
		Title:       "Suspicious PowerShell Download Cradle",
		Status:      "stable",
		Level:       "high",
		Description: "Detects PowerShell commands that download and execute content from the internet, commonly used for malware delivery.",
		Author:      "Bellator",
		Tags: []string{
			"attack.execution",
			"attack.t1059.001",
			"attack.command_and_control",
			"attack.t1105",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"Invoke-WebRequest",
							"Invoke-RestMethod",
							"wget",
							"curl",
							"Net.WebClient",
							"DownloadString",
							"DownloadFile",
							"DownloadData",
							"Start-BitsTransfer",
							"iwr ",
							"irm ",
							"New-Object System.Net.WebClient",
						},
					},
				},
				"parent": {
					{
						Field:    "Image",
						Modifier: "contains",
						Values: []string{
							"powershell",
							"pwsh",
						},
					},
				},
			},
			Condition: "selection and parent",
		},
	}
}

// curlWgetPipedToShell detects the common pattern of piping downloaded content
// directly into a shell interpreter.
func curlWgetPipedToShell() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-002",
		Title:       "Curl/Wget Output Piped to Shell",
		Status:      "stable",
		Level:       "high",
		Description: "Detects curl or wget output being piped directly to bash/sh, a common technique for executing remote scripts without saving to disk.",
		Author:      "Bellator",
		Tags: []string{
			"attack.execution",
			"attack.t1059.004",
			"attack.defense_evasion",
			"attack.t1027",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection": {
					{
						Field:    "CommandLine",
						Modifier: "re",
						Values:   []string{`(?i)(curl|wget)\s+.*\|\s*(ba)?sh`},
						Regex:    regexp.MustCompile(`(?i)(curl|wget)\s+.*\|\s*(ba)?sh`),
					},
				},
			},
			Condition: "selection",
		},
	}
}

// base64EncodedCommand detects execution of base64-encoded commands, often used
// to obfuscate malicious payloads.
func base64EncodedCommand() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-003",
		Title:       "Base64 Encoded Command Execution",
		Status:      "stable",
		Level:       "medium",
		Description: "Detects processes executing base64-encoded commands, commonly used to obfuscate malicious payloads and evade detection.",
		Author:      "Bellator",
		Tags: []string{
			"attack.execution",
			"attack.t1059",
			"attack.defense_evasion",
			"attack.t1027",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection_powershell": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"-EncodedCommand",
							"-enc ",
							"-ec ",
							"FromBase64String",
						},
					},
				},
				"selection_bash": {
					{
						Field:    "CommandLine",
						Modifier: "re",
						Values:   []string{`(?i)(echo|printf)\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(-d|--decode)`},
						Regex:    regexp.MustCompile(`(?i)(echo|printf)\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(-d|--decode)`),
					},
				},
			},
			Condition: "1 of selection*",
		},
	}
}

// reverseShellPatterns detects common reverse shell command patterns across
// multiple languages and tools.
func reverseShellPatterns() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-004",
		Title:       "Reverse Shell Command Detected",
		Status:      "stable",
		Level:       "critical",
		Description: "Detects command line patterns commonly associated with reverse shell creation using bash, python, perl, netcat, or other tools.",
		Author:      "Bellator",
		Tags: []string{
			"attack.execution",
			"attack.t1059",
			"attack.command_and_control",
			"attack.t1071",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection_bash_revshell": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"/dev/tcp/",
							"bash -i >& /dev/",
							"bash -c 'bash -i",
						},
					},
				},
				"selection_netcat": {
					{
						Field:    "CommandLine",
						Modifier: "re",
						Values:   []string{`(?i)(nc|ncat|netcat)\s+.*-e\s+(\/bin\/)?(ba)?sh`},
						Regex:    regexp.MustCompile(`(?i)(nc|ncat|netcat)\s+.*-e\s+(\/bin\/)?(ba)?sh`),
					},
				},
				"selection_python_revshell": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"socket.socket",
							"subprocess.call",
							"pty.spawn",
						},
					},
				},
				"selection_perl_revshell": {
					{
						Field:    "CommandLine",
						Modifier: "re",
						Values:   []string{`(?i)perl\s+.*-e\s+.*socket.*connect`},
						Regex:    regexp.MustCompile(`(?i)perl\s+.*-e\s+.*socket.*connect`),
					},
				},
				"selection_mkfifo": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"mkfifo",
						},
					},
				},
			},
			Condition: "1 of selection*",
		},
	}
}

// credentialDumpingTools detects execution of known credential dumping tools
// and targeting of sensitive credential stores.
func credentialDumpingTools() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-005",
		Title:       "Credential Dumping Tool Detected",
		Status:      "stable",
		Level:       "critical",
		Description: "Detects execution of tools commonly used for credential dumping such as Mimikatz, or processes targeting LSASS memory.",
		Author:      "Bellator",
		Tags: []string{
			"attack.credential_access",
			"attack.t1003",
			"attack.t1003.001",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection_mimikatz": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"mimikatz",
							"sekurlsa",
							"kerberos::list",
							"privilege::debug",
							"token::elevate",
							"lsadump::sam",
							"lsadump::dcsync",
						},
					},
				},
				"selection_procdump_lsass": {
					{
						Field:    "CommandLine",
						Modifier: "re",
						Values:   []string{`(?i)procdump.*lsass`},
						Regex:    regexp.MustCompile(`(?i)procdump.*lsass`),
					},
				},
				"selection_tools": {
					{
						Field:    "Image",
						Modifier: "contains",
						Values: []string{
							"mimikatz",
							"gsecdump",
							"wce.exe",
							"pwdump",
							"lazagne",
							"pypykatz",
						},
					},
				},
				"selection_comsvcs": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"comsvcs.dll",
							"MiniDump",
						},
					},
				},
			},
			Condition: "1 of selection*",
		},
	}
}

// persistenceCrontab detects crontab modification, a common persistence mechanism on Unix.
func persistenceCrontab() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-006",
		Title:       "Persistence via Crontab Modification",
		Status:      "stable",
		Level:       "medium",
		Description: "Detects crontab being modified to install persistent scheduled tasks, commonly used by malware for persistence.",
		Author:      "Bellator",
		Tags: []string{
			"attack.persistence",
			"attack.t1053.003",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"crontab -",
							"/etc/cron",
							"/var/spool/cron",
						},
					},
				},
			},
			Condition: "selection",
		},
	}
}

// persistenceLaunchctl detects launchctl usage for persistence on macOS.
func persistenceLaunchctl() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-007",
		Title:       "Persistence via macOS LaunchAgent/LaunchDaemon",
		Status:      "stable",
		Level:       "medium",
		Description: "Detects launchctl commands that load or install LaunchAgents/LaunchDaemons, a common persistence mechanism on macOS.",
		Author:      "Bellator",
		Tags: []string{
			"attack.persistence",
			"attack.t1543.001",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"launchctl load",
							"launchctl submit",
							"LaunchAgents",
							"LaunchDaemons",
						},
					},
				},
			},
			Condition: "selection",
		},
	}
}

// persistenceSchtasks detects Windows scheduled task creation for persistence.
func persistenceSchtasks() *SigmaRule {
	return &SigmaRule{
		ID:          "bellator-builtin-008",
		Title:       "Persistence via Windows Scheduled Task",
		Status:      "stable",
		Level:       "medium",
		Description: "Detects schtasks.exe being used to create scheduled tasks, a common persistence mechanism on Windows.",
		Author:      "Bellator",
		Tags: []string{
			"attack.persistence",
			"attack.t1053.005",
		},
		Detection: SigmaDetection{
			Selections: map[string][]FieldMatcher{
				"selection": {
					{
						Field:    "CommandLine",
						Modifier: "contains",
						Values: []string{
							"schtasks /create",
							"schtasks.exe /create",
						},
					},
				},
			},
			Condition: "selection",
		},
	}
}
