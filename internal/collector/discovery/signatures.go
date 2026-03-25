package discovery

// AIToolSignature defines a known AI coding tool that can be discovered
// on the endpoint via filesystem paths, VSCode extensions, or process names.
type AIToolSignature struct {
	// Name is the human-readable display name.
	Name string

	// Slug is used as the ToolName in events (machine-readable).
	Slug string

	// ConfigPaths are paths relative to the user's home directory whose
	// existence indicates the tool is (or was) installed. Glob patterns
	// are supported.
	ConfigPaths []string

	// DataPaths are paths (relative to home) that indicate active usage,
	// not just installation.
	DataPaths []string

	// ProcessNames are executable names to look for in the process table.
	ProcessNames []string

	// VSCodeExtensions are extension ID prefixes to search for inside
	// ~/.vscode/extensions/ and ~/.vscode-server/extensions/.
	VSCodeExtensions []string
}

// knownSignatures is the registry of all AI coding tools we scan for.
var knownSignatures = []AIToolSignature{
	{
		Name:         "Claude Code",
		Slug:         "claude_code",
		ConfigPaths:  []string{".claude"},
		DataPaths:    []string{".claude/projects", ".claude/statsCache.json"},
		ProcessNames: []string{"claude", "claude-code", "claude_code"},
	},
	{
		Name:         "Cursor",
		Slug:         "cursor",
		ConfigPaths:  []string{".cursor"},
		DataPaths:    []string{".cursor/User", ".cursor/extensions"},
		ProcessNames: []string{"cursor"},
	},
	{
		Name:         "Aider",
		Slug:         "aider",
		ConfigPaths:  []string{".aider.conf.yml"},
		DataPaths:    []string{".aider.chat.history.md", ".aider.tags.cache"},
		ProcessNames: []string{"aider"},
	},
	{
		Name:         "Continue",
		Slug:         "continue",
		ConfigPaths:  []string{".continue"},
		DataPaths:    []string{".continue/config.json", ".continue/sessions"},
		ProcessNames: []string{"continue"},
		VSCodeExtensions: []string{"continue.continue"},
	},
	{
		Name:         "GitHub Copilot",
		Slug:         "github_copilot",
		ConfigPaths:  []string{".config/github-copilot"},
		DataPaths:    []string{".config/github-copilot/versions.json"},
		ProcessNames: []string{},
		VSCodeExtensions: []string{"github.copilot"},
	},
	{
		Name:         "Cody (Sourcegraph)",
		Slug:         "sourcegraph_cody",
		ConfigPaths:  []string{".sourcegraph"},
		DataPaths:    []string{".sourcegraph/cody.json"},
		ProcessNames: []string{},
		VSCodeExtensions: []string{"sourcegraph.cody-ai"},
	},
	{
		Name:         "Windsurf / Codeium",
		Slug:         "windsurf_codeium",
		ConfigPaths:  []string{".codeium"},
		DataPaths:    []string{".codeium/config.json"},
		ProcessNames: []string{"windsurf", "codeium"},
		VSCodeExtensions: []string{"codeium.codeium"},
	},
	{
		Name:         "Tabby",
		Slug:         "tabby",
		ConfigPaths:  []string{".tabby-client"},
		DataPaths:    []string{".tabby-client/agent"},
		ProcessNames: []string{"tabby"},
		VSCodeExtensions: []string{"tabbyml.vscode-tabby"},
	},
	{
		Name:         "OpenHands",
		Slug:         "openhands",
		ConfigPaths:  []string{".openhands"},
		DataPaths:    []string{".openhands/sessions"},
		ProcessNames: []string{"openhands"},
	},
	{
		Name:         "Codex (OpenAI CLI)",
		Slug:         "codex",
		ConfigPaths:  []string{".codex"},
		DataPaths:    []string{".codex/config.json"},
		ProcessNames: []string{"codex"},
	},
	{
		Name:         "Cline",
		Slug:         "cline",
		ConfigPaths:  []string{},
		DataPaths:    []string{},
		ProcessNames: []string{},
		VSCodeExtensions: []string{"saoudrizwan.claude-dev"},
	},
	{
		Name:         "Amazon Q Developer",
		Slug:         "amazon_q",
		ConfigPaths:  []string{".aws/amazonq"},
		DataPaths:    []string{".aws/amazonq/cache"},
		ProcessNames: []string{"q"},
	},
	{
		Name:         "Supermaven",
		Slug:         "supermaven",
		ConfigPaths:  []string{},
		DataPaths:    []string{},
		ProcessNames: []string{},
		VSCodeExtensions: []string{"supermaven.supermaven"},
	},
	{
		Name:         "Tabnine",
		Slug:         "tabnine",
		ConfigPaths:  []string{".tabnine"},
		DataPaths:    []string{".tabnine/config"},
		ProcessNames: []string{"tabnine"},
		VSCodeExtensions: []string{"tabnine.tabnine-vscode"},
	},
}

// vscodeExtensionDirs are the directories under the user home where
// VSCode (and VSCode Server / Remote SSH) installs extensions.
var vscodeExtensionDirs = []string{
	".vscode/extensions",
	".vscode-server/extensions",
}
