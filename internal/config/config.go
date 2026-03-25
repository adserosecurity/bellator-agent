package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level agent configuration, loaded from a YAML file.
type Config struct {
	ServerAddr   string                    `yaml:"server_addr"`
	DeviceID     string                    `yaml:"device_id"`
	TenantID     string                    `yaml:"tenant_id"`
	ShipInterval time.Duration             `yaml:"ship_interval"`
	BatchSize    int                       `yaml:"batch_size"`
	Insecure     bool                      `yaml:"insecure"`
	CACertPath   string                    `yaml:"ca_cert_path"`
	CertPath     string                    `yaml:"cert_path"`
	KeyPath      string                    `yaml:"key_path"`
	Collectors     map[string]CollectorConfig `yaml:"collectors"`
	Hook           HookConfig                `yaml:"hook"`
	AutoUpdate         bool                      `yaml:"auto_update"`
	UpdateCheckURL     string                    `yaml:"update_check_url"`
	HeartbeatInterval  time.Duration             `yaml:"heartbeat_interval"`
}

// CollectorConfig defines per-collector settings.
type CollectorConfig struct {
	Enabled  bool                   `yaml:"enabled"`
	Interval time.Duration          `yaml:"interval"`
	Options  map[string]interface{} `yaml:"options"`
}

// HookConfig defines settings for the bellator-hook daemon.
type HookConfig struct {
	Enabled    bool   `yaml:"enabled"`
	SocketPath string `yaml:"socket_path"`
	AutoInstall bool  `yaml:"auto_install"`
}

// Load reads and parses a YAML configuration file from the given path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}

	// Allow explicit opt-in to insecure mode via env var (development only)
	insecureDefault := os.Getenv("BELLATOR_INSECURE") == "true"

	cfg := &Config{
		// Defaults — TLS required unless BELLATOR_INSECURE=true
		ServerAddr:     "localhost:50051",
		ShipInterval:   10 * time.Second,
		BatchSize:      100,
		Insecure:       insecureDefault,
		Collectors:     make(map[string]CollectorConfig),
		AutoUpdate:         true,
		UpdateCheckURL:     "https://bellator-api.kraitos.io",
		HeartbeatInterval:  60 * time.Second,
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config file %s: %w", path, err)
	}

	return cfg, nil
}
