package netmon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	psnet "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/config"
	"github.com/adserosecurity/bellator-agent/pkg/models"
)

const EventLLMConnection = "ai_llm_connection"

// LLMConnectionPayload describes a detected network connection to an LLM provider.
type LLMConnectionPayload struct {
	Provider    string `json:"provider"`
	RemoteAddr  string `json:"remote_addr"`
	RemotePort  uint16 `json:"remote_port"`
	LocalPort   uint16 `json:"local_port"`
	ProcessName string `json:"process_name,omitempty"`
	PID         int32  `json:"pid,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
	IsLocal     bool   `json:"is_local"`
	DetectedVia string `json:"detected_via"` // "dns_match", "port_match", "sni_match"
}

// dedupKey uniquely identifies a (process, destination) pair for deduplication.
type dedupKey struct {
	pid        int32
	remoteAddr string
	remotePort uint16
}

// Collector monitors active network connections for traffic to known LLM API
// endpoints and local inference servers. It periodically scans the connection
// table, resolves remote IPs to hostnames, and emits events when LLM-related
// connections are detected.
type Collector struct {
	logger *zap.Logger
	cfg    config.CollectorConfig
	events chan *models.Event

	// scanInterval controls how often the connection table is scanned.
	scanInterval time.Duration

	// dedupWindow controls how long a (process, destination) pair is suppressed
	// after being reported.
	dedupWindow time.Duration

	// seen tracks recently reported connections for deduplication.
	seen   map[dedupKey]time.Time
	seenMu sync.Mutex

	// dnsCache caches reverse DNS lookups to avoid repeated queries.
	dnsCache   map[string]string
	dnsCacheMu sync.RWMutex

	// forwardDNS maps resolved IPs to their known domain provider names.
	// Populated at start by forward-resolving all known LLM domains.
	forwardDNS   map[string]string
	forwardDNSMu sync.RWMutex

	cancel context.CancelFunc
}

// NewCollector creates a new network monitor collector.
func NewCollector(cfg config.CollectorConfig, logger *zap.Logger) *Collector {
	scanInterval := cfg.Interval
	if scanInterval == 0 {
		scanInterval = 10 * time.Second
	}

	dedupWindow := 5 * time.Minute
	if opts := cfg.Options; opts != nil {
		if dw, ok := opts["dedup_window"]; ok {
			if s, ok := dw.(string); ok {
				if d, err := time.ParseDuration(s); err == nil {
					dedupWindow = d
				}
			}
		}
	}

	return &Collector{
		logger:       logger.Named("netmon_collector"),
		cfg:          cfg,
		events:       make(chan *models.Event, 4096),
		scanInterval: scanInterval,
		dedupWindow:  dedupWindow,
		seen:         make(map[dedupKey]time.Time),
		dnsCache:     make(map[string]string),
		forwardDNS:   make(map[string]string),
	}
}

func (c *Collector) Name() string { return "netmon" }

func (c *Collector) Events() <-chan *models.Event { return c.events }

// Start begins periodic scanning of network connections.
func (c *Collector) Start(ctx context.Context) error {
	ctx, c.cancel = context.WithCancel(ctx)

	// Pre-resolve known LLM domains to IPs for direct IP matching
	// (more reliable than reverse DNS).
	c.resolveKnownDomains()

	go c.scanLoop(ctx)
	go c.refreshForwardDNS(ctx)

	c.logger.Info("netmon collector started",
		zap.Duration("scan_interval", c.scanInterval),
		zap.Duration("dedup_window", c.dedupWindow),
		zap.Int("forward_dns_entries", len(c.forwardDNS)),
	)

	return nil
}

// resolveKnownDomains performs forward DNS lookups on all known LLM API domains
// and caches the resulting IPs for fast matching by IP address.
func (c *Collector) resolveKnownDomains() {
	c.forwardDNSMu.Lock()
	defer c.forwardDNSMu.Unlock()

	for domain, provider := range llmAPIDomains {
		// Skip wildcard domains — can't forward-resolve them.
		if strings.Contains(domain, "*") {
			continue
		}

		ips, err := net.LookupHost(domain)
		if err != nil {
			c.logger.Debug("forward DNS lookup failed",
				zap.String("domain", domain), zap.Error(err))
			continue
		}

		for _, ip := range ips {
			c.forwardDNS[ip] = provider
		}
	}

	c.logger.Debug("forward DNS cache populated",
		zap.Int("ip_count", len(c.forwardDNS)))
}

// refreshForwardDNS periodically re-resolves known domains to keep the IP cache
// current (DNS records change, CDN rotations, etc.).
func (c *Collector) refreshForwardDNS(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.resolveKnownDomains()
		}
	}
}

// Stop gracefully shuts down the collector.
func (c *Collector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// scanLoop runs the periodic connection scan.
func (c *Collector) scanLoop(ctx context.Context) {
	// Scan immediately on start.
	c.scanConnections()

	ticker := time.NewTicker(c.scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.scanConnections()
		}
	}
}

// scanConnections enumerates active TCP connections and checks each one against
// known LLM API domains and local inference ports.
func (c *Collector) scanConnections() {
	conns, err := psnet.Connections("tcp")
	if err != nil {
		c.logger.Debug("failed to enumerate connections", zap.Error(err))
		return
	}

	// Periodically prune expired dedup entries.
	c.pruneDedup()

	for _, conn := range conns {
		// Only interested in established connections.
		if conn.Status != "ESTABLISHED" {
			continue
		}

		remoteIP := conn.Raddr.IP
		remotePort := uint16(conn.Raddr.Port)
		localPort := uint16(conn.Laddr.Port)
		pid := conn.Pid

		if remoteIP == "" {
			continue
		}

		var provider string
		var detectedVia string
		isLocal := false

		// Check for local inference ports first.
		if isLoopback(remoteIP) {
			if name, ok := localInferencePorts[remotePort]; ok {
				provider = name
				detectedVia = "port_match"
				isLocal = true
			}
		}

		// If not a local match, try forward DNS cache first (IP -> provider),
		// then fall back to reverse DNS lookup.
		if provider == "" && !isLoopback(remoteIP) {
			// Fast path: check pre-resolved forward DNS cache.
			c.forwardDNSMu.RLock()
			if p, ok := c.forwardDNS[remoteIP]; ok {
				provider = p
				detectedVia = "ip_match"
			}
			c.forwardDNSMu.RUnlock()

			// Slow path: reverse DNS lookup.
			if provider == "" {
				hostname := c.resolveIP(remoteIP)
				if hostname != "" {
					if p, ok := matchLLMDomain(hostname); ok {
						provider = p
						detectedVia = "dns_match"
					}
				}
			}
		}

		// No match found; skip this connection.
		if provider == "" {
			continue
		}

		// Deduplication: skip if we recently reported this (pid, remote) pair.
		key := dedupKey{pid: pid, remoteAddr: remoteIP, remotePort: remotePort}
		if c.isDuplicate(key) {
			continue
		}

		// Resolve process information.
		procName, cmdline := c.resolveProcess(pid)

		payload := LLMConnectionPayload{
			Provider:    provider,
			RemoteAddr:  remoteIP,
			RemotePort:  remotePort,
			LocalPort:   localPort,
			ProcessName: procName,
			PID:         pid,
			CommandLine: cmdline,
			IsLocal:     isLocal,
			DetectedVia: detectedVia,
		}

		c.emit(&models.Event{
			ID:        generateEventID(),
			Type:      EventLLMConnection,
			Timestamp: time.Now(),
			Payload:   payload,
		})

		c.logger.Info("detected LLM connection",
			zap.String("provider", provider),
			zap.String("remote", fmt.Sprintf("%s:%d", remoteIP, remotePort)),
			zap.Int32("pid", pid),
			zap.String("process", procName),
			zap.String("detected_via", detectedVia),
		)
	}
}

// resolveIP performs a reverse DNS lookup for the given IP, using a cache to
// avoid repeated lookups. Returns the first hostname found, or empty string.
func (c *Collector) resolveIP(ip string) string {
	c.dnsCacheMu.RLock()
	if hostname, ok := c.dnsCache[ip]; ok {
		c.dnsCacheMu.RUnlock()
		return hostname
	}
	c.dnsCacheMu.RUnlock()

	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		// Cache the miss so we don't retry constantly.
		c.dnsCacheMu.Lock()
		c.dnsCache[ip] = ""
		c.dnsCacheMu.Unlock()
		return ""
	}

	// LookupAddr returns names with a trailing dot; trim it.
	hostname := strings.TrimSuffix(names[0], ".")

	c.dnsCacheMu.Lock()
	c.dnsCache[ip] = hostname
	c.dnsCacheMu.Unlock()

	return hostname
}

// resolveProcess attempts to get the process name and command line for a PID.
func (c *Collector) resolveProcess(pid int32) (name string, cmdline string) {
	if pid <= 0 {
		return "", ""
	}

	proc, err := process.NewProcess(pid)
	if err != nil {
		return "", ""
	}

	name, _ = proc.Name()
	cmdline, _ = proc.Cmdline()
	return name, cmdline
}

// isDuplicate checks whether we've recently reported this connection. If not,
// it records the current time and returns false.
func (c *Collector) isDuplicate(key dedupKey) bool {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()

	if lastSeen, ok := c.seen[key]; ok {
		if time.Since(lastSeen) < c.dedupWindow {
			return true
		}
	}

	c.seen[key] = time.Now()
	return false
}

// pruneDedup removes expired entries from the deduplication map.
func (c *Collector) pruneDedup() {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()

	now := time.Now()
	for key, lastSeen := range c.seen {
		if now.Sub(lastSeen) >= c.dedupWindow {
			delete(c.seen, key)
		}
	}
}

// emit sends an event on the events channel. If the channel is full, the event
// is dropped and a warning is logged.
func (c *Collector) emit(evt *models.Event) {
	select {
	case c.events <- evt:
	default:
		c.logger.Warn("netmon collector event channel full, dropping event",
			zap.String("type", evt.Type))
	}
}

// matchLLMDomain checks whether a hostname matches any known LLM API domain,
// including wildcard patterns. Returns the provider name and true if matched.
func matchLLMDomain(hostname string) (string, bool) {
	hostname = strings.ToLower(hostname)

	// Exact match first.
	if provider, ok := llmAPIDomains[hostname]; ok {
		return provider, true
	}

	// Wildcard match: patterns like "*.openai.azure.com" or "bedrock-runtime.*.amazonaws.com"
	for pattern, provider := range llmAPIDomains {
		if !strings.Contains(pattern, "*") {
			continue
		}
		if matchWildcard(pattern, hostname) {
			return provider, true
		}
	}

	return "", false
}

// matchWildcard performs simple wildcard matching where * matches any single
// domain label (segment between dots). For example:
//
//	"*.openai.azure.com" matches "myinstance.openai.azure.com"
//	"bedrock-runtime.*.amazonaws.com" matches "bedrock-runtime.us-east-1.amazonaws.com"
func matchWildcard(pattern, hostname string) bool {
	patternParts := strings.Split(pattern, ".")
	hostParts := strings.Split(hostname, ".")

	if len(patternParts) != len(hostParts) {
		return false
	}

	for i, pp := range patternParts {
		if pp == "*" {
			continue
		}
		if !strings.EqualFold(pp, hostParts[i]) {
			return false
		}
	}

	return true
}

// isLoopback returns true if the given IP string is a loopback address.
func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback()
}

// generateEventID produces a unique event ID based on the current time in nanoseconds.
func generateEventID() string {
	return fmt.Sprintf("evt_%d", time.Now().UnixNano())
}
