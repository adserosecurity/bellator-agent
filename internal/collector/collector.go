package collector

import (
	"context"

	"github.com/adserosecurity/bellator-agent/pkg/models"
)

// Collector is the interface that all telemetry collectors must implement.
// Each collector watches a specific data source (Claude Code files, processes, etc.)
// and emits events on its channel when new activity is detected.
type Collector interface {
	// Name returns a unique identifier for this collector (e.g., "claude", "yara").
	Name() string

	// Start begins collecting events. The context controls the collector's lifecycle.
	// Implementations should launch goroutines for watching/polling and return immediately.
	Start(ctx context.Context) error

	// Stop gracefully shuts down the collector, releasing file watchers and other resources.
	Stop() error

	// Events returns a read-only channel on which the collector emits events.
	// The caller reads from this channel and forwards events to the shipper.
	Events() <-chan *models.Event
}

// HealthReporter is an optional interface that collectors can implement
// to report their health status for agent heartbeats.
type HealthReporter interface {
	Health() models.EngineStatus
}
