package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"go.uber.org/zap"
)

// Store persists offset and state information for incremental file reads.
// It tracks the last-read byte offset for each file path so that the agent
// can resume reading after a restart without re-processing old data.
//
// State is persisted to ~/.bellator/state.json.
type Store struct {
	logger  *zap.Logger
	path    string
	offsets map[string]int64
	mu      sync.RWMutex
}

// state is the on-disk representation of the store.
type state struct {
	Offsets map[string]int64 `json:"offsets"`
}

// NewStore creates a new store, loading any previously persisted state.
func NewStore(logger *zap.Logger) *Store {
	stateDir := defaultStateDir()
	s := &Store{
		logger:  logger.Named("store"),
		path:    filepath.Join(stateDir, "state.json"),
		offsets: make(map[string]int64),
	}

	if err := s.Load(); err != nil {
		s.logger.Debug("no previous state loaded", zap.Error(err))
	}

	return s
}

// GetOffset returns the last-read byte offset for the given file path.
// Returns 0 if the file has not been read before.
func (s *Store) GetOffset(path string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.offsets[path]
}

// SetOffset records the last-read byte offset for the given file path.
func (s *Store) SetOffset(path string, offset int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.offsets[path] = offset
}

// Save persists the current state to disk.
func (s *Store) Save() error {
	s.mu.RLock()
	st := state{
		Offsets: make(map[string]int64, len(s.offsets)),
	}
	for k, v := range s.offsets {
		st.Offsets[k] = v
	}
	s.mu.RUnlock()

	// Ensure directory exists
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}

	// Write atomically via temp file
	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0640); err != nil {
		return fmt.Errorf("write state file: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}

	s.logger.Debug("state saved", zap.Int("offsets", len(st.Offsets)))
	return nil
}

// Load reads previously persisted state from disk.
func (s *Store) Load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}

	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse state file: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range st.Offsets {
		s.offsets[k] = v
	}

	s.logger.Info("state loaded", zap.Int("offsets", len(s.offsets)))
	return nil
}

// defaultStateDir returns the directory where agent state files are stored.
func defaultStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "/tmp/bellator"
	}
	return filepath.Join(home, ".bellator")
}
