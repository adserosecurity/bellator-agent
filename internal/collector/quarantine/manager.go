package quarantine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/adserosecurity/bellator-agent/pkg/models"
	"go.uber.org/zap"
)

// Manager isolates detected threats by moving them to an encrypted quarantine directory.
// Files are encrypted at rest to prevent accidental execution, and metadata is preserved
// for investigation and potential restoration.
type Manager struct {
	logger        *zap.Logger
	quarantineDir string
	maxSizeMB     int
	encryptionKey []byte // AES-256 key (generated on first run, stored locally)

	mu       sync.Mutex
	metadata map[string]*QuarantinedItem // keyed by ID
	events   chan<- models.Event         // optional event sink
}

// QuarantinedItem represents a file that has been quarantined.
type QuarantinedItem struct {
	ID              string    `json:"id"`
	OriginalPath    string    `json:"original_path"`
	QuarantinePath  string    `json:"quarantine_path"`
	SHA256          string    `json:"sha256"`
	Size            int64     `json:"size"`
	DetectionEngine string   `json:"detection_engine"` // yara, clamav, ioc
	DetectionRule   string    `json:"detection_rule"`
	QuarantinedAt   time.Time `json:"quarantined_at"`
	Status          string    `json:"status"` // quarantined, restored, deleted
}

// QuarantineReason describes why a file was quarantined.
type QuarantineReason struct {
	Engine string // yara, clamav, ioc
	Rule   string // Rule/signature name
}

func NewManager(logger *zap.Logger) *Manager {
	m := &Manager{
		logger:        logger.Named("quarantine"),
		quarantineDir: defaultQuarantineDir(),
		maxSizeMB:     500,
		metadata:      make(map[string]*QuarantinedItem),
	}
	return m
}

// SetEventChannel sets the channel where quarantine events are emitted.
func (m *Manager) SetEventChannel(events chan<- models.Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = events
}

// Init ensures the quarantine directory exists, loads or generates the
// encryption key, and loads any persisted metadata.
func (m *Manager) Init() error {
	if err := os.MkdirAll(m.quarantineDir, 0700); err != nil {
		return fmt.Errorf("create quarantine dir: %w", err)
	}

	key, err := m.loadOrCreateKey()
	if err != nil {
		return fmt.Errorf("init encryption key: %w", err)
	}
	m.encryptionKey = key

	if err := m.loadMetadata(); err != nil {
		m.logger.Warn("could not load quarantine metadata, starting fresh", zap.Error(err))
		m.metadata = make(map[string]*QuarantinedItem)
	}

	return nil
}

// Quarantine moves a file to the quarantine directory and encrypts it.
func (m *Manager) Quarantine(filePath string, detection QuarantineReason) (*QuarantinedItem, error) {
	// Ensure quarantine directory exists
	if err := os.MkdirAll(m.quarantineDir, 0700); err != nil {
		return nil, fmt.Errorf("create quarantine dir: %w", err)
	}

	// Lazily initialise key if Init() was not called
	if m.encryptionKey == nil {
		key, err := m.loadOrCreateKey()
		if err != nil {
			return nil, fmt.Errorf("init encryption key: %w", err)
		}
		m.encryptionKey = key
	}

	// Generate quarantine ID
	id := fmt.Sprintf("q_%d", time.Now().UnixNano())
	qPath := filepath.Join(m.quarantineDir, id+".enc")

	// Read original file
	plaintext, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read file for quarantine: %w", err)
	}

	// Encrypt and write to quarantine
	encrypted, err := m.encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt file: %w", err)
	}

	if err := os.WriteFile(qPath, encrypted, 0600); err != nil {
		return nil, fmt.Errorf("write quarantined file: %w", err)
	}

	// Remove original file
	if err := os.Remove(filePath); err != nil {
		m.logger.Warn("could not remove original file after quarantine",
			zap.String("path", filePath), zap.Error(err))
	}

	item := &QuarantinedItem{
		ID:              id,
		OriginalPath:    filePath,
		QuarantinePath:  qPath,
		Size:            int64(len(plaintext)),
		DetectionEngine: detection.Engine,
		DetectionRule:   detection.Rule,
		QuarantinedAt:   time.Now(),
		Status:          "quarantined",
	}

	m.mu.Lock()
	m.metadata[id] = item
	m.mu.Unlock()

	if err := m.saveMetadata(); err != nil {
		m.logger.Error("failed to persist quarantine metadata", zap.Error(err))
	}

	m.emitEvent("quarantined", item)

	m.logger.Info("file quarantined",
		zap.String("original", filePath),
		zap.String("engine", detection.Engine),
		zap.String("rule", detection.Rule),
	)

	return item, nil
}

// Restore decrypts a quarantined file and restores it to its original location.
// Should only be called via dashboard admin action.
func (m *Manager) Restore(id string) error {
	m.mu.Lock()
	item, ok := m.metadata[id]
	m.mu.Unlock()

	if !ok {
		return fmt.Errorf("quarantine item %q not found", id)
	}

	if item.Status != "quarantined" {
		return fmt.Errorf("item %q has status %q, cannot restore", id, item.Status)
	}

	// Read encrypted file
	ciphertext, err := os.ReadFile(item.QuarantinePath)
	if err != nil {
		return fmt.Errorf("read quarantined file: %w", err)
	}

	// Decrypt
	plaintext, err := m.decrypt(ciphertext)
	if err != nil {
		return fmt.Errorf("decrypt quarantined file: %w", err)
	}

	// Ensure the original directory exists
	if err := os.MkdirAll(filepath.Dir(item.OriginalPath), 0755); err != nil {
		return fmt.Errorf("create original directory: %w", err)
	}

	// Write decrypted file back to original path
	if err := os.WriteFile(item.OriginalPath, plaintext, 0644); err != nil {
		return fmt.Errorf("write restored file: %w", err)
	}

	// Remove encrypted file from vault
	if err := os.Remove(item.QuarantinePath); err != nil {
		m.logger.Warn("could not remove quarantine file after restore",
			zap.String("path", item.QuarantinePath), zap.Error(err))
	}

	// Update metadata
	m.mu.Lock()
	item.Status = "restored"
	m.mu.Unlock()

	if err := m.saveMetadata(); err != nil {
		m.logger.Error("failed to persist quarantine metadata after restore", zap.Error(err))
	}

	m.emitEvent("restored", item)

	m.logger.Info("file restored from quarantine",
		zap.String("id", id),
		zap.String("original_path", item.OriginalPath),
	)

	return nil
}

// Delete permanently removes a quarantined file.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	item, ok := m.metadata[id]
	m.mu.Unlock()

	if !ok {
		return fmt.Errorf("quarantine item %q not found", id)
	}

	// Remove encrypted file from vault
	if err := os.Remove(item.QuarantinePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove quarantine file: %w", err)
	}

	// Remove from metadata
	m.mu.Lock()
	delete(m.metadata, id)
	m.mu.Unlock()

	if err := m.saveMetadata(); err != nil {
		m.logger.Error("failed to persist quarantine metadata after delete", zap.Error(err))
	}

	m.emitEvent("deleted", item)

	m.logger.Info("quarantined file deleted",
		zap.String("id", id),
		zap.String("original_path", item.OriginalPath),
	)

	return nil
}

// List returns all quarantined items (including restored entries for audit trail).
func (m *Manager) List() ([]QuarantinedItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	items := make([]QuarantinedItem, 0, len(m.metadata))
	for _, item := range m.metadata {
		items = append(items, *item)
	}
	return items, nil
}

// --- encryption helpers ---

func (m *Manager) encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(m.encryptionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (m *Manager) decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(m.encryptionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, data := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, data, nil)
}

// --- key persistence ---

func (m *Manager) keyPath() string {
	return filepath.Join(m.quarantineDir, "quarantine.key")
}

func (m *Manager) loadOrCreateKey() ([]byte, error) {
	kp := m.keyPath()

	// Try to load existing key
	key, err := os.ReadFile(kp)
	if err == nil {
		if len(key) == 32 {
			m.logger.Debug("loaded existing quarantine encryption key", zap.String("path", kp))
			return key, nil
		}
		m.logger.Warn("quarantine key file has wrong size, regenerating",
			zap.Int("got", len(key)), zap.Int("want", 32))
	}

	// Generate new 32-byte key
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(kp), 0700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}

	if err := os.WriteFile(kp, key, 0600); err != nil {
		return nil, fmt.Errorf("write encryption key: %w", err)
	}

	m.logger.Info("generated new quarantine encryption key", zap.String("path", kp))
	return key, nil
}

// --- metadata persistence ---

func (m *Manager) metadataPath() string {
	return filepath.Join(m.quarantineDir, "metadata.json")
}

func (m *Manager) loadMetadata() error {
	mp := m.metadataPath()

	data, err := os.ReadFile(mp)
	if os.IsNotExist(err) {
		m.metadata = make(map[string]*QuarantinedItem)
		return nil
	}
	if err != nil {
		return fmt.Errorf("read metadata file: %w", err)
	}

	var items []*QuarantinedItem
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("parse metadata file: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.metadata = make(map[string]*QuarantinedItem, len(items))
	for _, item := range items {
		m.metadata[item.ID] = item
	}

	m.logger.Info("loaded quarantine metadata", zap.Int("items", len(items)))
	return nil
}

func (m *Manager) saveMetadata() error {
	m.mu.Lock()
	items := make([]*QuarantinedItem, 0, len(m.metadata))
	for _, item := range m.metadata {
		items = append(items, item)
	}
	m.mu.Unlock()

	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	mp := m.metadataPath()
	if err := os.WriteFile(mp, data, 0600); err != nil {
		return fmt.Errorf("write metadata file: %w", err)
	}

	return nil
}

// --- event emission ---

func (m *Manager) emitEvent(action string, item *QuarantinedItem) {
	m.mu.Lock()
	ch := m.events
	m.mu.Unlock()

	if ch == nil {
		return
	}

	ch <- models.Event{
		Type:      models.EventQuarantineAction,
		Timestamp: time.Now(),
		Payload: models.QuarantineEvent{
			Action:       action,
			FilePath:     item.OriginalPath,
			QuarantineID: item.ID,
			Engine:       item.DetectionEngine,
			Rule:         item.DetectionRule,
		},
	}
}

func defaultQuarantineDir() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\Bellator\quarantine`
	default:
		return "/var/lib/bellator/quarantine"
	}
}
