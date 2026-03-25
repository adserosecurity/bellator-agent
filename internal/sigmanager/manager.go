package sigmanager

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.uber.org/zap"
)

// Manager handles downloading, verifying, and distributing detection signatures
// across all detection engines (YARA, ClamAV, IOC, Sigma, AI tool signatures).
//
// Signature lifecycle:
//  1. Agent's GetConfig gRPC call returns latest signature versions
//  2. Manager compares to locally stored versions
//  3. If newer versions available, downloads bundles from DO Spaces (presigned URLs)
//  4. Verifies bundle SHA256 hash
//  5. Extracts to local signature directories
//  6. Notifies detection engines to hot-reload
type Manager struct {
	logger  *zap.Logger
	baseDir string

	// Current local signature versions
	versions map[string]string // engine name → version string

	// Callbacks to notify engines of updates
	reloadCallbacks map[string]func() error
}

func NewManager(logger *zap.Logger) *Manager {
	return &Manager{
		logger:          logger.Named("sig_manager"),
		baseDir:         defaultSigDir(),
		versions:        make(map[string]string),
		reloadCallbacks: make(map[string]func() error),
	}
}

// RegisterEngine registers a detection engine's reload callback.
// Called during agent initialization for each enabled engine.
func (m *Manager) RegisterEngine(name string, reloadFn func() error) {
	m.reloadCallbacks[name] = reloadFn
}

// CheckForUpdates compares local signature versions against the backend's latest.
// Downloads and installs new signatures if available.
// bundleHashes maps engine name to the expected SHA256 hash of the bundle.
func (m *Manager) CheckForUpdates(remoteVersions map[string]string, downloadURLs map[string]string, bundleHashes map[string]string) error {
	for engine, remoteVersion := range remoteVersions {
		localVersion := m.versions[engine]
		if localVersion == remoteVersion {
			continue
		}

		m.logger.Info("signature update available",
			zap.String("engine", engine),
			zap.String("local", localVersion),
			zap.String("remote", remoteVersion),
		)

		url, ok := downloadURLs[engine]
		if !ok {
			continue
		}

		expectedHash := bundleHashes[engine]

		if err := m.downloadAndInstall(engine, remoteVersion, url, expectedHash); err != nil {
			m.logger.Error("failed to update signatures",
				zap.String("engine", engine),
				zap.Error(err),
			)
			continue
		}

		// Notify engine to reload
		if reload, ok := m.reloadCallbacks[engine]; ok {
			if err := reload(); err != nil {
				m.logger.Error("failed to reload engine after signature update",
					zap.String("engine", engine),
					zap.Error(err),
				)
			}
		}

		m.versions[engine] = remoteVersion
		m.logger.Info("signatures updated",
			zap.String("engine", engine),
			zap.String("version", remoteVersion),
		)
	}

	return nil
}

func (m *Manager) downloadAndInstall(engine, version, url, expectedHash string) error {
	destDir := filepath.Join(m.baseDir, engine)
	if err := os.MkdirAll(destDir, 0750); err != nil {
		return fmt.Errorf("create signature dir: %w", err)
	}

	// Download bundle from presigned URL
	resp, err := http.Get(url) //nolint:gosec // presigned URL from trusted backend
	if err != nil {
		return fmt.Errorf("download bundle: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download bundle: HTTP %d", resp.StatusCode)
	}

	// Read entire bundle into memory for hash verification
	bundleData, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}

	// Verify SHA256 hash
	if expectedHash != "" {
		hash := sha256.Sum256(bundleData)
		actualHash := hex.EncodeToString(hash[:])
		if actualHash != expectedHash {
			return fmt.Errorf("hash mismatch: expected %s, got %s", expectedHash, actualHash)
		}
		m.logger.Debug("bundle hash verified",
			zap.String("engine", engine),
			zap.String("hash", actualHash),
		)
	}

	// Extract tar.gz archive to destDir
	if err := extractTarGz(bundleData, destDir); err != nil {
		return fmt.Errorf("extract bundle: %w", err)
	}

	// Write version file
	versionFile := filepath.Join(m.baseDir, engine+".version")
	if err := os.WriteFile(versionFile, []byte(version), 0640); err != nil {
		return fmt.Errorf("write version file: %w", err)
	}

	return nil
}

// extractTarGz extracts a tar.gz archive from data into destDir.
func extractTarGz(data []byte, destDir string) error {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar next: %w", err)
		}

		// Sanitize path to prevent directory traversal
		cleanName := filepath.Clean(header.Name)
		if strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) {
			continue // skip suspicious paths
		}
		target := filepath.Join(destDir, cleanName)

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0750); err != nil {
				return fmt.Errorf("mkdir %s: %w", target, err)
			}
		case tar.TypeReg:
			// Ensure parent directory exists
			if err := os.MkdirAll(filepath.Dir(target), 0750); err != nil {
				return fmt.Errorf("mkdir parent %s: %w", target, err)
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode)&0750)
			if err != nil {
				return fmt.Errorf("create %s: %w", target, err)
			}
			if _, err := io.Copy(f, tr); err != nil { //nolint:gosec // bounded by tar entry size
				f.Close()
				return fmt.Errorf("write %s: %w", target, err)
			}
			f.Close()
		}
	}
	return nil
}

// GetVersion returns the locally installed version for an engine.
func (m *Manager) GetVersion(engine string) string {
	return m.versions[engine]
}

// LoadVersions reads version files from disk to populate the local versions map.
// Called during agent startup.
func (m *Manager) LoadVersions() {
	engines := []string{"yara", "ioc", "sigma", "clamav"}
	for _, engine := range engines {
		versionFile := filepath.Join(m.baseDir, engine+".version")
		data, err := os.ReadFile(versionFile)
		if err != nil {
			continue
		}
		version := strings.TrimSpace(string(data))
		if version != "" {
			m.versions[engine] = version
			m.logger.Info("loaded signature version",
				zap.String("engine", engine),
				zap.String("version", version),
			)
		}
	}
}

func defaultSigDir() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\Bellator\signatures`
	default:
		return "/var/lib/bellator/signatures"
	}
}
