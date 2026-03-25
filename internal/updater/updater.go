package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"time"

	"go.uber.org/zap"

	"github.com/adserosecurity/bellator-agent/internal/version"
)

type updateResponse struct {
	UpdateAvailable bool   `json:"update_available"`
	LatestVersion   string `json:"latest_version"`
	DownloadURL     string `json:"download_url"`
	ChecksumSHA256  string `json:"checksum_sha256"`
}

type Updater struct {
	checkURL string
	deviceID string
	interval time.Duration
	logger   *zap.Logger
}

func New(checkURL, deviceID string, logger *zap.Logger) *Updater {
	return &Updater{
		checkURL: checkURL,
		deviceID: deviceID,
		interval: 1 * time.Hour,
		logger:   logger.Named("updater"),
	}
}

func (u *Updater) Run(ctx context.Context) {
	// Initial delay to let agent fully start
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
	}

	u.check()

	ticker := time.NewTicker(u.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.check()
		}
	}
}

func (u *Updater) check() {
	url := fmt.Sprintf("%s/api/v1/agent/updates/?os=%s&arch=%s&version=%s",
		u.checkURL, runtime.GOOS, runtime.GOARCH, version.Version)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		u.logger.Warn("update check failed", zap.Error(err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		u.logger.Debug("update check returned non-200", zap.Int("status", resp.StatusCode))
		return
	}

	var result updateResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		u.logger.Warn("failed to parse update response", zap.Error(err))
		return
	}

	if !result.UpdateAvailable {
		u.logger.Debug("agent is up to date", zap.String("version", version.Version))
		return
	}

	u.logger.Info("update available",
		zap.String("current", version.Version),
		zap.String("latest", result.LatestVersion),
	)

	if err := u.apply(result); err != nil {
		u.logger.Error("failed to apply update", zap.Error(err))
	}
}

func (u *Updater) apply(update updateResponse) error {
	// Download to temp file
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(update.DownloadURL)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned status %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "bellator-agent-update-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	// Download and compute hash simultaneously
	hasher := sha256.New()
	writer := io.MultiWriter(tmpFile, hasher)

	if _, err := io.Copy(writer, resp.Body); err != nil {
		tmpFile.Close()
		return fmt.Errorf("download update binary: %w", err)
	}
	tmpFile.Close()

	// Verify checksum
	gotHash := hex.EncodeToString(hasher.Sum(nil))
	if gotHash != update.ChecksumSHA256 {
		return fmt.Errorf("checksum mismatch: got %s, want %s", gotHash, update.ChecksumSHA256)
	}

	// Get current executable path
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}

	// Make new binary executable
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return fmt.Errorf("chmod update binary: %w", err)
	}

	// Atomic rename to replace current binary
	if err := os.Rename(tmpPath, exePath); err != nil {
		return fmt.Errorf("replace binary: %w", err)
	}

	u.logger.Info("update applied — restart required",
		zap.String("new_version", update.LatestVersion),
	)

	return nil
}
