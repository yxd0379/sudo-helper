package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
)

// InstallOptions configures installation into /opt/sudo-helper/.
type InstallOptions struct {
	InstallRoot  string
	User         string
	ServerID     string
	KeyID        string
	PublicKeyB64 string
	PolicyMode   string
	Ensure       bool
	Start        *DaemonOptions
}

// DaemonOptions configures the session started as part of an installation.
type DaemonOptions struct {
	TTL  time.Duration
	Idle time.Duration
}

// Manifest tracks every file and directory created by install for clean uninstallation.
type Manifest struct {
	Version     int      `json:"version"`
	InstallRoot string   `json:"install_root"`
	RuntimeDir  string   `json:"runtime_dir"`
	InstalledAt string   `json:"installed_at"`
	Files       []string `json:"files"`
	Dirs        []string `json:"dirs"`
}

// Install installs the server binary, config, and manifest into root-owned directories.
func Install(opts InstallOptions) (*Config, *Manifest, error) {
	if os.Geteuid() != 0 {
		return nil, nil, errors.New("install must run as root (use sudo)")
	}
	if opts.InstallRoot == "" {
		opts.InstallRoot = DefaultInstallRoot
	}
	if opts.User == "" {
		return nil, nil, errors.New("missing --user (SSH username allowed to connect)")
	}
	if _, _, err := LookupUserIDs(opts.User); err != nil {
		return nil, nil, err
	}
	if opts.ServerID == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			return nil, nil, errors.New("missing --server-id and failed to read hostname")
		}
		opts.ServerID = host
	}
	if opts.KeyID == "" {
		opts.KeyID = "default"
	}
	if _, err := crypto.ParsePublicKeyB64(opts.PublicKeyB64); err != nil {
		return nil, nil, fmt.Errorf("invalid --pubkey: %w", err)
	}
	if opts.PolicyMode == "" {
		opts.PolicyMode = PolicyModeAllowSigned
	}

	lifecycleLock, err := lockLifecycle(opts.InstallRoot)
	if err != nil {
		return nil, nil, err
	}
	defer lifecycleLock.Close()

	configuration, manifest, err := installFiles(opts)
	if err != nil {
		return nil, nil, err
	}
	if opts.Start != nil {
		if _, err := startDaemon(opts.InstallRoot, opts.Start.TTL, opts.Start.Idle); err != nil {
			return configuration, manifest, fmt.Errorf("start installed daemon: %w", err)
		}
	}
	return configuration, manifest, nil
}

// installFiles records the managed paths before publishing the registration
// and executable so an interrupted installation can be repaired or removed.
func installFiles(options InstallOptions) (*Config, *Manifest, error) {
	binDir := filepath.Join(options.InstallRoot, "bin")
	configDir := filepath.Join(options.InstallRoot, "etc")
	logDir := filepath.Join(options.InstallRoot, "log")
	for _, directory := range []string{options.InstallRoot, binDir, configDir, logDir} {
		if err := ensureInstallDirectory(directory); err != nil {
			return nil, nil, err
		}
	}

	manifest := newManifest(options.InstallRoot)
	binaryPath := filepath.Join(binDir, "sudo-helper-server")
	configPath := filepath.Join(configDir, "config.json")
	manifestPath := filepath.Join(configDir, "manifest.json")
	auditPath := filepath.Join(logDir, "audit.log")

	existing, err := readInstalledConfig(configPath)
	if err != nil {
		return nil, nil, err
	}
	configuration, err := installConfiguration(options, existing)
	if err != nil {
		return nil, nil, err
	}

	if options.Ensure && existing != nil {
		currentManifest, err := readManifest(options.InstallRoot, manifestPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		binaryErr := VerifyRootOwned(binaryPath, false)
		if binaryErr != nil && !errors.Is(binaryErr, os.ErrNotExist) {
			return nil, nil, binaryErr
		}
		if currentManifest != nil && binaryErr == nil {
			return configuration, currentManifest, nil
		}
	}

	if err := stopDaemon(options.InstallRoot); err != nil {
		return nil, nil, fmt.Errorf("stop daemon before updating installation: %w", err)
	}
	installationLock, err := lockInstallation(options.InstallRoot)
	if err != nil {
		return nil, nil, formatLockError("acquire installation lock before replacing files", options.InstallRoot, err)
	}
	defer installationLock.Close()

	if err := ensureAuditLog(auditPath); err != nil {
		return nil, nil, err
	}
	if err := writeInstallJSON(manifestPath, manifest); err != nil {
		return nil, nil, fmt.Errorf("write installation manifest: %w", err)
	}
	if err := writeInstallJSON(configPath, configuration); err != nil {
		return nil, nil, fmt.Errorf("write config: %w", err)
	}

	executable, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("locate server executable: %w", err)
	}
	if filepath.Clean(executable) != binaryPath {
		if err := copyInstalledBinary(executable, binaryPath); err != nil {
			return nil, nil, fmt.Errorf("install binary: %w", err)
		}
	} else if err := VerifyRootOwned(binaryPath, false); err != nil {
		return nil, nil, err
	}
	return configuration, manifest, nil
}

func newManifest(installRoot string) *Manifest {
	binDir := filepath.Join(installRoot, "bin")
	configDir := filepath.Join(installRoot, "etc")
	logDir := filepath.Join(installRoot, "log")
	return &Manifest{
		Version:     1,
		InstallRoot: installRoot,
		RuntimeDir:  ResolveRuntimeDir(installRoot, true),
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files: []string{
			filepath.Join(binDir, "sudo-helper-server"),
			filepath.Join(configDir, "config.json"),
			filepath.Join(configDir, "manifest.json"),
			filepath.Join(logDir, "audit.log"),
		},
		Dirs: []string{binDir, configDir, logDir, installRoot},
	}
}

func ensureInstallDirectory(path string) error {
	if err := os.Mkdir(path, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return VerifyRootOwned(path, true)
}

func ensureAuditLog(path string) error {
	if err := VerifyRootOwned(path, false); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	logFile, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
	if err != nil {
		return fmt.Errorf("create audit log: %w", err)
	}
	return logFile.Close()
}

func readInstalledConfig(path string) (*Config, error) {
	err := VerifyRootOwned(path, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return LoadConfig(path)
}

func installConfiguration(options InstallOptions, existing *Config) (*Config, error) {
	if existing != nil && options.Ensure {
		if existing.AllowedUser != options.User || existing.Clients[options.KeyID].PublicKeyB64 != options.PublicKeyB64 {
			return nil, errors.New("existing server registration does not match this SSH user and signing key")
		}
		return existing, nil
	}

	configuration := &Config{
		Version:     1,
		ServerID:    options.ServerID,
		AllowedUser: options.User,
		Clients:     make(map[string]ClientKey),
		Policy:      PolicyConfig{Mode: options.PolicyMode},
	}
	if existing != nil {
		if existing.ServerID != "" {
			configuration.ServerID = existing.ServerID
		}
		for keyID, registeredKey := range existing.Clients {
			configuration.Clients[keyID] = registeredKey
		}
		configuration.Policy = existing.Policy
	}
	configuration.Clients[options.KeyID] = ClientKey{PublicKeyB64: options.PublicKeyB64}
	return configuration, nil
}

// Uninstall stops any running daemon and deletes all files/dirs listed in manifest.json.
func Uninstall(installRoot string, keepLogs bool) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root (use sudo)")
	}
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	lifecycleLock, err := lockLifecycle(installRoot)
	if err != nil {
		return err
	}
	defer lifecycleLock.Close()

	if err := VerifyRootOwned(installRoot, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	manifestPath := filepath.Join(installRoot, "etc", "manifest.json")
	configDir := filepath.Dir(manifestPath)
	if err := VerifyRootOwned(configDir, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	manifest, err := readManifest(installRoot, manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		manifest = newManifest(installRoot)
	} else if err != nil {
		return err
	}
	if err := stopDaemon(installRoot); err != nil {
		return fmt.Errorf("stop daemon before uninstall: %w", err)
	}
	lock, err := lockInstallation(installRoot)
	if err != nil {
		return formatLockError("lock installation for uninstall", installRoot, err)
	}
	defer lock.Close()

	for _, dir := range RuntimeDirCandidates(installRoot) {
		if err := removeRuntimeFiles(dir); err != nil {
			return err
		}
	}

	auditLog := filepath.Join(installRoot, "log", "audit.log")
	binPath := filepath.Join(installRoot, "bin", "sudo-helper-server")
	for _, f := range manifest.Files {
		if f == manifestPath || f == binPath || (keepLogs && f == auditLog) {
			continue
		}
		if err := VerifyRootOwned(filepath.Dir(f), true); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove file %s: %w", f, err)
		}
	}
	if slices.Contains(manifest.Files, binPath) {
		if err := VerifyRootOwned(filepath.Dir(binPath), true); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(binPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove server binary: %w", err)
		}
	}
	if err := os.Remove(manifestPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove manifest: %w", err)
	}

	for _, directory := range manifest.Dirs {
		if err := removeEmptyDir(directory); err != nil {
			return fmt.Errorf("remove dir %s: %w", directory, err)
		}
	}
	return nil
}

func readManifest(installRoot, path string) (*Manifest, error) {
	if err := VerifyRootOwned(path, false); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if err := validateManifest(installRoot, &manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func validateManifest(installRoot string, m *Manifest) error {
	if m.Version != 1 || m.InstallRoot != installRoot {
		return errors.New("manifest version or install root does not match this installation")
	}
	if m.RuntimeDir != "" && !slices.Contains(RuntimeDirCandidates(installRoot), m.RuntimeDir) {
		return fmt.Errorf("unexpected runtime path in manifest: %s", m.RuntimeDir)
	}
	files := []string{
		filepath.Join(installRoot, "bin", "sudo-helper-server"),
		filepath.Join(installRoot, "etc", "config.json"),
		filepath.Join(installRoot, "etc", "manifest.json"),
		filepath.Join(installRoot, "log", "audit.log"),
	}
	dirs := []string{installRoot, filepath.Join(installRoot, "bin"), filepath.Join(installRoot, "etc"), filepath.Join(installRoot, "log")}
	for _, f := range m.Files {
		if !slices.Contains(files, f) {
			return fmt.Errorf("unexpected file in manifest: %s", f)
		}
	}
	for _, d := range m.Dirs {
		if !slices.Contains(dirs, d) {
			return fmt.Errorf("unexpected directory in manifest: %s", d)
		}
	}
	return nil
}

func removeRuntimeFiles(dir string) error {
	if err := VerifyRootOwned(dir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	lock, err := lockInstallation(dir)
	if err != nil {
		return formatLockError("lock runtime directory for cleanup", dir, err)
	}
	defer lock.Close()
	for _, name := range []string{"server.sock", "server.pid"} {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if (name == "server.sock" && info.Mode()&os.ModeSocket == 0) ||
			(name == "server.pid" && !info.Mode().IsRegular()) {
			return fmt.Errorf("unexpected runtime file type: %s", path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return removeEmptyDir(dir)
}

func removeEmptyDir(dir string) error {
	err := os.Remove(dir)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

func writeInstallJSON(path string, value any) error {
	return writeInstallFile(path, 0644, func(output io.Writer) error {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	})
}

func copyInstalledBinary(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()

	return writeInstallFile(destination, 0755, func(output io.Writer) error {
		_, err := io.Copy(output, input)
		return err
	})
}

func writeInstallFile(path string, mode os.FileMode, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".sudo-helper-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()

	if err := write(file); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
