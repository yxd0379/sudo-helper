package client

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareInitDeploymentKeepsUploadsSeparate(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "server")
	if err := os.WriteFile(binary, []byte("test server"), 0600); err != nil {
		t.Fatal(err)
	}
	options := InitCommandOptions{
		Host:          "test-host",
		ServerBinPath: binary,
		PublicKeyB64:  "test-public-key",
		ensure:        true,
	}
	first, err := prepareInitDeployment(options)
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareInitDeployment(options)
	if err != nil {
		t.Fatal(err)
	}
	if first.destination == second.destination {
		t.Fatal("two deployments share an upload destination")
	}
	_, staging, ok := strings.Cut(first.destination, ":")
	if !ok || !strings.Contains(first.script, staging) {
		t.Fatal("installer does not use its own upload destination")
	}
	sum, err := FileSHA256(binary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first.script, sum) {
		t.Fatal("installer does not check the expected local digest")
	}
	check := strings.Index(first.script, "sha256sum -c")
	runInstaller := strings.Index(first.script, `"$staging_dir/server" install`)
	if check < 0 || runInstaller <= check {
		t.Fatal("installer must verify the protected copy before running it")
	}
	if !strings.Contains(first.script, "--ensure") {
		t.Fatal("setup must preserve existing registrations under the server lifecycle lock")
	}
	if !strings.Contains(first.script, "${SUDO_USER:-}") {
		t.Fatal("installer should guard SUDO_USER with :- under set -eu")
	}

	upgradeOpts := options
	upgradeOpts.ensure = false
	upgrade, err := prepareInitDeployment(upgradeOpts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(upgrade.script, "--ensure") {
		t.Fatalf("upgrade deployment should omit --ensure, got %q", upgrade.script)
	}
}

func TestParseProbeOutputStates(t *testing.T) {
	missingOut := []byte("sudo-helper-platform Linux x86_64\nsudo-helper-state missing\n")
	st, err := parseProbeOutput(missingOut)
	if err != nil {
		t.Fatalf("missing probe failed: %v", err)
	}
	if st.Installed || st.Running || st.Platform != "Linux x86_64" {
		t.Fatalf("unexpected missing state: %+v", st)
	}

	runningOut := []byte("sudo-helper-platform Linux aarch64\nsudo-helper-state running\nsudo-helper-version sudo-helper-server v0.1.1\nsudo-helper-sha256 deadbeef\nsudo-helper-config\n{\"clients\":{\"default\":{\"public_key_b64\":\"abc\"}}}\n")
	st, err = parseProbeOutput(runningOut)
	if err != nil {
		t.Fatalf("running probe failed: %v", err)
	}
	if !st.Installed || !st.Running || st.ServerVersion != "v0.1.1" || st.ServerSHA256 != "deadbeef" || st.Clients["default"].PublicKeyB64 != "abc" {
		t.Fatalf("unexpected running state: %+v", st)
	}

	incompleteOutput := []byte(`sudo-helper-platform Linux x86_64
sudo-helper-state incomplete
sudo-helper-config
{"clients":{"default":{"public_key_b64":"registered-public-key"}}}
`)
	incomplete, err := parseProbeOutput(incompleteOutput)
	if err != nil {
		t.Fatal(err)
	}
	if incomplete.Installed || incomplete.Running || incomplete.Clients["default"].PublicKeyB64 != "registered-public-key" {
		t.Fatalf("incomplete setup lost the existing registration: %+v", incomplete)
	}
}

func TestNeedsServerUpgrade(t *testing.T) {
	cases := []struct {
		name      string
		state     Installation
		clientVer string
		localSHA  string
		want      bool
	}{
		{
			name:      "not_installed",
			state:     Installation{Installed: false},
			clientVer: "v0.1.1",
			localSHA:  "abc",
			want:      false,
		},
		{
			name:      "legacy_unversioned",
			state:     Installation{Installed: true, ServerVersion: "", ServerSHA256: "abc"},
			clientVer: "v0.1.1",
			localSHA:  "abc",
			want:      true,
		},
		{
			name:      "version_mismatch",
			state:     Installation{Installed: true, ServerVersion: "v0.1.0", ServerSHA256: "abc"},
			clientVer: "v0.1.1",
			localSHA:  "abc",
			want:      true,
		},
		{
			name:      "same_version_hash_mismatch",
			state:     Installation{Installed: true, ServerVersion: "v0.1.1", ServerSHA256: "old"},
			clientVer: "v0.1.1",
			localSHA:  "new",
			want:      true,
		},
		{
			name:      "up_to_date",
			state:     Installation{Installed: true, ServerVersion: "v0.1.1", ServerSHA256: "ABCD"},
			clientVer: "v0.1.1",
			localSHA:  "abcd",
			want:      false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NeedsServerUpgrade(tc.state, tc.clientVer, tc.localSHA); got != tc.want {
				t.Fatalf("NeedsServerUpgrade() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBundledServerBinaryRejectsUnsupportedPlatform(t *testing.T) {
	if _, err := BundledServerBinary("Darwin arm64"); err == nil {
		t.Fatal("expected error for unsupported non-Linux platform")
	}
}

func TestPortableRemoteScript(t *testing.T) {
	const script = `target='SSH demo'
printf '%s\n' "$target"`
	shells := []string{"/bin/sh"}
	if loginShell, err := exec.LookPath("tcsh"); err == nil {
		shells = append(shells, loginShell)
	}

	for _, shell := range shells {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			command := exec.Command(shell, "-c", portableRemoteScript(script))
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("run remote script with %s: %v (%s)", shell, err, output)
			}
			if string(output) != "SSH demo\n" {
				t.Fatalf("unexpected remote script output: %q", output)
			}
		})
	}
}
