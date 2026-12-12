package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFileVsLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	t.Setenv("OPCA_VAULT", "env-vault")
	t.Setenv("OPCA_AUTH", "desktop")
	t.Setenv("OPCA_ACCOUNT", "Work Account")

	// Missing file still loads defaults cleanly; LoadFile must ignore OPCA_* env vars.
	diskEmpty, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile(missing): %v", err)
	}
	if diskEmpty.AuthMode != "auto" || diskEmpty.Vault != "" || diskEmpty.Account != "" {
		t.Fatalf("LoadFile leaked env or unexpected defaults: %+v", diskEmpty)
	}

	effEmpty, err := Load(path)
	if err != nil {
		t.Fatalf("Load(missing): %v", err)
	}
	if effEmpty.AuthMode != "desktop" || effEmpty.Vault != "env-vault" || effEmpty.Account != "Work Account" {
		t.Fatalf("Load did not apply env overlays: %+v", effEmpty)
	}

	// Save persists with 0600 permissions and LoadFile recovers saved values without env bleed.
	want := &Config{
		AuthMode:         "service-account",
		Vault:            "PKI-Default",
		RootVault:        "PKI-Root",
		CAVault:          "PKI-Inter",
		SSHVault:         "SSH-Vault",
		DefaultCA:        "home-inter",
		DefaultSSHUserCA: "eng-user",
		SSHProfiles: map[string]SSHProfile{
			"prod": {
				CA:         "eng-user",
				PubKey:     "op://Personal/Laptop Key/public key",
				Principals: []string{"alice", "deploy"},
				TTL:        "8h",
				Out:        "~/.ssh/opca_prod-cert.pub",
			},
		},
	}
	if err := Save(path, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on config file, got %o", info.Mode().Perm())
	}

	gotDisk, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile(saved): %v", err)
	}
	if gotDisk.Vault != "PKI-Default" || gotDisk.AuthMode != "service-account" || gotDisk.Account != "" {
		t.Fatalf("LoadFile did not return raw file contents: %+v", gotDisk)
	}
	prof, ok := gotDisk.SSHProfiles["prod"]
	if !ok || prof.PubKey != "op://Personal/Laptop Key/public key" || len(prof.Principals) != 2 {
		t.Fatalf("SSHProfiles round-trip mismatch: %+v", gotDisk.SSHProfiles)
	}
}

func TestEffectiveVaultPrecedence(t *testing.T) {
	cfg := &Config{
		Vault:     "Default",
		RootVault: "RootCfg",
		CAVault:   "CACfg",
		SSHVault:  "SSHCfg",
	}
	if got := cfg.EffectiveRootVault("FlagRoot", "FlagVault"); got != "FlagRoot" {
		t.Fatalf("EffectiveRootVault flagRoot=%q", got)
	}
	if got := cfg.EffectiveRootVault("", "FlagVault"); got != "FlagVault" {
		t.Fatalf("EffectiveRootVault flagVault=%q", got)
	}
	if got := cfg.EffectiveRootVault("", ""); got != "RootCfg" {
		t.Fatalf("EffectiveRootVault cfg=%q", got)
	}
	if got := (&Config{Vault: "Fallback", CAVault: "CAOnly"}).EffectiveRootVault("", ""); got != "CAOnly" {
		t.Fatalf("EffectiveRootVault fallback to CAVault=%q", got)
	}
	if got := cfg.EffectiveCAVault("", ""); got != "CACfg" {
		t.Fatalf("EffectiveCAVault cfg=%q", got)
	}
	if got := (&Config{Vault: "Fallback"}).EffectiveCAVault("", ""); got != "Fallback" {
		t.Fatalf("EffectiveCAVault fallback=%q", got)
	}
	if got := cfg.EffectiveSSHVault("", ""); got != "SSHCfg" {
		t.Fatalf("EffectiveSSHVault cfg=%q", got)
	}
}
