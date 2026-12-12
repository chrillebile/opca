package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/internal/store/memory"
)

func TestDiscoverSSHPubKeysAndDefaults(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id_ed25519", "id_ed25519.pub", "id_ed25519-cert.pub", "id_rsa.pub", "known_hosts"} {
		if err := os.WriteFile(filepath.Join(sshDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := discoverSSHPubKeys(home)
	want := []string{
		filepath.Join(sshDir, "id_ed25519.pub"),
		filepath.Join(sshDir, "id_rsa.pub"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("discoverSSHPubKeys = %v, want %v", got, want)
	}

	if out := defaultSSHCertOutPath("/home/alice/.ssh/id_ed25519.pub"); out != "/home/alice/.ssh/id_ed25519-cert.pub" {
		t.Fatalf("unexpected defaultSSHCertOutPath: %q", out)
	}
}

func TestTUIValidatorsAndFormatters(t *testing.T) {
	if err := validateTTLInput("90d"); err != nil {
		t.Fatalf("expected valid TTL, got %v", err)
	}
	if err := validateTTLInput("bad"); err == nil {
		t.Fatal("expected error for invalid TTL")
	}

	if err := validateSANsForProfile("", ca.ProfileServer); err == nil {
		t.Fatal("expected server profile without SANs to fail validation")
	}
	if err := validateSANsForProfile("dns:api.internal,ip:10.0.0.1", ca.ProfileServer); err != nil {
		t.Fatalf("expected valid SANs to pass: %v", err)
	}
	if err := validateSANsForProfile("", ca.ProfileClient); err != nil {
		t.Fatalf("expected client profile without SANs to pass: %v", err)
	}

	opt := formatX509CertOption(&store.X509CertRecord{
		CommonName: "api.internal",
		Serial:     "00112233445566778899",
		Profile:    "server",
		Status:     store.StatusActive,
		NotAfter:   time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
	})
	if opt != "api.internal [00112233] (server, active, exp 2027-01-02)" {
		t.Fatalf("unexpected formatted cert option: %q", opt)
	}
}

func TestListX509CAsForVaultsSplitVault(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("PKI-Root", "PKI-Intermediate")
	svc := service.New(mem)

	if _, err := svc.InitRootCA(ctx, service.InitRootRequest{
		Name:       "root-ca",
		Vault:      "PKI-Root",
		CommonName: "Root CA",
		TTL:        365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitIntermediateCA(ctx, service.InitIntermediateRequest{
		Name:        "inter-ca",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root-ca",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter CA",
		TTL:         180 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	cas, err := listX509CAsForVaults(ctx, svc, "PKI-Intermediate", "PKI-Root", "PKI-Intermediate")
	if err != nil {
		t.Fatalf("listX509CAsForVaults: %v", err)
	}
	if len(cas) != 2 {
		t.Fatalf("expected 2 CAs across split vaults without duplicates, got %d", len(cas))
	}
}
