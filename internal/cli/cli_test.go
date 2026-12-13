package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/internal/store/memory"
	"github.com/chrillebile/opca/internal/tui"
	"golang.org/x/crypto/ssh"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func runCLI(t *testing.T, st store.Store, cfgPath string, isTTY bool, runTUI func(context.Context, *service.Service, *config.Config, string, tui.Options) error, args ...string) (string, error) {
	out, _, err := runCLIWithIO(t, st, cfgPath, "", isTTY, runTUI, args...)
	return out, err
}

func runCLIWithIO(t *testing.T, st store.Store, cfgPath, stdin string, isTTY bool, runTUI func(context.Context, *service.Service, *config.Config, string, tui.Options) error, args ...string) (string, string, error) {
	t.Helper()
	var out bytes.Buffer
	var errOut bytes.Buffer
	cmd := NewRootCmd(Deps{
		Version: "test",
		In:      strings.NewReader(stdin),
		Out:     &out,
		Err:     &errOut,
		StoreFactory: func(context.Context, *config.Config, GlobalFlags) (store.Store, error) {
			return st, nil
		},
		IsTTY:  func() bool { return isTTY },
		RunTUI: runTUI,
	})
	fullArgs := append([]string{"--config", cfgPath}, args...)
	cmd.SetArgs(fullArgs)
	err := cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestCLIEndToEndX509AndSSH(t *testing.T) {
	mem := memory.New("PKI-Root", "PKI-Intermediate", "App-Secrets", "SSH-CA")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	// 1. Config set/show/vaults
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set",
		"--auth", "service-account",
		"--vault", "PKI-Intermediate",
		"--root-vault", "PKI-Root",
		"--ca-vault", "PKI-Intermediate",
		"--ssh-vault", "SSH-CA",
	); err != nil {
		t.Fatalf("config set: %v", err)
	}
	cfgOut, err := runCLI(t, mem, cfgPath, false, nil, "config", "show")
	if err != nil || !strings.Contains(cfgOut, "PKI-Root") {
		t.Fatalf("config show: out=%q err=%v", cfgOut, err)
	}
	vaultsOut, err := runCLI(t, mem, cfgPath, false, nil, "config", "vaults")
	if err != nil || !strings.Contains(vaultsOut, "App-Secrets") {
		t.Fatalf("config vaults: out=%q err=%v", vaultsOut, err)
	}

	// 2. X.509 Root + Intermediate + List + Export
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ca", "init", "home-root", "--cn", "Home Root CA", "--ttl", "10y",
	); err != nil {
		t.Fatalf("ca init: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ca", "intermediate", "home-inter", "--issuer", "home-root", "--cn", "Home Intermediate CA",
		"--permitted-dns", ".internal", "--ttl", "3y",
	); err != nil {
		t.Fatalf("ca intermediate: %v", err)
	}
	caListOut, err := runCLI(t, mem, cfgPath, false, nil, "ca", "list")
	if err != nil || !strings.Contains(caListOut, "home-root") || !strings.Contains(caListOut, "home-inter") {
		t.Fatalf("ca list missing CAs: out=%q err=%v", caListOut, err)
	}
	chainPath := filepath.Join(tmpDir, "inter-chain.pem")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ca", "export", "home-inter", "--chain", "--out", chainPath,
	); err != nil {
		t.Fatalf("ca export: %v", err)
	}

	// 3. Issue leaf cert + check 0600 permissions + sign CSR + renew + revoke + CRL + verify
	leafCertPath := filepath.Join(tmpDir, "api.crt.pem")
	leafKeyPath := filepath.Join(tmpDir, "api.key.pem")
	leafChainPath := filepath.Join(tmpDir, "api.chain.pem")
	issueJSON, err := runCLI(t, mem, cfgPath, false, nil,
		"--json",
		"cert", "issue",
		"--ca", "home-inter",
		"--cn", "api.internal",
		"--san", "dns:api.internal",
		"--san", "ip:10.0.0.5",
		"--profile", "server",
		"--ttl", "90d",
		"--out-cert", leafCertPath,
		"--out-key", leafKeyPath,
		"--out-chain", leafChainPath,
	)
	if err != nil {
		t.Fatalf("cert issue: %v", err)
	}
	var issuedRes service.X509CertResult
	if err := json.Unmarshal([]byte(issueJSON), &issuedRes); err != nil {
		t.Fatalf("unmarshal cert issue JSON: %v\n%s", err, issueJSON)
	}
	keyInfo, err := os.Stat(leafKeyPath)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key file, got info=%v err=%v", keyInfo, err)
	}

	// Sign CSR
	csrKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "db.internal"},
		DNSNames: []string{"db.internal"},
	}, csrKey)
	csrPath := filepath.Join(tmpDir, "db.csr")
	if err := os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	dbCertPath := filepath.Join(tmpDir, "db.crt.pem")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "sign", "--ca", "home-inter", "--csr", csrPath, "--profile", "server", "--out-cert", dbCertPath,
	); err != nil {
		t.Fatalf("cert sign: %v", err)
	}

	// List, Show, Export
	certListOut, err := runCLI(t, mem, cfgPath, false, nil, "cert", "list", "--ca", "home-inter")
	if err != nil || !strings.Contains(certListOut, "api.internal") || !strings.Contains(certListOut, "db.internal") {
		t.Fatalf("cert list unexpected: out=%q err=%v", certListOut, err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "cert", "show", issuedRes.Record.Serial); err != nil {
		t.Fatalf("cert show: %v", err)
	}
	exportDir := filepath.Join(tmpDir, "exported-cert")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "export", issuedRes.Record.Serial, "--include-key", "--fullchain", "--out-dir", exportDir,
	); err != nil {
		t.Fatalf("cert export: %v", err)
	}

	// Renew with --revoke-old
	renewedCertPath := filepath.Join(tmpDir, "api-renewed.crt.pem")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "renew", issuedRes.Record.Serial, "--revoke-old", "--out-cert", renewedCertPath,
	); err != nil {
		t.Fatalf("cert renew: %v", err)
	}

	// Revoke db.internal explicitly too
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "revoke", "db.internal", "--reason", "key-compromise",
	); err != nil {
		t.Fatalf("cert revoke: %v", err)
	}

	// Generate & export CRL
	crlPath := filepath.Join(tmpDir, "inter.crl.pem")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"crl", "generate", "--ca", "home-inter", "--out", crlPath,
	); err != nil {
		t.Fatalf("crl generate: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"crl", "export", "--ca", "home-inter",
	); err != nil {
		t.Fatalf("crl export: %v", err)
	}

	// Verify old revoked cert fails with --check-crl while renewed passes
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"verify", "--ca", "home-inter", "--cert", leafCertPath, "--dns", "api.internal", "--check-crl",
	); err == nil {
		t.Fatal("expected verify --check-crl to fail for revoked cert")
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"verify", "--ca", "home-inter", "--cert", renewedCertPath, "--dns", "api.internal", "--check-crl",
	); err != nil {
		t.Fatalf("expected renewed cert to verify with --check-crl: %v", err)
	}

	// 4. SSH CA + Sign + Issue + List + Show + Export + Revoke + KRL
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "ca", "init", "eng-user", "--role", "user",
	); err != nil {
		t.Fatalf("ssh ca init user: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "ca", "init", "eng-host", "--role", "host",
	); err != nil {
		t.Fatalf("ssh ca init host: %v", err)
	}
	sshCAList, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "ca", "list")
	if err != nil || !strings.Contains(sshCAList, "eng-user") || !strings.Contains(sshCAList, "eng-host") {
		t.Fatalf("ssh ca list: out=%q err=%v", sshCAList, err)
	}
	snippetOut, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "ca", "snippet", "eng-user")
	if err != nil || !strings.Contains(snippetOut, "TrustedUserCAKeys") {
		t.Fatalf("ssh ca snippet: out=%q err=%v", snippetOut, err)
	}

	userPub, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "alice@laptop")
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(tmpDir, "id_alice.pub")
	if err := os.WriteFile(pubPath, []byte(userPub.AuthorizedKey), 0o644); err != nil {
		t.Fatal(err)
	}
	signedCertOutPath := filepath.Join(tmpDir, "id_alice-cert.pub")
	sshSignJSON, err := runCLI(t, mem, cfgPath, false, nil,
		"--json",
		"ssh", "sign",
		"--ca", "eng-user",
		"--pub-key", pubPath,
		"--principals", "alice,deploy",
		"--key-id", "alice@corp",
		"--ttl", "8h",
		"--out", signedCertOutPath,
	)
	if err != nil {
		t.Fatalf("ssh sign: %v", err)
	}
	var signedSSH service.SSHCertResult
	if err := json.Unmarshal([]byte(sshSignJSON), &signedSSH); err != nil {
		t.Fatalf("unmarshal ssh sign JSON: %v", err)
	}
	if signedSSH.KeyRef != "" {
		t.Fatalf("expected empty KeyRef for ssh sign, got %q", signedSSH.KeyRef)
	}

	sshIssueDir := filepath.Join(tmpDir, "ssh-issued")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "issue", "--ca", "eng-user", "--principals", "ci", "--key-id", "ci-bot", "--out-dir", sshIssueDir,
	); err != nil {
		t.Fatalf("ssh issue: %v", err)
	}

	// Native 1Password SSH Key item flag
	nativeJSON, err := runCLI(t, mem, cfgPath, false, nil,
		"--json",
		"ssh", "issue", "--ca", "eng-user", "--principals", "alice", "--key-id", "alice-agent", "--native-ssh-item",
	)
	if err != nil {
		t.Fatalf("ssh issue --native-ssh-item: %v", err)
	}
	var nativeRes service.SSHCertResult
	if err := json.Unmarshal([]byte(nativeJSON), &nativeRes); err != nil {
		t.Fatalf("unmarshal native ssh issue JSON: %v", err)
	}
	if !nativeRes.Record.NativeSSHItem {
		t.Fatalf("expected NativeSSHItem=true in JSON response")
	}
	if nativeRes.KeyRef == "" {
		t.Fatalf("expected non-empty KeyRef for ssh issue")
	}
	nativeShow, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "show", nativeRes.Record.Serial)
	if err != nil || !strings.Contains(nativeShow, "1Password SSH Key") {
		t.Fatalf("expected Item Type line in ssh cert show: out=%q err=%v", nativeShow, err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "issue", "--ca", "eng-user", "--key-type", "ecdsa-p256", "--principals", "alice", "--key-id", "bad", "--native-ssh-item",
	); err == nil {
		t.Fatal("expected ssh issue --native-ssh-item with ecdsa-p256 to fail")
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "issue", "--ca", "eng-host", "--principals", "web-1.internal", "--key-id", "web-1", "--native-ssh-item",
	); err == nil {
		t.Fatal("expected ssh issue --native-ssh-item with host CA to fail")
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "list", "--ca", "eng-user"); err != nil {
		t.Fatalf("ssh cert list: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "show", signedSSH.Record.Serial); err != nil {
		t.Fatalf("ssh cert show: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "revoke", signedSSH.Record.Serial); err != nil {
		t.Fatalf("ssh cert revoke: %v", err)
	}
	krlPath := filepath.Join(tmpDir, "revoked.krl")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "krl", "generate", "--ca", "eng-user", "--comment", "cli test", "--out", krlPath,
	); err != nil {
		t.Fatalf("ssh krl generate: %v", err)
	}
	krlExportPath := filepath.Join(tmpDir, "revoked-export.krl")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "krl", "export", "--ca", "eng-user", "--out", krlExportPath,
	); err != nil {
		t.Fatalf("ssh krl export: %v", err)
	}
}

func TestBareRootInteractiveVsHelp(t *testing.T) {
	mem := memory.New("Default")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	// Non-TTY: prints help, does not invoke TUI
	called := false
	out, err := runCLI(t, mem, cfgPath, false, func(context.Context, *service.Service, *config.Config, string, tui.Options) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("bare non-TTY root failed: %v", err)
	}
	if called {
		t.Fatal("expected TUI not to launch when IsTTY=false")
	}
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("expected help output, got %q", out)
	}

	// TTY without --non-interactive: launches TUI
	called = false
	if _, err := runCLI(t, mem, cfgPath, true, func(context.Context, *service.Service, *config.Config, string, tui.Options) error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("bare TTY root failed: %v", err)
	}
	if !called {
		t.Fatal("expected TUI to launch when IsTTY=true")
	}

	// TTY with --non-interactive: prints help, does not launch TUI
	called = false
	out, err = runCLI(t, mem, cfgPath, true, func(context.Context, *service.Service, *config.Config, string, tui.Options) error {
		called = true
		return nil
	}, "--non-interactive")
	if err != nil {
		t.Fatalf("bare TTY --non-interactive failed: %v", err)
	}
	if called {
		t.Fatal("expected TUI not to launch when --non-interactive is set")
	}
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("expected help output, got %q", out)
	}
}

func TestConfigSetIgnoresEnvVars(t *testing.T) {
	mem := memory.New("PKI-Intermediate")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set", "--auth", "service-account", "--vault", "PKI-Intermediate",
	); err != nil {
		t.Fatalf("initial config set: %v", err)
	}

	t.Setenv("OPCA_AUTH", "desktop")
	t.Setenv("OPCA_ACCOUNT", "Temp Env Account")
	t.Setenv("OPCA_VAULT", "scratch-env")

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set", "--default-ca", "home-inter",
	); err != nil {
		t.Fatalf("second config set: %v", err)
	}

	got, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if got.DefaultCA != "home-inter" {
		t.Fatalf("DefaultCA = %q, want home-inter", got.DefaultCA)
	}
	if got.Vault != "PKI-Intermediate" {
		t.Fatalf("OPCA_VAULT bled into config.yaml: Vault=%q", got.Vault)
	}
	if got.AuthMode != "service-account" || got.Account != "" {
		t.Fatalf("OPCA_AUTH/OPCA_ACCOUNT bled into config.yaml: %+v", got)
	}
}

func TestCLIWorkflowDeltas(t *testing.T) {
	mem := memory.New("PKI-Root", "PKI-Intermediate", "SSH-CA")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	personalKey, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "laptop-key")
	if err != nil {
		t.Fatal(err)
	}
	pubRef := "op://Personal/Laptop SSH/public key"
	mem.SetSecret(pubRef, personalKey.AuthorizedKey)

	loginCertPath := filepath.Join(tmpDir, "opca_prod-cert.pub")
	if err := config.Save(cfgPath, &config.Config{
		AuthMode:  "service-account",
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAVault:   "PKI-Intermediate",
		SSHVault:  "SSH-CA",
		SSHProfiles: map[string]config.SSHProfile{
			"prod": {
				CA:         "eng-user",
				PubKey:     pubRef,
				Principals: []string{"alice", "deploy"},
				TTL:        "8h",
				Out:        loginCertPath,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "init", "home-root", "--cn", "Root", "--ttl", "10y"); err != nil {
		t.Fatalf("ca init: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "intermediate", "home-inter", "--issuer", "home-root", "--ttl", "3y"); err != nil {
		t.Fatalf("ca intermediate: %v", err)
	}

	// Root-leaf guardrail
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-root", "--root-vault", "PKI-Root", "--ca-vault", "PKI-Root",
		"--cn", "direct.internal", "--san", "dns:direct.internal", "--ttl", "30d",
	); err == nil {
		t.Fatal("expected cert issue directly under root CA without --allow-root-leaf to fail")
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-root", "--root-vault", "PKI-Root", "--ca-vault", "PKI-Root",
		"--allow-root-leaf", "--cn", "direct.internal", "--san", "dns:direct.internal", "--ttl", "30d",
	); err != nil {
		t.Fatalf("expected cert issue under root CA with --allow-root-leaf to succeed: %v", err)
	}

	// PKCS#12 export
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-inter", "--cn", "svc.internal", "--san", "dns:svc.internal", "--ttl", "90d",
	); err != nil {
		t.Fatal(err)
	}
	p12Path := filepath.Join(tmpDir, "svc.p12")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "export", "svc.internal", "--out-p12", p12Path, "--p12-pass", "bundle-pass",
	); err != nil {
		t.Fatalf("cert export --out-p12: %v", err)
	}
	p12Info, err := os.Stat(p12Path)
	if err != nil || p12Info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 .p12 file, got info=%v err=%v", p12Info, err)
	}
	p12Bytes, err := os.ReadFile(p12Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := pkcs12.DecodeChain(p12Bytes, "bundle-pass"); err != nil {
		t.Fatalf("pkcs12.DecodeChain: %v", err)
	}

	// Store PKCS#12 in 1Password (--store-p12) + auto-generated passphrase + reuse on export & renew + op:// resolution
	issueP12Out, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-inter", "--cn", "ha-iphone", "--profile", "client", "--ttl", "365d", "--store-p12",
	)
	if err != nil {
		t.Fatalf("cert issue --store-p12: %v", err)
	}
	if !strings.Contains(issueP12Out, "P12 Pass Ref:") || !strings.Contains(issueP12Out, "/p12_passphrase") {
		t.Fatalf("expected P12 Pass Ref in output, got:\n%s", issueP12Out)
	}
	showP12Out, err := runCLI(t, mem, cfgPath, false, nil, "cert", "show", "ha-iphone")
	if err != nil || !strings.Contains(showP12Out, "P12 Pass Ref:") {
		t.Fatalf("expected P12 Pass Ref in cert show, out=%q err=%v", showP12Out, err)
	}
	storedRec, err := mem.GetX509Cert(context.Background(), "PKI-Intermediate", "ha-iphone")
	if err != nil {
		t.Fatal(err)
	}
	if storedRec.PKCS12Passphrase == "" || strings.Contains(issueP12Out, storedRec.PKCS12Passphrase) || strings.Contains(showP12Out, storedRec.PKCS12Passphrase) {
		t.Fatalf("expected non-empty saved passphrase never printed in CLI output")
	}

	// cert export --out-p12 without --p12-pass reuses the saved 1Password passphrase
	haP12Path := filepath.Join(tmpDir, "ha-iphone.p12")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "export", "ha-iphone", "--out-p12", haP12Path,
	); err != nil {
		t.Fatalf("cert export --out-p12 (reusing saved pass): %v", err)
	}
	haP12Bytes, err := os.ReadFile(haP12Path)
	if err != nil {
		t.Fatal(err)
	}
	p12PassRef := store.SecretRef(storedRec.VaultName, storedRec.ItemTitle, "p12_passphrase")
	resolvedPass, err := mem.ResolveSecret(context.Background(), p12PassRef)
	if err != nil || resolvedPass != storedRec.PKCS12Passphrase {
		t.Fatalf("ResolveSecret(%s): got=%q err=%v", p12PassRef, resolvedPass, err)
	}
	if _, _, _, err := pkcs12.DecodeChain(haP12Bytes, resolvedPass); err != nil {
		t.Fatalf("DecodeChain(reused saved pass): %v", err)
	}

	// --p12-pass op://... resolves from 1Password
	mem.SetSecret("op://PKI-Intermediate/Custom P12 Secret/password", "from-op-vault")
	opP12Path := filepath.Join(tmpDir, "op-secret.p12")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-inter", "--cn", "ha-android", "--profile", "client", "--ttl", "365d",
		"--out-p12", opP12Path, "--p12-pass", "op://PKI-Intermediate/Custom P12 Secret/password",
	); err != nil {
		t.Fatalf("cert issue --p12-pass op://: %v", err)
	}
	opP12Bytes, err := os.ReadFile(opP12Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := pkcs12.DecodeChain(opP12Bytes, "from-op-vault"); err != nil {
		t.Fatalf("DecodeChain(op://): %v", err)
	}

	// cert renew inherits saved passphrase + --store-p12 and writes valid --out-p12
	renewedP12Path := filepath.Join(tmpDir, "ha-iphone-renewed.p12")
	renewOut, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "renew", "ha-iphone", "--revoke-old", "--out-p12", renewedP12Path,
	)
	if err != nil {
		t.Fatalf("cert renew --out-p12 (inherited): %v", err)
	}
	if !strings.Contains(renewOut, "P12 Pass Ref:") {
		t.Fatalf("expected P12 Pass Ref in renew output, got:\n%s", renewOut)
	}
	renewedP12Bytes, err := os.ReadFile(renewedP12Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := pkcs12.DecodeChain(renewedP12Bytes, resolvedPass); err != nil {
		t.Fatalf("DecodeChain(renewed inherited pass): %v", err)
	}

	// cert renew --out-p12 without a passphrase on a non-store-p12 cert must fail BEFORE renewing/revoking
	badRenewP12 := filepath.Join(tmpDir, "bad-renew.p12")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "renew", "ha-android", "--revoke-old", "--out-p12", badRenewP12,
	); err == nil {
		t.Fatal("expected cert renew --out-p12 without passphrase on non-store-p12 cert to fail")
	}
	androidRec, err := mem.GetX509Cert(context.Background(), "PKI-Intermediate", "ha-android")
	if err != nil {
		t.Fatalf("expected original ha-android to remain uniquely queryable (no duplicate renewed cert): %v", err)
	}
	if androidRec.Status != store.StatusActive {
		t.Fatalf("expected original ha-android to remain active, got %q", androidRec.Status)
	}

	// cert export --out-p12 on a split --dest-vault + --store-p12 cert follows DestVault and reuses saved passphrase
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "issue", "--ca", "home-inter", "--cn", "ha-dest", "--profile", "client", "--ttl", "365d",
		"--dest-vault", "App-Secrets", "--store-p12",
	); err != nil {
		t.Fatalf("cert issue --dest-vault --store-p12: %v", err)
	}
	destP12Path := filepath.Join(tmpDir, "ha-dest.p12")
	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"cert", "export", "ha-dest", "--out-p12", destP12Path,
	); err != nil {
		t.Fatalf("cert export --out-p12 (dest-vault): %v", err)
	}
	destRec, err := mem.GetX509Cert(context.Background(), "App-Secrets", "ha-dest")
	if err != nil || destRec.PKCS12Passphrase == "" {
		t.Fatalf("expected saved PKCS12Passphrase in App-Secrets, got=%+v err=%v", destRec, err)
	}
	destP12Bytes, err := os.ReadFile(destP12Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := pkcs12.DecodeChain(destP12Bytes, destRec.PKCS12Passphrase); err != nil {
		t.Fatalf("DecodeChain(dest-vault export): %v", err)
	}

	// Revoke intermediate CA with --update-crl -> Root CRL includes it
	revCAOut, err := runCLI(t, mem, cfgPath, false, nil, "ca", "revoke", "home-inter", "--reason", "ca-compromise", "--update-crl")
	if err != nil || !strings.Contains(revCAOut, "Rebuilt CRL #1") {
		t.Fatalf("ca revoke --update-crl: out=%q err=%v", revCAOut, err)
	}

	// Revoke cert & SSH cert with --update-crl / --update-krl, and test ssh login with op:// pub_key
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "intermediate", "active-inter", "--issuer", "home-root", "--ttl", "3y"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "cert", "issue", "--ca", "active-inter", "--cn", "rev.internal", "--san", "dns:rev.internal", "--ttl", "90d"); err != nil {
		t.Fatal(err)
	}
	revLeafOut, err := runCLI(t, mem, cfgPath, false, nil, "cert", "revoke", "rev.internal", "--update-crl")
	if err != nil || !strings.Contains(revLeafOut, "Rebuilt CRL #1") {
		t.Fatalf("cert revoke --update-crl: out=%q err=%v", revLeafOut, err)
	}

	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "ca", "init", "eng-user", "--role", "user"); err != nil {
		t.Fatal(err)
	}
	loginListOut, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "login", "--list")
	if err != nil || !strings.Contains(loginListOut, "prod") {
		t.Fatalf("ssh login --list: out=%q err=%v", loginListOut, err)
	}
	loginOut, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "login")
	if err != nil || !strings.Contains(loginOut, "CertificateFile") {
		t.Fatalf("ssh login: out=%q err=%v", loginOut, err)
	}
	if _, err := os.Stat(loginCertPath); err != nil {
		t.Fatalf("expected ssh login cert written at %s: %v", loginCertPath, err)
	}
	if _, err := os.Stat(strings.TrimSuffix(loginCertPath, "-cert.pub") + ".pub"); err != nil {
		t.Fatalf("expected ssh login matching .pub written: %v", err)
	}
	revSSHOut, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "revoke", "laptop-key", "--update-krl")
	if err != nil || !strings.Contains(revSSHOut, "Rebuilt SSH KRL v1") {
		t.Fatalf("ssh cert revoke --update-krl: out=%q err=%v", revSSHOut, err)
	}

	// Prune dry-run and actual archive of expired cert
	past := time.Now().UTC().Add(-45 * 24 * time.Hour)
	if err := mem.SaveX509Cert(context.Background(), "PKI-Intermediate", &store.X509CertRecord{
		CommonName: "tiny.internal",
		CAName:     "active-inter",
		Serial:     "deadbeef00112233",
		NotBefore:  past.Add(-24 * time.Hour),
		NotAfter:   past,
		Status:     store.StatusActive,
		CertPEM:    []byte("EXPIRED"),
		CreatedAt:  past.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	dryOut, err := runCLI(t, mem, cfgPath, false, nil, "prune", "--older-than", "30d", "--dry-run")
	if err != nil || !strings.Contains(dryOut, "tiny.internal") || !strings.Contains(dryOut, "Would archive") {
		t.Fatalf("prune --dry-run: out=%q err=%v", dryOut, err)
	}
	pruneOut, err := runCLI(t, mem, cfgPath, false, nil, "prune", "--older-than", "30d")
	if err != nil || !strings.Contains(pruneOut, "Archived 1 item(s)") {
		t.Fatalf("prune: out=%q err=%v", pruneOut, err)
	}
}

func TestCLIWeakKeyApprovalAndRevokedCAVerify(t *testing.T) {
	mem := memory.New("PKI-Root", "PKI-Intermediate", "SSH-CA")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set",
		"--auth", "service-account",
		"--vault", "PKI-Intermediate",
		"--root-vault", "PKI-Root",
		"--ca-vault", "PKI-Intermediate",
		"--ssh-vault", "SSH-CA",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "init", "home-root", "--ttl", "10y"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "intermediate", "home-inter", "--issuer", "home-root", "--ttl", "3y"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "ca", "init", "eng-user", "--role", "user"); err != nil {
		t.Fatal(err)
	}

	// Weak 1024-bit RSA CSR and SSH public key
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "weak-cli.internal"},
		DNSNames: []string{"weak-cli.internal"},
	}, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	weakCSRPath := filepath.Join(tmpDir, "weak.csr")
	if err := os.WriteFile(weakCSRPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&weakKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	weakPubPath := filepath.Join(tmpDir, "weak_id.pub")
	if err := os.WriteFile(weakPubPath, ssh.MarshalAuthorizedKey(sshPub), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-interactive without --allow-weak-key fails with warning
	_, errOut, err := runCLIWithIO(t, mem, cfgPath, "", false, nil, "cert", "sign", "--ca", "home-inter", "--csr", weakCSRPath)
	if err == nil || !strings.Contains(errOut, "warning:") || !strings.Contains(err.Error(), "--allow-weak-key") {
		t.Fatalf("expected non-interactive cert sign weak key to warn and require approval: err=%v stderr=%q", err, errOut)
	}
	// Interactive TTY declining fails
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "n\n", true, nil, "cert", "sign", "--ca", "home-inter", "--csr", weakCSRPath)
	if err == nil || !strings.Contains(errOut, "Approve and continue") {
		t.Fatalf("expected interactive 'n' to abort: err=%v stderr=%q", err, errOut)
	}
	// Interactive TTY approving succeeds
	certOut, errOut, err := runCLIWithIO(t, mem, cfgPath, "y\n", true, nil, "cert", "sign", "--ca", "home-inter", "--csr", weakCSRPath)
	if err != nil || !strings.Contains(certOut, "BEGIN CERTIFICATE") || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected interactive 'y' to approve and sign: err=%v stderr=%q out=%q", err, errOut, certOut)
	}
	// Non-interactive with --allow-weak-key succeeds and warns
	signedJSON, errOut, err := runCLIWithIO(t, mem, cfgPath, "", false, nil, "--json", "cert", "sign", "--ca", "home-inter", "--csr", weakCSRPath, "--allow-weak-key")
	if err != nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected --allow-weak-key cert sign to succeed with warning: err=%v stderr=%q", err, errOut)
	}
	var weakSigned service.X509CertResult
	if err := json.Unmarshal([]byte(signedJSON), &weakSigned); err != nil {
		t.Fatalf("unmarshal weak signed JSON: %v", err)
	}
	// Renew with weak --csr follows same approval gate
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "cert", "renew", weakSigned.Record.Serial, "--csr", weakCSRPath)
	if err == nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected cert renew --csr weak key without approval to fail: err=%v stderr=%q", err, errOut)
	}
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "cert", "renew", weakSigned.Record.Serial, "--csr", weakCSRPath, "--allow-weak-key")
	if err != nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected cert renew --csr --allow-weak-key to succeed: err=%v stderr=%q", err, errOut)
	}

	// SSH sign weak key approval checks
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "ssh", "sign", "--ca", "eng-user", "--pub-key", weakPubPath, "--principals", "alice")
	if err == nil || !strings.Contains(errOut, "warning:") || !strings.Contains(err.Error(), "--allow-weak-key") {
		t.Fatalf("expected non-interactive ssh sign weak key to warn and require approval: err=%v stderr=%q", err, errOut)
	}
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "y\n", true, nil, "ssh", "sign", "--ca", "eng-user", "--pub-key", weakPubPath, "--principals", "alice")
	if err != nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected interactive 'y' ssh sign to succeed: err=%v stderr=%q", err, errOut)
	}
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "ssh", "sign", "--ca", "eng-user", "--pub-key", weakPubPath, "--principals", "alice", "--allow-weak-key")
	if err != nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected --allow-weak-key ssh sign to succeed: err=%v stderr=%q", err, errOut)
	}

	// SSH login weak key approval checks
	loginOutPath := filepath.Join(tmpDir, "weak_login-cert.pub")
	if err := config.Save(cfgPath, &config.Config{
		AuthMode:  "service-account",
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAVault:   "PKI-Intermediate",
		SSHVault:  "SSH-CA",
		SSHProfiles: map[string]config.SSHProfile{
			"legacy": {
				CA:         "eng-user",
				PubKey:     weakPubPath,
				Principals: []string{"alice"},
				TTL:        "1h",
				Out:        loginOutPath,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "ssh", "login", "legacy")
	if err == nil || !strings.Contains(errOut, "warning:") || !strings.Contains(err.Error(), "--allow-weak-key") {
		t.Fatalf("expected non-interactive ssh login weak key to warn and require approval: err=%v stderr=%q", err, errOut)
	}
	_, errOut, err = runCLIWithIO(t, mem, cfgPath, "", false, nil, "ssh", "login", "legacy", "--allow-weak-key")
	if err != nil || !strings.Contains(errOut, "warning:") {
		t.Fatalf("expected --allow-weak-key ssh login to succeed: err=%v stderr=%q", err, errOut)
	}

	// Verify --check-crl fails once Intermediate CA is revoked
	leafPath := filepath.Join(tmpDir, "leaf.crt.pem")
	if _, err := runCLI(t, mem, cfgPath, false, nil, "cert", "issue", "--ca", "home-inter", "--cn", "svc.internal", "--san", "dns:svc.internal", "--out-cert", leafPath); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "crl", "generate", "--ca", "home-inter"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "verify", "--ca", "home-inter", "--cert", leafPath, "--dns", "svc.internal", "--check-crl"); err != nil {
		t.Fatalf("expected verify --check-crl before CA revocation to pass: %v", err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ca", "revoke", "home-inter", "--reason", "ca-compromise", "--update-crl"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "verify", "--ca", "home-inter", "--cert", leafPath, "--dns", "svc.internal", "--check-crl"); err == nil {
		t.Fatal("expected verify --check-crl after Intermediate CA revocation to fail")
	}
}

func TestCLISSHHostBookmarks(t *testing.T) {
	mem := memory.New("SSH-CA")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set", "--auth", "service-account", "--ssh-vault", "SSH-CA",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "ca", "init", "eng-user", "--role", "user"); err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"ssh", "issue", "--ca", "eng-user", "--principals", "alice", "--key-id", "alice@corp",
		"--native-ssh-item", "--host", "ssh:alice@prod.internal", "--host", "deploy@staging.internal",
	); err != nil {
		t.Fatalf("ssh issue --host: %v", err)
	}

	showOut, err := runCLI(t, mem, cfgPath, false, nil, "ssh", "cert", "show", "alice@corp")
	if err != nil {
		t.Fatalf("ssh cert show: %v", err)
	}
	if !strings.Contains(showOut, "Hosts:") || !strings.Contains(showOut, "ssh://alice@prod.internal") || !strings.Contains(showOut, "ssh://deploy@staging.internal") {
		t.Fatalf("expected normalized Hosts in ssh cert show, got:\n%s", showOut)
	}
}

func TestCLIMigrateDryRunAndApply(t *testing.T) {
	mem := memory.New("PKI-Shared", "App-Secrets")
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	if _, err := runCLI(t, mem, cfgPath, false, nil,
		"config", "set", "--auth", "service-account", "--vault", "PKI-Shared",
	); err != nil {
		t.Fatal(err)
	}

	// Seed legacy records missing same-vault CA Item references.
	rootRec := &store.X509CARecord{Name: "root", Role: "root", CommonName: "Root", Serial: "01"}
	if err := mem.SaveX509CA(context.Background(), "PKI-Shared", rootRec); err != nil {
		t.Fatal(err)
	}
	interRec := &store.X509CARecord{Name: "inter", Role: "intermediate", IssuerName: "root", CommonName: "Inter", Serial: "02"}
	if err := mem.SaveX509CA(context.Background(), "PKI-Shared", interRec); err != nil {
		t.Fatal(err)
	}
	if err := mem.SaveX509Cert(context.Background(), "PKI-Shared", &store.X509CertRecord{
		CommonName: "svc.internal",
		CAName:     "inter",
		Serial:     "03",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT"),
	}); err != nil {
		t.Fatal(err)
	}

	// Conflicting --all-vaults and --vaults must fail.
	if _, err := runCLI(t, mem, cfgPath, false, nil, "migrate", "--all-vaults", "--vaults", "PKI-Shared"); err == nil {
		t.Fatal("expected --all-vaults with --vaults to fail")
	}

	// Dry-run previews upgrades without modifying state.
	dryOut, err := runCLI(t, mem, cfgPath, false, nil, "migrate", "--dry-run")
	if err != nil {
		t.Fatalf("migrate --dry-run: %v", err)
	}
	if !strings.Contains(dryOut, "Would migrate 2 of 3 scanned item(s)") || !strings.Contains(dryOut, "CA: inter") {
		t.Fatalf("unexpected migrate --dry-run output:\n%s", dryOut)
	}
	gotInter, _ := mem.GetX509CA(context.Background(), "PKI-Shared", "inter")
	if gotInter.IssuerItemID != "" {
		t.Fatalf("dry-run must not mutate store")
	}

	// JSON apply with --all-vaults updates items across configured & extra vaults.
	jsonOut, err := runCLI(t, mem, cfgPath, false, nil, "--json", "migrate", "--all-vaults")
	if err != nil {
		t.Fatalf("migrate --all-vaults --json: %v", err)
	}
	var res service.MigrateResult
	if err := json.Unmarshal([]byte(jsonOut), &res); err != nil {
		t.Fatalf("unmarshal migrate JSON: %v", err)
	}
	if res.DryRun || res.Scanned != 3 || len(res.Items) != 2 || len(res.Vaults) != 2 {
		t.Fatalf("unexpected migrate JSON result: %+v", res)
	}

	// Second run reports up-to-date.
	againOut, err := runCLI(t, mem, cfgPath, false, nil, "migrate")
	if err != nil {
		t.Fatalf("migrate (second run): %v", err)
	}
	if !strings.Contains(againOut, "already up to date") {
		t.Fatalf("expected 'already up to date' on second run, got:\n%s", againOut)
	}
}
