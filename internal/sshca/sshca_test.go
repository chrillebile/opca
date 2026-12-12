package sshca

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHKeyRoundTrip(t *testing.T) {
	for _, kt := range ValidKeyTypes() {
		gen, err := GenerateKey(kt, "test@opca")
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", kt, err)
		}
		signer, err := ParsePrivateKeyPEM(gen.PrivateKeyPEM)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM(%s): %v", kt, err)
		}
		if got := ssh.FingerprintSHA256(signer.PublicKey()); got != gen.Fingerprint {
			t.Fatalf("fingerprint mismatch: got %s want %s", got, gen.Fingerprint)
		}
		pub, comment, err := ParsePublicKey([]byte(gen.AuthorizedKey))
		if err != nil {
			t.Fatalf("ParsePublicKey(%s): %v", kt, err)
		}
		if comment != "test@opca" {
			t.Fatalf("comment mismatch: got %q want %q", comment, "test@opca")
		}
		if ssh.FingerprintSHA256(pub) != gen.Fingerprint {
			t.Fatalf("parsed public key fingerprint mismatch")
		}
	}
}

func TestSSHCertSigningAndOpenSSHInterop(t *testing.T) {
	now := time.Now().UTC()

	userCA, err := GenerateKey(KeyTypeEd25519, "ssh-user-ca")
	if err != nil {
		t.Fatal(err)
	}
	hostCA, err := GenerateKey(KeyTypeECDSAP256, "ssh-host-ca")
	if err != nil {
		t.Fatal(err)
	}

	user1Key, err := GenerateKey(KeyTypeEd25519, "alice@laptop")
	if err != nil {
		t.Fatal(err)
	}
	user2Key, err := GenerateKey(KeyTypeEd25519, "bob@laptop")
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := GenerateKey(KeyTypeEd25519, "host")
	if err != nil {
		t.Fatal(err)
	}

	// Mismatched role must fail
	if _, err := SignPublicKey(SignParams{
		PublicKey:  hostKey.PublicKey,
		Role:       RoleHost,
		KeyID:      "web-1",
		Principals: []string{"web-1.internal"},
	}, userCA.Signer, RoleUser); err == nil {
		t.Fatal("expected signing host cert with user CA to fail")
	}

	// Sign two user certs
	cert1, err := SignPublicKey(SignParams{
		PublicKey:     user1Key.PublicKey,
		Role:          RoleUser,
		KeyID:         "alice@example.com",
		Principals:    []string{"alice", "deploy"},
		TTL:           8 * time.Hour,
		ForceCommand:  "/usr/local/bin/deploy",
		SourceAddress: []string{"10.0.0.0/8"},
		Now:           now,
	}, userCA.Signer, RoleUser)
	if err != nil {
		t.Fatalf("SignPublicKey(user1): %v", err)
	}
	if cert1.Certificate.CertType != ssh.UserCert {
		t.Fatalf("expected UserCert, got %d", cert1.Certificate.CertType)
	}
	if _, ok := cert1.Certificate.Extensions["permit-pty"]; !ok {
		t.Fatal("expected default permit-pty extension")
	}
	if cert1.Certificate.CriticalOptions["force-command"] != "/usr/local/bin/deploy" {
		t.Fatalf("unexpected force-command: %v", cert1.Certificate.CriticalOptions)
	}

	cert2, err := SignPublicKey(SignParams{
		PublicKey:           user2Key.PublicKey,
		Role:                RoleUser,
		KeyID:               "bob@example.com",
		Principals:          []string{"bob"},
		TTL:                 8 * time.Hour,
		NoDefaultExtensions: true,
		Now:                 now,
	}, userCA.Signer, RoleUser)
	if err != nil {
		t.Fatalf("SignPublicKey(user2): %v", err)
	}
	if len(cert2.Certificate.Extensions) != 0 {
		t.Fatalf("expected empty extensions when NoDefaultExtensions=true, got %v", cert2.Certificate.Extensions)
	}

	// Sign host cert
	hostCert, err := SignPublicKey(SignParams{
		PublicKey:  hostKey.PublicKey,
		Role:       RoleHost,
		KeyID:      "web-1.internal",
		Principals: []string{"web-1.internal", "10.0.0.20"},
		TTL:        90 * 24 * time.Hour,
		Now:        now,
	}, hostCA.Signer, RoleHost)
	if err != nil {
		t.Fatalf("SignPublicKey(host): %v", err)
	}
	if hostCert.Certificate.CertType != ssh.HostCert {
		t.Fatalf("expected HostCert, got %d", hostCert.Certificate.CertType)
	}

	// Verify with real ssh-keygen -L and ssh-keygen -Q
	krlBytes, err := EncodeKRL(KRLParams{
		CAPublicKey:    userCA.PublicKey,
		Version:        1,
		GeneratedAt:    now,
		Comment:        "test KRL",
		RevokedSerials: []uint64{cert1.Serial},
	})
	if err != nil {
		t.Fatalf("EncodeKRL: %v", err)
	}

	if sshKeygen, err := exec.LookPath("ssh-keygen"); err == nil {
		tmpDir := t.TempDir()
		cert1Path := filepath.Join(tmpDir, "cert1-cert.pub")
		cert2Path := filepath.Join(tmpDir, "cert2-cert.pub")
		hostCertPath := filepath.Join(tmpDir, "host-cert.pub")
		krlPath := filepath.Join(tmpDir, "revoked.krl")

		if err := os.WriteFile(cert1Path, []byte(cert1.CertAuthorized), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cert2Path, []byte(cert2.CertAuthorized), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hostCertPath, []byte(hostCert.CertAuthorized), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(krlPath, krlBytes, 0o644); err != nil {
			t.Fatal(err)
		}

		inspectOut, err := exec.Command(sshKeygen, "-L", "-f", cert1Path).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -L failed: %v\n%s", err, string(inspectOut))
		}
		if !strings.Contains(string(inspectOut), "alice@example.com") {
			t.Fatalf("unexpected ssh-keygen -L output:\n%s", string(inspectOut))
		}

		// Revoked cert1 MUST fail ssh-keygen -Q
		qRevoked, err := exec.Command(sshKeygen, "-Q", "-f", krlPath, cert1Path).CombinedOutput()
		if err == nil {
			t.Fatalf("expected ssh-keygen -Q to report REVOKED for cert1, got exit 0:\n%s", string(qRevoked))
		}
		if !strings.Contains(string(qRevoked), "REVOKED") {
			t.Fatalf("expected REVOKED in ssh-keygen -Q output, got:\n%s", string(qRevoked))
		}

		// Active cert2 MUST pass ssh-keygen -Q
		qActive, err := exec.Command(sshKeygen, "-Q", "-f", krlPath, cert2Path).CombinedOutput()
		if err != nil {
			t.Fatalf("expected active cert2 to pass ssh-keygen -Q: %v\n%s", err, string(qActive))
		}
		if !strings.Contains(string(qActive), "ok") {
			t.Fatalf("expected ok in ssh-keygen -Q output, got:\n%s", string(qActive))
		}

		// Host cert also parses cleanly with ssh-keygen -L
		hostOut, err := exec.Command(sshKeygen, "-L", "-f", hostCertPath).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -L (host) failed: %v\n%s", err, string(hostOut))
		}
		if !strings.Contains(string(hostOut), "host certificate") {
			t.Fatalf("expected host certificate in output:\n%s", string(hostOut))
		}
	}
}

func TestNativeSSHItemHelpersAndPKCS8RoundTrip(t *testing.T) {
	if !SupportsNative1PasswordSSHItem(KeyTypeEd25519) || !SupportsNative1PasswordSSHItem(KeyTypeRSA4096) {
		t.Fatal("expected ed25519 and rsa-4096 to support native SSH Key items")
	}
	if SupportsNative1PasswordSSHItem(KeyTypeECDSAP256) || SupportsNative1PasswordSSHItem(KeyTypeECDSAP384) {
		t.Fatal("expected ECDSA keys not to support native SSH Key items")
	}

	for _, kt := range []KeyType{KeyTypeEd25519, KeyTypeRSA4096} {
		gen, err := GenerateKey(kt, "alice@corp")
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", kt, err)
		}
		pkcs8PEM, err := ToPKCS8PrivateKeyPEM(gen.PrivateKeyPEM)
		if err != nil {
			t.Fatalf("ToPKCS8PrivateKeyPEM(%s): %v", kt, err)
		}
		if !strings.Contains(string(pkcs8PEM), "-----BEGIN PRIVATE KEY-----") {
			t.Fatalf("expected PKCS#8 PRIVATE KEY header for %s, got:\n%s", kt, string(pkcs8PEM))
		}

		backOpenSSH, err := ToOpenSSHPrivateKeyPEM(pkcs8PEM, "alice@corp")
		if err != nil {
			t.Fatalf("ToOpenSSHPrivateKeyPEM(%s): %v", kt, err)
		}
		if !strings.Contains(string(backOpenSSH), "-----BEGIN OPENSSH PRIVATE KEY-----") {
			t.Fatalf("expected OPENSSH PRIVATE KEY header for %s", kt)
		}
		signer, err := ParsePrivateKeyPEM(backOpenSSH)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM(round-trip %s): %v", kt, err)
		}
		if ssh.FingerprintSHA256(signer.PublicKey()) != gen.Fingerprint {
			t.Fatalf("fingerprint mismatch after PKCS#8 round-trip for %s", kt)
		}
	}
}

func TestSourceAddressValidationAndSafeSnippet(t *testing.T) {
	caKey, err := GenerateKey(KeyTypeEd25519, "opca:user:test-user")
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ParsePrivateKeyPEM(caKey.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	userKey, err := GenerateKey(KeyTypeEd25519, "alice@corp")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(userKey.AuthorizedKey))
	if err != nil {
		t.Fatal(err)
	}

	// Reject bare IP (missing CIDR prefix) and garbage strings.
	for _, bad := range []string{"10.0.0.5", "not-an-ip"} {
		if _, err := SignPublicKey(SignParams{
			PublicKey:     pub,
			KeyID:         "alice@corp",
			Principals:    []string{"alice"},
			SourceAddress: []string{bad},
		}, caSigner, RoleUser); err == nil {
			t.Fatalf("expected invalid source-address %q to fail", bad)
		}
	}

	// Accept valid IPv4/IPv6 CIDRs.
	signed, err := SignPublicKey(SignParams{
		PublicKey:     pub,
		KeyID:         "alice@corp",
		Principals:    []string{"alice"},
		SourceAddress: []string{"10.0.0.5/32", "fd00::/8"},
	}, caSigner, RoleUser)
	if err != nil {
		t.Fatalf("expected valid CIDRs to succeed: %v", err)
	}
	if signed.Certificate.CriticalOptions["source-address"] != "10.0.0.5/32,fd00::/8" {
		t.Fatalf("unexpected source-address critical option: %q", signed.Certificate.CriticalOptions["source-address"])
	}

	// Shell-unsafe CA name must be single-quoted for public key and sanitized in file paths.
	maliciousName := "$(id)/../evil'ca"
	malCA, err := GenerateKey(KeyTypeEd25519, "opca:user:"+maliciousName)
	if err != nil {
		t.Fatal(err)
	}
	snippet := FormatSSHDConfig(maliciousName, RoleUser, malCA.AuthorizedKey)
	if strings.Contains(snippet, "echo \"") {
		t.Fatalf("snippet must not use double-quoted echo:\n%s", snippet)
	}
	if !strings.Contains(snippet, "printf '%s\\n' '") {
		t.Fatalf("expected single-quoted printf in snippet:\n%s", snippet)
	}
	wantPath := "/etc/ssh/ca_id____evil_ca.pub"
	if !strings.Contains(snippet, "tee "+wantPath) || !strings.Contains(snippet, "TrustedUserCAKeys "+wantPath) {
		t.Fatalf("expected sanitized destination path %q in snippet:\n%s", wantPath, snippet)
	}
	if !strings.Contains(snippet, "RevokedKeys /etc/ssh/revoked_id____evil_ca.krl") {
		t.Fatalf("expected sanitized KRL path in snippet:\n%s", snippet)
	}

	clientCfg := FormatSSHClientConfig("*.internal", "~/.ssh/opca_prod.pub", "~/.ssh/opca_prod-cert.pub")
	for _, want := range []string{"Host *.internal", "IdentityFile ~/.ssh/opca_prod.pub", "CertificateFile ~/.ssh/opca_prod-cert.pub", "IdentitiesOnly yes"} {
		if !strings.Contains(clientCfg, want) {
			t.Fatalf("FormatSSHClientConfig missing %q in:\n%s", want, clientCfg)
		}
	}
}

func TestSignSSHPublicKeyWeakKeyRequiresApproval(t *testing.T) {
	caKey, err := GenerateKey(KeyTypeEd25519, "opca:user:test-user")
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ParsePrivateKeyPEM(caKey.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Generate a 1024-bit RSA SSH key
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&weakRSA.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := ssh.MarshalAuthorizedKey(sshPub)

	if warn, err := CheckPublicKeyBytesStrength(pubLine); err != nil || !strings.Contains(warn, "1024 bits") {
		t.Fatalf("expected 1024-bit RSA SSH warning, got warn=%q err=%v", warn, err)
	}

	if _, err := SignPublicKey(SignParams{
		PublicKey:  sshPub,
		KeyID:      "legacy@corp",
		Principals: []string{"legacy"},
	}, caSigner, RoleUser); err == nil {
		t.Fatal("expected SignPublicKey without AllowWeakKey to require approval for 1024-bit RSA")
	} else {
		var wk *WeakKeyError
		if !errors.As(err, &wk) {
			t.Fatalf("expected *WeakKeyError, got %T: %v", err, err)
		}
	}

	signed, err := SignPublicKey(SignParams{
		PublicKey:    sshPub,
		KeyID:        "legacy@corp",
		Principals:   []string{"legacy"},
		AllowWeakKey: true,
	}, caSigner, RoleUser)
	if err != nil || signed == nil {
		t.Fatalf("expected SignPublicKey with AllowWeakKey=true to succeed, got err=%v", err)
	}

	// Already-signed *ssh.Certificate must not trigger a weak-key warning before SignPublicKey's cert rejection.
	if warn := CheckPublicKeyStrength(signed.Certificate); warn != "" {
		t.Fatalf("expected empty warning for *ssh.Certificate, got %q", warn)
	}
}
