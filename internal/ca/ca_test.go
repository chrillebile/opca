package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestParseTTL(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"10y", 10 * 365 * 24 * time.Hour, false},
		{"3y", 3 * 365 * 24 * time.Hour, false},
		{"90d", 90 * 24 * time.Hour, false},
		{"2w", 14 * 24 * time.Hour, false},
		{"8h", 8 * time.Hour, false},
		{"1d12h", 36 * time.Hour, false},
		{"30m", 30 * time.Minute, false},
		{"", 0, true},
		{"-5d", 0, true},
		{"0d", 0, true},
		{"10z", 0, true},
	}

	for _, tc := range tests {
		got, err := ParseTTL(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseTTL(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseTTL(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestParseSANs(t *testing.T) {
	sans, err := ParseSANs([]string{
		"dns:api.internal",
		"ip:10.0.0.5",
		"email:ops@internal.example",
		"uri:spiffe://cluster.local/ns/prod/sa/api",
		"web.internal",
		"192.168.1.10",
		"admin@example.com",
		"https://service.local",
	})
	if err != nil {
		t.Fatalf("ParseSANs failed: %v", err)
	}
	if len(sans.DNSNames) != 2 || sans.DNSNames[0] != "api.internal" || sans.DNSNames[1] != "web.internal" {
		t.Fatalf("unexpected DNSNames: %+v", sans.DNSNames)
	}
	if len(sans.IPAddresses) != 2 || sans.IPAddresses[0].String() != "10.0.0.5" || sans.IPAddresses[1].String() != "192.168.1.10" {
		t.Fatalf("unexpected IPAddresses: %+v", sans.IPAddresses)
	}
	if len(sans.EmailAddresses) != 2 {
		t.Fatalf("unexpected EmailAddresses: %+v", sans.EmailAddresses)
	}
	if len(sans.URIs) != 2 {
		t.Fatalf("unexpected URIs: %+v", sans.URIs)
	}

	if _, err := ParseSANs([]string{"ip:not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP SAN")
	}
}

func TestKeyRoundTrips(t *testing.T) {
	for _, kt := range ValidKeyTypes() {
		key, err := GenerateKey(kt)
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", kt, err)
		}
		pemBytes, err := MarshalPrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("MarshalPrivateKeyPEM(%s): %v", kt, err)
		}
		parsed, err := ParsePrivateKeyPEM(pemBytes)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM(%s): %v", kt, err)
		}
		if KeyTypeOf(parsed.Public()) != kt {
			t.Fatalf("KeyTypeOf mismatch: got %q want %q", KeyTypeOf(parsed.Public()), kt)
		}
	}
}

func TestX509HierarchyProfilesNameConstraintsAndCRL(t *testing.T) {
	now := time.Now().UTC()

	rootRes, err := CreateRootCA(RootParams{
		CommonName:   "Test Root CA",
		Organization: "Test Org",
		KeyType:      KeyTypeECDSAP384,
		TTL:          10 * 365 * 24 * time.Hour,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("CreateRootCA: %v", err)
	}
	if !rootRes.Certificate.IsCA || rootRes.Certificate.MaxPathLen != 1 {
		t.Fatalf("unexpected root constraints: IsCA=%v MaxPathLen=%d", rootRes.Certificate.IsCA, rootRes.Certificate.MaxPathLen)
	}

	rootKey, err := ParsePrivateKeyPEM(rootRes.KeyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM(root): %v", err)
	}

	interRes, err := CreateIntermediateCA(IntermediateParams{
		CommonName:            "Test Intermediate CA",
		Organization:          "Test Org",
		KeyType:               KeyTypeECDSAP256,
		TTL:                   3 * 365 * 24 * time.Hour,
		PermittedDNSDomains:   []string{".internal"},
		CRLDistributionPoints: []string{"http://pki.internal/crl.pem"},
		Now:                   now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatalf("CreateIntermediateCA: %v", err)
	}
	if !interRes.Certificate.IsCA || interRes.Certificate.MaxPathLen != 0 || !interRes.Certificate.MaxPathLenZero {
		t.Fatalf("unexpected intermediate pathlen constraints")
	}

	interKey, err := ParsePrivateKeyPEM(interRes.KeyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM(inter): %v", err)
	}

	// Server profile rejects CN-only without SANs
	if _, err := IssueLeafCert(LeafParams{
		CommonName: "nosan.internal",
		Profile:    ProfileServer,
		Now:        now,
	}, interRes.Certificate, interKey, interRes.ChainPEM); err == nil {
		t.Fatal("expected server cert without SANs to fail")
	}

	// Issue allowed ECDSA server cert
	sans, err := ParseSANs([]string{"dns:api.internal", "ip:10.0.0.10"})
	if err != nil {
		t.Fatal(err)
	}
	leafRes, err := IssueLeafCert(LeafParams{
		CommonName: "api.internal",
		KeyType:    KeyTypeECDSAP256,
		Profile:    ProfileServer,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
		Now:        now,
	}, interRes.Certificate, interKey, interRes.ChainPEM)
	if err != nil {
		t.Fatalf("IssueLeafCert: %v", err)
	}
	if leafRes.Certificate.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
		t.Fatal("ECDSA cert must not have KeyEncipherment")
	}

	// Verify valid chain + DNS name
	if _, err := VerifyCert(leafRes.CertPEM, interRes.ChainPEM, nil, "api.internal", now); err != nil {
		t.Fatalf("VerifyCert failed for valid cert: %v", err)
	}

	// Disallowed DNS name should fail Name Constraints check BEFORE signing
	badSANs, _ := ParseSANs([]string{"dns:evil.example.com"})
	if _, err := IssueLeafCert(LeafParams{
		CommonName: "evil.example.com",
		Profile:    ProfileServer,
		SANs:       badSANs,
		TTL:        30 * 24 * time.Hour,
		Now:        now,
	}, interRes.Certificate, interKey, interRes.ChainPEM); err == nil {
		t.Fatal("expected pre-sign Name Constraints rejection for evil.example.com")
	}

	// Verify permitted/excluded CIDR and excluded DNS Name Constraints pre-sign checks
	ipCA, err := CreateIntermediateCA(IntermediateParams{
		CommonName:          "Constrained IP CA",
		TTL:                 2 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
		ExcludedDNSDomains:  []string{"blocked.internal"},
		PermittedCIDRs:      []string{"10.0.0.0/8"},
		ExcludedCIDRs:       []string{"10.99.0.0/16"},
		Now:                 now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatalf("CreateIntermediateCA(ipCA): %v", err)
	}
	ipCAKey, err := ParsePrivateKeyPEM(ipCA.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, disallowed := range []string{"dns:blocked.internal", "ip:10.99.1.5", "ip:192.168.1.1"} {
		bad, _ := ParseSANs([]string{disallowed})
		if _, err := IssueLeafCert(LeafParams{
			CommonName: "blocked",
			Profile:    ProfileServer,
			SANs:       bad,
			TTL:        30 * 24 * time.Hour,
			Now:        now,
		}, ipCA.Certificate, ipCAKey, ipCA.ChainPEM); err == nil {
			t.Fatalf("expected pre-sign Name Constraints rejection for %s", disallowed)
		}
	}

	// CSR signing strips BasicConstraints=true / IsCA from CSR
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "rsa.internal"},
		DNSNames: []string{"rsa.internal"},
		ExtraExtensions: []pkix.Extension{{
			Id:       []int{2, 5, 29, 19}, // basicConstraints
			Critical: true,
			Value:    []byte{0x30, 0x03, 0x01, 0x01, 0xff},
		}},
	}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	csrLeaf, err := SignCSR(CSRParams{
		Profile: ProfileMTLS,
		TTL:     60 * 24 * time.Hour,
		Now:     now,
	}, csrPEM, interRes.Certificate, interKey, interRes.ChainPEM)
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	if csrLeaf.Certificate.IsCA {
		t.Fatal("SignCSR must never produce a CA certificate")
	}
	if csrLeaf.Certificate.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Fatal("RSA mTLS cert should have KeyEncipherment")
	}

	// Generate CRL revoking leafRes and verify rejection
	crlPEM, _, err := CreateCRL(interRes.Certificate, interKey, big.NewInt(1), []x509.RevocationListEntry{
		{
			SerialNumber:   leafRes.Certificate.SerialNumber,
			RevocationTime: now,
			ReasonCode:     1,
		},
	}, 7*24*time.Hour, now)
	if err != nil {
		t.Fatalf("CreateCRL: %v", err)
	}
	if _, err := VerifyCert(leafRes.CertPEM, interRes.ChainPEM, crlPEM, "api.internal", now); err == nil {
		t.Fatal("expected VerifyCert to fail for revoked cert")
	}
	if _, err := VerifyCert(csrLeaf.CertPEM, interRes.ChainPEM, crlPEM, "rsa.internal", now); err != nil {
		t.Fatalf("expected non-revoked cert to verify against CRL: %v", err)
	}
	if _, err := VerifyCert(csrLeaf.CertPEM, interRes.ChainPEM, crlPEM, "rsa.internal", now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("expected VerifyCert to fail when CRL is expired")
	}

	// Enforce parent MaxPathLen constraints on intermediate CA creation
	if _, err := CreateIntermediateCA(IntermediateParams{
		CommonName: "Illegal Sub CA",
		TTL:        365 * 24 * time.Hour,
		Now:        now,
	}, interRes.Certificate, interKey, interRes.ChainPEM); err == nil {
		t.Fatal("expected CreateIntermediateCA under MaxPathLen=0 CA to fail")
	}
	badLen := 1
	if _, err := CreateIntermediateCA(IntermediateParams{
		CommonName: "Illegal Depth CA",
		TTL:        365 * 24 * time.Hour,
		MaxPathLen: &badLen,
		Now:        now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM); err == nil {
		t.Fatal("expected CreateIntermediateCA with MaxPathLen>=parent to fail")
	}
	unbounded := -1
	if _, err := CreateIntermediateCA(IntermediateParams{
		CommonName: "Illegal Unbounded CA",
		TTL:        365 * 24 * time.Hour,
		MaxPathLen: &unbounded,
		Now:        now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM); err == nil {
		t.Fatal("expected CreateIntermediateCA with unbounded MaxPathLen under constrained parent to fail")
	}

	// OpenSSL interoperability verification if openssl is installed
	if opensslPath, err := exec.LookPath("openssl"); err == nil {
		tmpDir := t.TempDir()
		rootFile := filepath.Join(tmpDir, "root.pem")
		interFile := filepath.Join(tmpDir, "inter.pem")
		leafFile := filepath.Join(tmpDir, "leaf.pem")
		crlFile := filepath.Join(tmpDir, "crl.pem")
		bundleFile := filepath.Join(tmpDir, "bundle.pem")

		if err := os.WriteFile(rootFile, rootRes.CertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(interFile, interRes.CertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leafFile, leafRes.CertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(crlFile, crlPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		bundle := append(append([]byte{}, rootRes.CertPEM...), interRes.CertPEM...)
		bundle = append(bundle, crlPEM...)
		if err := os.WriteFile(bundleFile, bundle, 0o644); err != nil {
			t.Fatal(err)
		}

		out, err := exec.Command(opensslPath, "verify", "-CAfile", rootFile, "-untrusted", interFile, leafFile).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl verify failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "OK") {
			t.Fatalf("unexpected openssl verify output: %s", string(out))
		}

		crlOut, err := exec.Command(opensslPath, "crl", "-in", crlFile, "-noout", "-text").CombinedOutput()
		if err != nil {
			t.Fatalf("openssl crl failed: %v\n%s", err, string(crlOut))
		}

		revOut, err := exec.Command(opensslPath, "verify", "-crl_check", "-CAfile", bundleFile, leafFile).CombinedOutput()
		if err == nil {
			t.Fatalf("expected openssl verify -crl_check to fail on revoked cert, got output: %s", string(revOut))
		}
	}
}

func TestEncodePKCS12RoundTrip(t *testing.T) {
	now := time.Now().UTC()
	rootRes, err := CreateRootCA(RootParams{
		CommonName: "P12 Root CA",
		TTL:        365 * 24 * time.Hour,
		Now:        now,
	})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootRes.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	sans, _ := ParseSANs([]string{"dns:client.internal"})
	leafRes, err := IssueLeafCert(LeafParams{
		CommonName: "client.internal",
		Profile:    ProfileClient,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
		Now:        now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}

	pfx, err := EncodePKCS12(leafRes.CertPEM, leafRes.KeyPEM, leafRes.FullChain, "s3cr3t!")
	if err != nil {
		t.Fatalf("EncodePKCS12: %v", err)
	}
	_, decCert, decChain, err := pkcs12.DecodeChain(pfx, "s3cr3t!")
	if err != nil {
		t.Fatalf("pkcs12.DecodeChain: %v", err)
	}
	if !bytes.Equal(decCert.Raw, leafRes.Certificate.Raw) {
		t.Fatal("decoded PKCS#12 leaf cert mismatch")
	}
	if len(decChain) != 1 || !bytes.Equal(decChain[0].Raw, rootRes.Certificate.Raw) {
		t.Fatalf("decoded PKCS#12 CA chain mismatch: got %d certs", len(decChain))
	}

	if opensslPath, err := exec.LookPath("openssl"); err == nil {
		p12Path := filepath.Join(t.TempDir(), "client.p12")
		if err := os.WriteFile(p12Path, pfx, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(opensslPath, "pkcs12", "-in", p12Path, "-noout", "-passin", "pass:s3cr3t!").CombinedOutput()
		if err != nil {
			t.Fatalf("openssl pkcs12 -noout failed: %v\n%s", err, string(out))
		}
	}
}

func TestGeneratePKCS12Passphrase(t *testing.T) {
	p1, err := GeneratePKCS12Passphrase()
	if err != nil {
		t.Fatalf("GeneratePKCS12Passphrase: %v", err)
	}
	p2, err := GeneratePKCS12Passphrase()
	if err != nil {
		t.Fatalf("GeneratePKCS12Passphrase(2): %v", err)
	}
	if p1 == "" || p1 == p2 {
		t.Fatalf("expected non-empty unique passphrases, got p1=%q p2=%q", p1, p2)
	}
	groups := strings.Split(p1, "-")
	if len(groups) != 4 || len(p1) != 4*6+3 {
		t.Fatalf("unexpected passphrase format %q", p1)
	}
	for _, g := range groups {
		if len(g) != 6 {
			t.Fatalf("unexpected group length in %q", p1)
		}
		for _, ch := range g {
			if !strings.ContainsRune(p12PassAlphabet, ch) {
				t.Fatalf("unexpected rune %q in %q", ch, p1)
			}
		}
	}

	// Verify generated passphrase works end-to-end with EncodePKCS12 + DecodeChain.
	now := time.Now().UTC()
	rootRes, err := CreateRootCA(RootParams{CommonName: "P12 Gen Root", TTL: 365 * 24 * time.Hour, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootRes.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leafRes, err := IssueLeafCert(LeafParams{CommonName: "gen-client", Profile: ProfileClient, TTL: 24 * time.Hour, Now: now}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	pfx, err := EncodePKCS12(leafRes.CertPEM, leafRes.KeyPEM, leafRes.FullChain, p1)
	if err != nil {
		t.Fatalf("EncodePKCS12: %v", err)
	}
	if _, _, _, err := pkcs12.DecodeChain(pfx, p1); err != nil {
		t.Fatalf("pkcs12.DecodeChain: %v", err)
	}
}

func TestVerifyCertParentAndIntermediateCRLRevocation(t *testing.T) {
	now := time.Now().UTC()

	rootRes, err := CreateRootCA(RootParams{
		CommonName: "CRL Root CA",
		KeyType:    KeyTypeECDSAP384,
		TTL:        10 * 365 * 24 * time.Hour,
		Now:        now,
	})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootRes.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	interRes, err := CreateIntermediateCA(IntermediateParams{
		CommonName:          "CRL Inter CA",
		KeyType:             KeyTypeECDSAP256,
		TTL:                 3 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
		Now:                 now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	interKey, err := ParsePrivateKeyPEM(interRes.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	sans, _ := ParseSANs([]string{"dns:svc.internal"})
	leafRes, err := IssueLeafCert(LeafParams{
		CommonName: "svc.internal",
		Profile:    ProfileServer,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
		Now:        now,
	}, interRes.Certificate, interKey, interRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Empty Root CRL + empty Inter CRL -> valid
	emptyRootCRL, _, err := CreateCRL(rootRes.Certificate, rootKey, big.NewInt(1), nil, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	emptyInterCRL, _, err := CreateCRL(interRes.Certificate, interKey, big.NewInt(1), nil, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCertWithCRLs(leafRes.CertPEM, interRes.ChainPEM, [][]byte{emptyInterCRL, emptyRootCRL}, "svc.internal", now); err != nil {
		t.Fatalf("expected active chain with clean CRLs to verify: %v", err)
	}

	// Root CRL entry with same serial as leaf (issued by Intermediate, not Root) must NOT revoke leaf.
	rootLeafSerialCollisionCRL, _, err := CreateCRL(rootRes.Certificate, rootKey, big.NewInt(2), []x509.RevocationListEntry{
		{
			SerialNumber:   leafRes.Certificate.SerialNumber,
			RevocationTime: now,
			ReasonCode:     1,
		},
	}, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCertWithCRLs(leafRes.CertPEM, interRes.ChainPEM, [][]byte{emptyInterCRL, rootLeafSerialCollisionCRL}, "svc.internal", now); err != nil {
		t.Fatalf("Root CRL entry matching leaf serial must not revoke leaf issued by Intermediate CA: %v", err)
	}

	// Root CRL revoking Intermediate CA must reject leaf via VerifyCert (single parent CRL),
	// concatenated PEM CRLs, and VerifyCertWithCRLs.
	revokedInterCRL, _, err := CreateCRL(rootRes.Certificate, rootKey, big.NewInt(2), []x509.RevocationListEntry{
		{
			SerialNumber:   interRes.Certificate.SerialNumber,
			RevocationTime: now,
			ReasonCode:     2,
		},
	}, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCert(leafRes.CertPEM, interRes.ChainPEM, revokedInterCRL, "svc.internal", now); err == nil {
		t.Fatal("expected VerifyCert with Root CRL revoking intermediate CA to fail")
	} else if !strings.Contains(err.Error(), "intermediate CA") {
		t.Fatalf("expected intermediate CA revocation error, got: %v", err)
	}
	concatCRLs := append(append([]byte{}, emptyInterCRL...), revokedInterCRL...)
	if _, err := VerifyCert(leafRes.CertPEM, interRes.ChainPEM, concatCRLs, "svc.internal", now); err == nil {
		t.Fatal("expected VerifyCert with concatenated CRLs revoking intermediate CA to fail")
	}
	if _, err := VerifyCertWithCRLs(leafRes.CertPEM, interRes.ChainPEM, [][]byte{emptyInterCRL, revokedInterCRL}, "svc.internal", now); err == nil {
		t.Fatal("expected VerifyCertWithCRLs to fail when intermediate CA is revoked in root CRL")
	}

	// Unrelated CRL signed by another CA must fail signature check
	otherRoot, err := CreateRootCA(RootParams{CommonName: "Rogue Root", TTL: 365 * 24 * time.Hour, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _ := ParsePrivateKeyPEM(otherRoot.KeyPEM)
	rogueCRL, _, err := CreateCRL(otherRoot.Certificate, otherKey, big.NewInt(1), nil, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCertWithCRLs(leafRes.CertPEM, interRes.ChainPEM, [][]byte{rogueCRL}, "svc.internal", now); err == nil {
		t.Fatal("expected unrelated CRL signature check to fail")
	}
}

func TestSignCSRWeakKeyRequiresApproval(t *testing.T) {
	now := time.Now().UTC()
	rootRes, err := CreateRootCA(RootParams{CommonName: "WeakKey Root", TTL: 365 * 24 * time.Hour, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, _ := ParsePrivateKeyPEM(rootRes.KeyPEM)

	// 1024-bit RSA CSR
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "weak-rsa.internal"},
		DNSNames: []string{"weak-rsa.internal"},
	}, weakRSA)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSRPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: rsaCSRDER})

	if warn, err := CheckCSRPublicKeyStrength(rsaCSRPEM); err != nil || !strings.Contains(warn, "1024 bits") {
		t.Fatalf("expected 1024-bit RSA warning, got warn=%q err=%v", warn, err)
	}
	if _, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, Now: now}, rsaCSRPEM, rootRes.Certificate, rootKey, rootRes.ChainPEM); err == nil {
		t.Fatal("expected SignCSR without AllowWeakKey to require approval for 1024-bit RSA")
	} else {
		var wk *WeakKeyError
		if !errors.As(err, &wk) {
			t.Fatalf("expected *WeakKeyError, got %T: %v", err, err)
		}
	}
	if res, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, AllowWeakKey: true, Now: now}, rsaCSRPEM, rootRes.Certificate, rootKey, rootRes.ChainPEM); err != nil || res == nil {
		t.Fatalf("expected SignCSR with AllowWeakKey=true to succeed, got err=%v", err)
	}

	// ECDSA P-224 CSR
	weakEC, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "weak-ec.internal"},
		DNSNames: []string{"weak-ec.internal"},
	}, weakEC)
	if err != nil {
		t.Fatal(err)
	}
	ecCSRPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: ecCSRDER})
	if warn, err := CheckCSRPublicKeyStrength(ecCSRPEM); err != nil || !strings.Contains(warn, "P-224") {
		t.Fatalf("expected P-224 warning, got warn=%q err=%v", warn, err)
	}
	if _, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, Now: now}, ecCSRPEM, rootRes.Certificate, rootKey, rootRes.ChainPEM); err == nil {
		t.Fatal("expected SignCSR without AllowWeakKey to require approval for P-224")
	}
	if res, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, AllowWeakKey: true, Now: now}, ecCSRPEM, rootRes.Certificate, rootKey, rootRes.ChainPEM); err != nil || res == nil {
		t.Fatalf("expected SignCSR with AllowWeakKey=true for P-224 to succeed, got err=%v", err)
	}
}

func TestValidateNameConstraintsWildcardExcluded(t *testing.T) {
	now := time.Now().UTC()
	rootRes, err := CreateRootCA(RootParams{CommonName: "NC Root", TTL: 10 * 365 * 24 * time.Hour, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	rootKey, _ := ParsePrivateKeyPEM(rootRes.KeyPEM)

	// 1. CA with PermittedDNSDomains [".internal"] and ExcludedDNSDomains ["admin.internal"]
	interAdmin, err := CreateIntermediateCA(IntermediateParams{
		CommonName:          "NC Inter Admin Excluded",
		TTL:                 3 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
		ExcludedDNSDomains:  []string{"admin.internal"},
		Now:                 now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	interAdminKey, _ := ParsePrivateKeyPEM(interAdmin.KeyPEM)

	// *.internal covers admin.internal -> rejected; *.admin.internal -> rejected; *.apps.internal -> allowed
	for _, rejected := range []string{"*.internal", "*.admin.internal"} {
		sans, _ := ParseSANs([]string{"dns:" + rejected})
		if err := ValidateNameConstraints(sans, []*x509.Certificate{interAdmin.Certificate, rootRes.Certificate}); err == nil {
			t.Fatalf("expected ValidateNameConstraints to reject %q when admin.internal is excluded", rejected)
		}
		csrKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: rejected},
			DNSNames: []string{rejected},
		}, csrKey)
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
		if _, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, Now: now}, csrPEM, interAdmin.Certificate, interAdminKey, interAdmin.ChainPEM); err == nil {
			t.Fatalf("expected SignCSR to reject %q when admin.internal is excluded", rejected)
		}
	}
	appsSAN, _ := ParseSANs([]string{"dns:*.apps.internal"})
	if err := ValidateNameConstraints(appsSAN, []*x509.Certificate{interAdmin.Certificate, rootRes.Certificate}); err != nil {
		t.Fatalf("expected *.apps.internal to be allowed: %v", err)
	}
	csrKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	appsCSRDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "*.apps.internal"},
		DNSNames: []string{"*.apps.internal"},
	}, csrKey)
	if _, err := SignCSR(CSRParams{Profile: ProfileServer, TTL: 30 * 24 * time.Hour, Now: now}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: appsCSRDER}), interAdmin.Certificate, interAdminKey, interAdmin.ChainPEM); err != nil {
		t.Fatalf("expected SignCSR to allow *.apps.internal: %v", err)
	}

	// 2. Deeper excluded subdomain ("secret.admin.internal"): *.internal is allowed, *.admin.internal is rejected
	interDeep, err := CreateIntermediateCA(IntermediateParams{
		CommonName:          "NC Inter Deep Excluded",
		TTL:                 3 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
		ExcludedDNSDomains:  []string{"secret.admin.internal"},
		Now:                 now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	starInternal, _ := ParseSANs([]string{"dns:*.internal"})
	if err := ValidateNameConstraints(starInternal, []*x509.Certificate{interDeep.Certificate, rootRes.Certificate}); err != nil {
		t.Fatalf("expected *.internal to be allowed when only secret.admin.internal is excluded: %v", err)
	}
	starAdmin, _ := ParseSANs([]string{"dns:*.admin.internal"})
	if err := ValidateNameConstraints(starAdmin, []*x509.Certificate{interDeep.Certificate, rootRes.Certificate}); err == nil {
		t.Fatal("expected *.admin.internal to be rejected when secret.admin.internal is excluded")
	}

	// 3. No ExcludedDNSDomains: *.internal is allowed
	interPermOnly, err := CreateIntermediateCA(IntermediateParams{
		CommonName:          "NC Inter Permitted Only",
		TTL:                 3 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
		Now:                 now,
	}, rootRes.Certificate, rootKey, rootRes.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateNameConstraints(starInternal, []*x509.Certificate{interPermOnly.Certificate, rootRes.Certificate}); err != nil {
		t.Fatalf("expected *.internal to be allowed with no excluded domains: %v", err)
	}
}
