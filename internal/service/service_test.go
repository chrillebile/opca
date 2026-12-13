package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/internal/store/memory"
	"golang.org/x/crypto/ssh"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestServiceX509AndSSHWorkflows(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("PKI-Root", "PKI-Intermediate", "App-Secrets", "SSH-CA")
	svc := New(mem)

	// 1. X.509 Root + Intermediate (cross-vault!)
	rootRes, err := svc.InitRootCA(ctx, InitRootRequest{
		Name:       "home-root",
		Vault:      "PKI-Root",
		CommonName: "Home Root CA",
		TTL:        10 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("InitRootCA: %v", err)
	}
	if rootRes.KeyRef == "" {
		t.Fatal("expected op:// key ref")
	}

	interRes, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:                "home-inter",
		Vault:               "PKI-Intermediate",
		IssuerName:          "home-root",
		IssuerVault:         "PKI-Root",
		CommonName:          "Home Intermediate CA",
		TTL:                 3 * 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{".internal"},
	})
	if err != nil {
		t.Fatalf("InitIntermediateCA: %v", err)
	}
	if interRes.Record.IssuerName != "home-root" {
		t.Fatalf("unexpected issuer: %+v", interRes.Record)
	}

	// 2. Issue cert into isolated App-Secrets vault while maintaining CA ledger in PKI-Intermediate
	sans, _ := ca.ParseSANs([]string{"dns:api.internal", "ip:10.0.0.5"})
	leaf, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		DestVault:  "App-Secrets",
		CAName:     "home-inter",
		CommonName: "api.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueX509Cert: %v", err)
	}
	if leaf.Record.VaultName != "App-Secrets" || leaf.Record.ItemTitle != "TLS: api.internal" {
		t.Fatalf("expected stable app record in App-Secrets, got %+v", leaf.Record)
	}

	// Verify active cert
	vRes, err := svc.VerifyX509Cert(ctx, VerifyCertRequest{
		Vault:   "PKI-Intermediate",
		CAName:  "home-inter",
		CertPEM: leaf.CertPEM,
		DNSName: "api.internal",
	})
	if err != nil || !vRes.Valid {
		t.Fatalf("VerifyX509Cert: valid=%v err=%v", vRes, err)
	}

	// Sign CSR
	csrKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "db.internal"},
		DNSNames: []string{"db.internal"},
	}, csrKey)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	csrCert, err := svc.SignCSR(ctx, SignCSRRequest{
		Vault:   "PKI-Intermediate",
		CAName:  "home-inter",
		CSRPEM:  csrPEM,
		Profile: ca.ProfileServer,
		TTL:     60 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	if len(csrCert.KeyPEM) != 0 {
		t.Fatal("SignCSR must not store/return a private key")
	}
	if csrCert.KeyRef != "" {
		t.Fatalf("SignCSR must not return a dangling KeyRef, got %q", csrCert.KeyRef)
	}
	if leaf.KeyRef == "" {
		t.Fatal("expected KeyRef on IssueX509Cert")
	}

	// Renew leaf + revoke old (inherits DestVault and reuses stable destination item ID)
	renewed, err := svc.RenewX509Cert(ctx, RenewCertRequest{
		Vault:     "PKI-Intermediate",
		Query:     leaf.Record.Serial,
		TTL:       90 * 24 * time.Hour,
		RevokeOld: true,
	})
	if err != nil {
		t.Fatalf("RenewX509Cert: %v", err)
	}
	if renewed.Record.Serial == leaf.Record.Serial {
		t.Fatal("renewed cert must have new serial")
	}
	if renewed.Record.VaultName != "App-Secrets" || renewed.Record.ItemID != leaf.Record.ItemID {
		t.Fatalf("expected renewed cert to reuse stable dest item %q in App-Secrets, got vault=%q id=%q", leaf.Record.ItemID, renewed.Record.VaultName, renewed.Record.ItemID)
	}
	appGot, err := svc.GetX509Cert(ctx, "App-Secrets", renewed.Record.Serial)
	if err != nil || appGot.Status != store.StatusActive {
		t.Fatalf("expected active destination cert after superseding old serial, got=%+v err=%v", appGot, err)
	}

	// Generate CRL -> number 1, revokes old leaf
	crlRec, err := svc.GenerateCRL(ctx, GenerateCRLRequest{
		Vault:  "PKI-Intermediate",
		CAName: "home-inter",
	})
	if err != nil {
		t.Fatalf("GenerateCRL: %v", err)
	}
	if crlRec.CRLNumber != 1 || crlRec.RevokedCount != 1 {
		t.Fatalf("unexpected CRL metadata: %+v", crlRec)
	}

	// Verify old leaf now fails CRL check while renewed succeeds
	if _, err := svc.VerifyX509Cert(ctx, VerifyCertRequest{
		Vault:    "PKI-Intermediate",
		CAName:   "home-inter",
		CertPEM:  leaf.CertPEM,
		DNSName:  "api.internal",
		CheckCRL: true,
	}); err == nil {
		t.Fatal("expected revoked old leaf to fail CRL verification")
	}
	if _, err := svc.VerifyX509Cert(ctx, VerifyCertRequest{
		Vault:    "PKI-Intermediate",
		CAName:   "home-inter",
		CertPEM:  renewed.CertPEM,
		DNSName:  "api.internal",
		CheckCRL: true,
	}); err != nil {
		t.Fatalf("expected renewed leaf to pass CRL verification: %v", err)
	}

	// 3. SSH CA + Sign + Issue + Revoke + KRL
	if _, err := svc.InitSSHCA(ctx, InitSSHCARequest{
		Name:  "eng-user",
		Vault: "SSH-CA",
		Role:  sshca.RoleUser,
	}); err != nil {
		t.Fatalf("InitSSHCA: %v", err)
	}

	userKey, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "alice@host")
	if err != nil {
		t.Fatal(err)
	}
	signedSSH, err := svc.SignSSHKey(ctx, SignSSHRequest{
		Vault:          "SSH-CA",
		CAName:         "eng-user",
		PublicKeyBytes: []byte(userKey.AuthorizedKey),
		KeyID:          "alice@corp",
		Principals:     []string{"alice", "deploy"},
		TTL:            8 * time.Hour,
	})
	if err != nil {
		t.Fatalf("SignSSHKey: %v", err)
	}

	if signedSSH.KeyRef != "" {
		t.Fatalf("SignSSHKey must not return a dangling KeyRef, got %q", signedSSH.KeyRef)
	}

	issuedSSH, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:      "SSH-CA",
		DestVault:  "App-Secrets",
		CAName:     "eng-user",
		KeyID:      "ci-bot",
		Principals: []string{"ci"},
		TTL:        2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueSSHCert: %v", err)
	}
	if issuedSSH.KeyRef == "" {
		t.Fatal("expected KeyRef on IssueSSHCert")
	}
	if issuedSSH.Record.VaultName != "App-Secrets" {
		t.Fatalf("expected SSH issued cert in App-Secrets, got %q", issuedSSH.Record.VaultName)
	}

	if _, err := svc.RevokeSSHCert(ctx, RevokeSSHRequest{
		Vault:  "SSH-CA",
		Query:  signedSSH.Record.Serial,
		Reason: "laptop-lost",
	}); err != nil {
		t.Fatalf("RevokeSSHCert: %v", err)
	}
	revList, err := svc.ListSSHCerts(ctx, "SSH-CA", store.SSHCertFilter{Status: "revoked"})
	if err != nil || len(revList) != 1 {
		t.Fatalf("expected 1 revoked SSH cert, got %d err=%v", len(revList), err)
	}

	krl1, err := svc.GenerateKRL(ctx, GenerateKRLRequest{
		Vault:   "SSH-CA",
		CAName:  "eng-user",
		Comment: "revoke alice laptop",
	})
	if err != nil {
		t.Fatalf("GenerateKRL(1): %v", err)
	}
	if krl1.Version != 1 || krl1.RevokedCount != 1 {
		t.Fatalf("unexpected KRL1: %+v", krl1)
	}
	krl2, err := svc.GenerateKRL(ctx, GenerateKRLRequest{
		Vault:  "SSH-CA",
		CAName: "eng-user",
	})
	if err != nil || krl2.Version != 2 {
		t.Fatalf("expected incremented KRL version 2, got %+v err=%v", krl2, err)
	}

	// Native 1Password SSH Key item validation & split-vault handling
	nativeSingle, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:         "SSH-CA",
		CAName:        "eng-user",
		KeyType:       sshca.KeyTypeEd25519,
		KeyID:         "alice-agent",
		Principals:    []string{"alice"},
		TTL:           8 * time.Hour,
		NativeSSHItem: true,
	})
	if err != nil || !nativeSingle.Record.NativeSSHItem {
		t.Fatalf("expected NativeSSHItem=true in single-vault issue, got=%+v err=%v", nativeSingle, err)
	}

	nativeSplit, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:         "SSH-CA",
		DestVault:     "App-Secrets",
		CAName:        "eng-user",
		KeyType:       sshca.KeyTypeEd25519,
		KeyID:         "alice-app",
		Principals:    []string{"alice"},
		TTL:           8 * time.Hour,
		NativeSSHItem: true,
	})
	if err != nil || !nativeSplit.Record.NativeSSHItem {
		t.Fatalf("expected app copy NativeSSHItem=true, got=%+v err=%v", nativeSplit, err)
	}
	ledgerCopy, err := svc.GetSSHCert(ctx, "SSH-CA", nativeSplit.Record.Serial)
	if err != nil || ledgerCopy.NativeSSHItem {
		t.Fatalf("expected CA ledger copy in SSH-CA to keep NativeSSHItem=false, got=%+v err=%v", ledgerCopy, err)
	}

	if _, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:         "SSH-CA",
		CAName:        "eng-user",
		KeyType:       sshca.KeyTypeECDSAP256,
		KeyID:         "bad-ecdsa",
		Principals:    []string{"alice"},
		NativeSSHItem: true,
	}); err == nil {
		t.Fatal("expected NativeSSHItem with ECDSA key to fail")
	}

	if _, err := svc.InitSSHCA(ctx, InitSSHCARequest{
		Name:  "eng-host",
		Vault: "SSH-CA",
		Role:  sshca.RoleHost,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:         "SSH-CA",
		CAName:        "eng-host",
		KeyType:       sshca.KeyTypeEd25519,
		KeyID:         "host-1",
		Principals:    []string{"host-1.internal"},
		NativeSSHItem: true,
	}); err == nil {
		t.Fatal("expected NativeSSHItem with host CA to fail")
	}
}

type failingArtifactStore struct {
	*memory.Store
	err error
}

func (f *failingArtifactStore) GetCRL(context.Context, string, string) (*store.CRLRecord, error) {
	return nil, f.err
}

func (f *failingArtifactStore) GetKRL(context.Context, string, string) (*store.KRLRecord, error) {
	return nil, f.err
}

func TestGenerateCRLAndKRLDoNotSwallowStoreErrors(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("Vault")
	svcSetup := New(mem)
	if _, err := svcSetup.InitRootCA(ctx, InitRootRequest{
		Name:       "root",
		Vault:      "Vault",
		CommonName: "Root CA",
		TTL:        365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svcSetup.InitSSHCA(ctx, InitSSHCARequest{
		Name:  "user-ca",
		Vault: "Vault",
		Role:  sshca.RoleUser,
	}); err != nil {
		t.Fatal(err)
	}

	transient := errors.New("rate limited")
	svc := New(&failingArtifactStore{Store: mem, err: transient})

	if _, err := svc.GenerateCRL(ctx, GenerateCRLRequest{Vault: "Vault", CAName: "root"}); !errors.Is(err, transient) {
		t.Fatalf("expected GenerateCRL to propagate transient store error, got %v", err)
	}
	if _, err := svc.GenerateKRL(ctx, GenerateKRLRequest{Vault: "Vault", CAName: "user-ca"}); !errors.Is(err, transient) {
		t.Fatalf("expected GenerateKRL to propagate transient store error, got %v", err)
	}
}

type destFailUpdateStore struct {
	*memory.Store
	failVault string
}

func (d *destFailUpdateStore) UpdateX509Cert(ctx context.Context, vault string, rec *store.X509CertRecord) error {
	if strings.EqualFold(vault, d.failVault) {
		return errors.New("dest vault read-only")
	}
	return d.Store.UpdateX509Cert(ctx, vault, rec)
}

func TestGuardrailsDestSyncCARevokeAndPrune(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mem := memory.New("PKI-Root", "PKI-Intermediate", "App-Secrets", "SSH-CA")
	svc := New(mem)
	svc.Now = func() time.Time { return now }

	rootRes, err := svc.InitRootCA(ctx, InitRootRequest{
		Name:       "root",
		Vault:      "PKI-Root",
		CommonName: "Root CA",
		TTL:        10 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	interRes, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter CA",
		TTL:         3 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Root-leaf guardrail
	sans, _ := ca.ParseSANs([]string{"dns:direct.internal"})
	if _, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Root",
		CAName:     "root",
		CommonName: "direct.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        30 * 24 * time.Hour,
	}); err == nil {
		t.Fatal("expected Root CA leaf issuance without AllowRootLeaf to fail")
	}
	if _, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:         "PKI-Root",
		CAName:        "root",
		AllowRootLeaf: true,
		CommonName:    "direct.internal",
		Profile:       ca.ProfileServer,
		SANs:          sans,
		TTL:           30 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("expected Root CA leaf issuance with AllowRootLeaf=true to succeed: %v", err)
	}

	// Active dest cert direct revocation marks both CA ledger and dest vault revoked
	leaf1, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		DestVault:  "App-Secrets",
		CAName:     "inter",
		CommonName: "web1.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	revRes, err := svc.RevokeX509Cert(ctx, RevokeCertRequest{
		Vault:     "PKI-Intermediate",
		Query:     leaf1.Record.Serial,
		Reason:    ca.ReasonKeyCompromise,
		UpdateCRL: true,
	})
	if err != nil || revRes.CRL == nil || revRes.DestWarning != "" {
		t.Fatalf("RevokeX509Cert: res=%+v err=%v", revRes, err)
	}
	destGot, err := svc.GetX509Cert(ctx, "App-Secrets", leaf1.Record.Serial)
	if err != nil || destGot.Status != store.StatusRevoked {
		t.Fatalf("expected App-Secrets item revoked too, got=%+v err=%v", destGot, err)
	}

	// Destination write error produces warning without failing CA ledger revocation
	leaf2, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		DestVault:  "App-Secrets",
		CAName:     "inter",
		CommonName: "web2.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	roSvc := New(&destFailUpdateStore{Store: mem, failVault: "App-Secrets"})
	roRes, err := roSvc.RevokeX509Cert(ctx, RevokeCertRequest{
		Vault:  "PKI-Intermediate",
		Query:  leaf2.Record.Serial,
		Reason: ca.ReasonCessationOfOperation,
	})
	if err != nil || roRes.Record.Status != store.StatusRevoked || roRes.DestWarning == "" {
		t.Fatalf("expected non-fatal DestWarning when dest update fails, got=%+v err=%v", roRes, err)
	}

	// Revoke Intermediate CA + rebuild Root CRL; verify CRL contains intermediate serial and issuing under it fails
	caRev, err := svc.RevokeX509CA(ctx, RevokeCARequest{
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAName:    "inter",
		Reason:    ca.ReasonCACompromise,
		UpdateCRL: true,
	})
	if err != nil || caRev.CRL == nil {
		t.Fatalf("RevokeX509CA: res=%+v err=%v", caRev, err)
	}
	parsedRootCRL, err := ca.ParseCRLPEM(caRev.CRL.CRLPEM)
	if err != nil {
		t.Fatal(err)
	}
	foundInterSerial := false
	for _, entry := range parsedRootCRL.RevokedCertificateEntries {
		if ca.FormatSerial(entry.SerialNumber) == interRes.Record.Serial {
			foundInterSerial = true
			break
		}
	}
	if !foundInterSerial {
		t.Fatalf("Root CRL %d did not include revoked Intermediate CA serial %s", parsedRootCRL.Number, interRes.Record.Serial)
	}
	if _, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		CAName:     "inter",
		CommonName: "blocked.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        10 * 24 * time.Hour,
	}); err == nil {
		t.Fatal("expected issuance from revoked Intermediate CA to fail")
	}

	// Prune expired active certs older than 30d while keeping active & revoked certs
	_, _ = rootRes, mem
	_, err = svc.InitSSHCA(ctx, InitSSHCARequest{Name: "u", Vault: "SSH-CA", Role: sshca.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	// Fresh CA for active vs expired tests
	inter2, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter2",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter2 CA",
		TTL:         3 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = inter2
	oldLeaf, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		CAName:     "inter2",
		CommonName: "old.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	longLeaf, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		CAName:     "inter2",
		CommonName: "long.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldSSH, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:      "SSH-CA",
		CAName:     "u",
		KeyID:      "old-ssh",
		Principals: []string{"alice"},
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock by 40 days
	now = now.Add(40 * 24 * time.Hour)
	dry, err := svc.Prune(ctx, PruneRequest{
		X509Vault:   "PKI-Intermediate",
		SSHVault:    "SSH-CA",
		OlderThan:   30 * 24 * time.Hour,
		DryRun:      true,
		IncludeX509: true,
		IncludeSSH:  true,
	})
	if err != nil || len(dry.Items) != 2 {
		t.Fatalf("expected 2 prunable items on dry run (oldLeaf + oldSSH), got=%+v err=%v", dry, err)
	}
	if _, err := svc.GetX509Cert(ctx, "PKI-Intermediate", oldLeaf.Record.Serial); err != nil {
		t.Fatalf("dry run must not archive oldLeaf: %v", err)
	}

	realPrune, err := svc.Prune(ctx, PruneRequest{
		X509Vault:   "PKI-Intermediate",
		SSHVault:    "SSH-CA",
		OlderThan:   30 * 24 * time.Hour,
		DryRun:      false,
		IncludeX509: true,
		IncludeSSH:  true,
	})
	if err != nil || len(realPrune.Items) != 2 {
		t.Fatalf("expected 2 archived items, got=%+v err=%v", realPrune, err)
	}
	if _, err := svc.GetX509Cert(ctx, "PKI-Intermediate", oldLeaf.Record.Serial); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected oldLeaf archived, got err=%v", err)
	}
	if _, err := svc.GetSSHCert(ctx, "SSH-CA", oldSSH.Record.Serial); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected oldSSH archived, got err=%v", err)
	}
	if _, err := svc.GetX509Cert(ctx, "PKI-Intermediate", longLeaf.Record.Serial); err != nil {
		t.Fatalf("active longLeaf must remain unarchived: %v", err)
	}
	// Revoked leaf2 also expired < 30d (actually expired 10d ago and revoked) -> must remain unarchived
	if _, err := svc.GetX509Cert(ctx, "PKI-Intermediate", leaf2.Record.Serial); err != nil {
		t.Fatalf("revoked cert must remain unarchived for CRL history: %v", err)
	}
}

func TestStorePKCS12AndRenewalInheritance(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("PKI-Root", "PKI-Intermediate", "App-Secrets")
	svc := New(mem)

	if _, err := svc.InitRootCA(ctx, InitRootRequest{
		Name:       "root",
		Vault:      "PKI-Root",
		CommonName: "Root CA",
		TTL:        10 * 365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter CA",
		TTL:         3 * 365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	// Single-vault issue with auto-generated passphrase
	issued, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:       "PKI-Intermediate",
		CAName:      "inter",
		CommonName:  "ha-iphone",
		Profile:     ca.ProfileClient,
		TTL:         365 * 24 * time.Hour,
		StorePKCS12: true,
	})
	if err != nil {
		t.Fatalf("IssueX509Cert(StorePKCS12): %v", err)
	}
	if len(issued.PKCS12) == 0 || issued.PKCS12Passphrase == "" || issued.PKCS12PassRef == "" {
		t.Fatalf("expected generated PKCS12, passphrase, and ref; got len=%d pass=%q ref=%q", len(issued.PKCS12), issued.PKCS12Passphrase, issued.PKCS12PassRef)
	}
	if _, _, _, err := pkcs12.DecodeChain(issued.PKCS12, issued.PKCS12Passphrase); err != nil {
		t.Fatalf("DecodeChain(auto-pass): %v", err)
	}
	resolvedPass, err := svc.ResolveSecret(ctx, issued.PKCS12PassRef)
	if err != nil || resolvedPass != issued.PKCS12Passphrase {
		t.Fatalf("ResolveSecret(PKCS12PassRef): got=%q err=%v", resolvedPass, err)
	}

	// Renewal without explicit --store-p12 inherits StorePKCS12 + saved passphrase
	renewed, err := svc.RenewX509Cert(ctx, RenewCertRequest{
		Vault:     "PKI-Intermediate",
		Query:     "ha-iphone",
		RevokeOld: true,
	})
	if err != nil {
		t.Fatalf("RenewX509Cert: %v", err)
	}
	if len(renewed.PKCS12) == 0 || renewed.PKCS12Passphrase != issued.PKCS12Passphrase {
		t.Fatalf("expected renewed cert to inherit passphrase %q, got %q (p12 len=%d)", issued.PKCS12Passphrase, renewed.PKCS12Passphrase, len(renewed.PKCS12))
	}
	if _, _, _, err := pkcs12.DecodeChain(renewed.PKCS12, issued.PKCS12Passphrase); err != nil {
		t.Fatalf("DecodeChain(renewed): %v", err)
	}

	// Split --dest-vault keeps PKCS#12 + p12_passphrase strictly in DestVault, never CA ledger
	split, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:            "PKI-Intermediate",
		DestVault:        "App-Secrets",
		CAName:           "inter",
		CommonName:       "ha-android",
		Profile:          ca.ProfileClient,
		TTL:              365 * 24 * time.Hour,
		StorePKCS12:      true,
		PKCS12Passphrase: "custom-p12-password",
	})
	if err != nil {
		t.Fatalf("IssueX509Cert(split): %v", err)
	}
	if !strings.HasPrefix(split.PKCS12PassRef, "op://App-Secrets/") {
		t.Fatalf("expected PKCS12PassRef in App-Secrets, got %q", split.PKCS12PassRef)
	}
	ledgerRec, err := svc.GetX509Cert(ctx, "PKI-Intermediate", split.Record.Serial)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledgerRec.PKCS12) != 0 || ledgerRec.PKCS12Passphrase != "" {
		t.Fatalf("expected CA ledger copy to omit PKCS#12 and passphrase, got len=%d pass=%q", len(ledgerRec.PKCS12), ledgerRec.PKCS12Passphrase)
	}

	// Renewing via CA vault query inherits DestVault + saved passphrase from App-Secrets
	splitRenewed, err := svc.RenewX509Cert(ctx, RenewCertRequest{
		Vault:     "PKI-Intermediate",
		Query:     split.Record.Serial,
		RevokeOld: true,
	})
	if err != nil {
		t.Fatalf("RenewX509Cert(split): %v", err)
	}
	if splitRenewed.Record.VaultName != "App-Secrets" || splitRenewed.PKCS12Passphrase != "custom-p12-password" {
		t.Fatalf("expected split renewal in App-Secrets with inherited passphrase, got vault=%q pass=%q", splitRenewed.Record.VaultName, splitRenewed.PKCS12Passphrase)
	}
	if _, _, _, err := pkcs12.DecodeChain(splitRenewed.PKCS12, "custom-p12-password"); err != nil {
		t.Fatalf("DecodeChain(splitRenewed): %v", err)
	}
}

func TestSecurityFixesServiceRegressions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	mem := memory.New("PKI-Root", "PKI-Intermediate", "SSH-CA")
	svc := New(mem)
	svc.Now = func() time.Time { return now }

	if _, err := svc.InitRootCA(ctx, InitRootRequest{
		Name:       "root",
		Vault:      "PKI-Root",
		CommonName: "Root CA",
		TTL:        10 * 365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter CA",
		TTL:         3 * 365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	sans, _ := ca.ParseSANs([]string{"dns:api.internal"})
	leaf, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		CAName:     "inter",
		CommonName: "api.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GenerateCRL(ctx, GenerateCRLRequest{Vault: "PKI-Intermediate", CAName: "inter"}); err != nil {
		t.Fatal(err)
	}

	// 1. Comma in URI SAN must not inject a DNS SAN on renewal
	csrKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	commaSANs, err := ca.ParseSANs([]string{"uri:https://app.internal/cb?x=1,dns:injected.internal"})
	if err != nil {
		t.Fatal(err)
	}
	commaCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "comma.internal"},
		URIs:    commaSANs.URIs,
	}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	commaCSRPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: commaCSRDER})
	commaIssued, err := svc.SignCSR(ctx, SignCSRRequest{
		Vault:   "PKI-Intermediate",
		CAName:  "inter",
		CSRPEM:  commaCSRPEM,
		Profile: ca.ProfileServer,
		TTL:     30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("SignCSR(comma URI): %v", err)
	}
	commaRenewed, err := svc.RenewX509Cert(ctx, RenewCertRequest{
		Vault:  "PKI-Intermediate",
		Query:  commaIssued.Record.Serial,
		CSRPEM: commaCSRPEM,
	})
	if err != nil {
		t.Fatalf("RenewX509Cert(comma URI): %v", err)
	}
	renewedCert, err := ca.ParseCertPEM(commaRenewed.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(renewedCert.DNSNames) != 0 || len(renewedCert.URIs) != 1 || renewedCert.URIs[0].String() != "https://app.internal/cb?x=1,dns:injected.internal" {
		t.Fatalf("unexpected SANs after renewal: DNS=%v URIs=%v", renewedCert.DNSNames, renewedCert.URIs)
	}

	// 2. Weak 1024-bit RSA CSR requires AllowWeakKey=true
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "weak.internal"},
		DNSNames: []string{"weak.internal"},
	}, weakRSA)
	if err != nil {
		t.Fatal(err)
	}
	weakCSRPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: weakCSRDER})
	if _, err := svc.SignCSR(ctx, SignCSRRequest{
		Vault:   "PKI-Intermediate",
		CAName:  "inter",
		CSRPEM:  weakCSRPEM,
		Profile: ca.ProfileServer,
		TTL:     30 * 24 * time.Hour,
	}); err == nil {
		t.Fatal("expected SignCSR with 1024-bit RSA key to fail without AllowWeakKey")
	}
	if _, err := svc.SignCSR(ctx, SignCSRRequest{
		Vault:        "PKI-Intermediate",
		CAName:       "inter",
		CSRPEM:       weakCSRPEM,
		Profile:      ca.ProfileServer,
		TTL:          30 * 24 * time.Hour,
		AllowWeakKey: true,
	}); err != nil {
		t.Fatalf("expected SignCSR with AllowWeakKey=true to succeed: %v", err)
	}

	// 3. Weak 1024-bit RSA SSH key requires AllowWeakKey=true
	if _, err := svc.InitSSHCA(ctx, InitSSHCARequest{Name: "user-ca", Vault: "SSH-CA", Role: sshca.RoleUser}); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&weakRSA.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sshPubBytes := ssh.MarshalAuthorizedKey(sshPub)
	if _, err := svc.SignSSHKey(ctx, SignSSHRequest{
		Vault:          "SSH-CA",
		CAName:         "user-ca",
		PublicKeyBytes: sshPubBytes,
		Principals:     []string{"alice"},
	}); err == nil {
		t.Fatal("expected SignSSHKey with 1024-bit RSA key to fail without AllowWeakKey")
	}
	if _, err := svc.SignSSHKey(ctx, SignSSHRequest{
		Vault:          "SSH-CA",
		CAName:         "user-ca",
		PublicKeyBytes: sshPubBytes,
		Principals:     []string{"alice"},
		AllowWeakKey:   true,
	}); err != nil {
		t.Fatalf("expected SignSSHKey with AllowWeakKey=true to succeed: %v", err)
	}

	// 4. Revoking Intermediate CA fails VerifyX509Cert(..., CheckCRL: true) both with and without Root CRL
	if _, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter-no-root-crl",
		Vault:       "PKI-Intermediate",
		IssuerName:  "root",
		IssuerVault: "PKI-Root",
		CommonName:  "Inter No Root CRL",
		TTL:         3 * 365 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	noCRLLeaf, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Intermediate",
		CAName:     "inter-no-root-crl",
		CommonName: "nocrl.internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        90 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GenerateCRL(ctx, GenerateCRLRequest{Vault: "PKI-Intermediate", CAName: "inter-no-root-crl"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RevokeX509CA(ctx, RevokeCARequest{
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAName:    "inter-no-root-crl",
		Reason:    ca.ReasonCACompromise,
		UpdateCRL: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyX509Cert(ctx, VerifyCertRequest{
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAName:    "inter-no-root-crl",
		CertPEM:   noCRLLeaf.CertPEM,
		DNSName:   "api.internal",
		CheckCRL:  true,
	}); err == nil {
		t.Fatal("expected VerifyX509Cert to fail when issuing Intermediate CA is revoked even without Root CRL")
	}

	if _, err := svc.RevokeX509CA(ctx, RevokeCARequest{
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAName:    "inter",
		Reason:    ca.ReasonCACompromise,
		UpdateCRL: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyX509Cert(ctx, VerifyCertRequest{
		Vault:     "PKI-Intermediate",
		RootVault: "PKI-Root",
		CAName:    "inter",
		CertPEM:   leaf.CertPEM,
		DNSName:   "api.internal",
		CheckCRL:  true,
	}); err == nil {
		t.Fatal("expected VerifyX509Cert to fail after Intermediate CA is revoked")
	}
}

func TestCAItemRefsAndSSHHostNormalization(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("PKI-Shared", "SSH-CA", "App-Secrets")
	svc := New(mem)

	rootRes, err := svc.InitRootCA(ctx, InitRootRequest{
		Name:       "root",
		Vault:      "PKI-Shared",
		CommonName: "Root CA",
		TTL:        10 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	interRes, err := svc.InitIntermediateCA(ctx, InitIntermediateRequest{
		Name:        "inter",
		Vault:       "PKI-Shared",
		IssuerName:  "root",
		IssuerVault: "PKI-Shared",
		CommonName:  "Inter CA",
		TTL:         3 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if interRes.Record.IssuerItemID != rootRes.Record.ItemID || interRes.Record.IssuerVaultID != rootRes.Record.VaultID {
		t.Fatalf("InitIntermediateCA IssuerItemID/VaultID = (%q, %q), want (%q, %q)",
			interRes.Record.IssuerItemID, interRes.Record.IssuerVaultID, rootRes.Record.ItemID, rootRes.Record.VaultID)
	}

	leafSANs, err := ca.ParseSANs([]string{"dns:svc.internal"})
	if err != nil {
		t.Fatal(err)
	}
	leafRes, err := svc.IssueX509Cert(ctx, IssueCertRequest{
		Vault:      "PKI-Shared",
		CAName:     "inter",
		CommonName: "svc.internal",
		Profile:    ca.ProfileServer,
		SANs:       leafSANs,
		TTL:        30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if leafRes.Record.CAItemID != interRes.Record.ItemID || leafRes.Record.CAVaultID != interRes.Record.VaultID {
		t.Fatalf("IssueX509Cert CAItemID/VaultID = (%q, %q), want (%q, %q)",
			leafRes.Record.CAItemID, leafRes.Record.CAVaultID, interRes.Record.ItemID, interRes.Record.VaultID)
	}

	crlRec, err := svc.GenerateCRL(ctx, GenerateCRLRequest{Vault: "PKI-Shared", CAName: "inter"})
	if err != nil {
		t.Fatal(err)
	}
	if crlRec.CAItemID != interRes.Record.ItemID || crlRec.CAVaultID != interRes.Record.VaultID {
		t.Fatalf("GenerateCRL CAItemID/VaultID = (%q, %q), want (%q, %q)",
			crlRec.CAItemID, crlRec.CAVaultID, interRes.Record.ItemID, interRes.Record.VaultID)
	}

	sshCARes, err := svc.InitSSHCA(ctx, InitSSHCARequest{Name: "user-ca", Vault: "SSH-CA", Role: sshca.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	sshRes, err := svc.IssueSSHCert(ctx, IssueSSHRequest{
		Vault:         "SSH-CA",
		DestVault:     "App-Secrets",
		CAName:        "user-ca",
		KeyID:         "alice@corp",
		Principals:    []string{"alice"},
		TTL:           8 * time.Hour,
		Hosts:         []string{"ssh:alice@prod.internal", "deploy@staging.internal"},
		NativeSSHItem: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sshRes.Record.CAItemID != sshCARes.Record.ItemID || sshRes.Record.CAVaultID != sshCARes.Record.VaultID {
		t.Fatalf("IssueSSHCert CAItemID/VaultID = (%q, %q), want (%q, %q)",
			sshRes.Record.CAItemID, sshRes.Record.CAVaultID, sshCARes.Record.ItemID, sshCARes.Record.VaultID)
	}
	if len(sshRes.Record.Hosts) != 2 || sshRes.Record.Hosts[0] != "ssh://alice@prod.internal" || sshRes.Record.Hosts[1] != "ssh://deploy@staging.internal" {
		t.Fatalf("IssueSSHCert normalized Hosts = %#v", sshRes.Record.Hosts)
	}

	krlRec, err := svc.GenerateKRL(ctx, GenerateKRLRequest{Vault: "SSH-CA", CAName: "user-ca"})
	if err != nil {
		t.Fatal(err)
	}
	if krlRec.CAItemID != sshCARes.Record.ItemID || krlRec.CAVaultID != sshCARes.Record.VaultID {
		t.Fatalf("GenerateKRL CAItemID/VaultID = (%q, %q), want (%q, %q)",
			krlRec.CAItemID, krlRec.CAVaultID, sshCARes.Record.ItemID, sshCARes.Record.VaultID)
	}
}

func TestServiceMigrate(t *testing.T) {
	ctx := context.Background()
	mem := memory.New("PKI-Shared", "App-Secrets")
	svc := New(mem)

	rootRec := &store.X509CARecord{Name: "root", Role: "root", CommonName: "Root", Serial: "01"}
	if err := mem.SaveX509CA(ctx, "PKI-Shared", rootRec); err != nil {
		t.Fatal(err)
	}
	interRec := &store.X509CARecord{Name: "inter", Role: "intermediate", IssuerName: "root", IssuerVault: "PKI-Shared", CommonName: "Inter", Serial: "02"}
	if err := mem.SaveX509CA(ctx, "PKI-Shared", interRec); err != nil {
		t.Fatal(err)
	}
	certRec := &store.X509CertRecord{CommonName: "svc.internal", CAName: "inter", Serial: "03", Status: store.StatusActive, CertPEM: []byte("CERT")}
	if err := mem.SaveX509Cert(ctx, "PKI-Shared", certRec); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Migrate(ctx, MigrateRequest{}); err == nil {
		t.Fatal("expected error when no vaults provided")
	}

	// Dry-run previews upgrades without modifying stored items.
	dry, err := svc.Migrate(ctx, MigrateRequest{Vaults: []string{"PKI-Shared", "PKI-Shared", "App-Secrets"}, DryRun: true})
	if err != nil {
		t.Fatalf("Migrate(dry-run): %v", err)
	}
	if len(dry.Vaults) != 2 || dry.Scanned != 3 || len(dry.Items) != 2 {
		t.Fatalf("unexpected dry-run result: %+v", dry)
	}
	gotInter, _ := mem.GetX509CA(ctx, "PKI-Shared", "inter")
	if gotInter.IssuerItemID != "" {
		t.Fatalf("dry-run must not mutate IssuerItemID, got %q", gotInter.IssuerItemID)
	}

	// Apply migration and verify updated links + idempotency on second run.
	applied, err := svc.Migrate(ctx, MigrateRequest{Vaults: []string{"PKI-Shared"}, DryRun: false})
	if err != nil {
		t.Fatalf("Migrate(apply): %v", err)
	}
	if len(applied.Items) != 2 {
		t.Fatalf("expected 2 migrated items, got %+v", applied)
	}
	gotInter, _ = mem.GetX509CA(ctx, "PKI-Shared", "inter")
	gotCert, _ := mem.GetX509Cert(ctx, "PKI-Shared", "03")
	if gotInter.IssuerItemID != rootRec.ItemID || gotCert.CAItemID != interRec.ItemID {
		t.Fatalf("expected CA refs populated after migrate: inter=%q cert=%q", gotInter.IssuerItemID, gotCert.CAItemID)
	}

	second, err := svc.Migrate(ctx, MigrateRequest{Vaults: []string{"PKI-Shared"}, DryRun: false})
	if err != nil {
		t.Fatalf("Migrate(second): %v", err)
	}
	if len(second.Items) != 0 || second.Scanned != 3 {
		t.Fatalf("expected idempotent second run with 0 changes, got %+v", second)
	}
}
