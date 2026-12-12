package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/chrillebile/opca/internal/store"
)

func TestMemoryStoreContract(t *testing.T) {
	ctx := context.Background()
	s := New("PKI-Root", "PKI-Intermediate")

	vaults, err := s.ListVaults(ctx)
	if err != nil || len(vaults) != 2 {
		t.Fatalf("ListVaults: len=%d err=%v", len(vaults), err)
	}

	now := time.Now().UTC()
	caRec := &store.X509CARecord{
		Name:              "homelab-root",
		Role:              "root",
		CommonName:        "Homelab Root CA",
		Serial:            "00000000000000000000000000000001",
		FingerprintSHA256: "abc",
		KeyType:           "ecdsa-p384",
		NotBefore:         now,
		NotAfter:          now.Add(10 * 365 * 24 * time.Hour),
		CertPEM:           []byte("CERT"),
		ChainPEM:          []byte("CHAIN"),
		PrivateKeyPEM:     []byte("KEY"),
		CreatedAt:         now,
	}
	if err := s.SaveX509CA(ctx, "PKI-Root", caRec); err != nil {
		t.Fatalf("SaveX509CA: %v", err)
	}
	if err := s.SaveX509CA(ctx, "PKI-Root", caRec); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	gotCA, err := s.GetX509CA(ctx, "PKI-Root", "homelab-root")
	if err != nil || string(gotCA.PrivateKeyPEM) != "KEY" {
		t.Fatalf("GetX509CA: got=%+v err=%v", gotCA, err)
	}
	listCAs, err := s.ListX509CAs(ctx, "PKI-Root")
	if err != nil || len(listCAs) != 1 || len(listCAs[0].PrivateKeyPEM) != 0 {
		t.Fatalf("ListX509CAs should omit private key: %+v err=%v", listCAs, err)
	}

	cert1 := &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "homelab-inter",
		Serial:     "11111111111111111111111111111111",
		Status:     store.StatusActive,
		NotBefore:  now,
		NotAfter:   now.Add(10 * 24 * time.Hour),
		CertPEM:    []byte("C1"),
		CreatedAt:  now,
	}
	cert2 := &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "homelab-inter",
		Serial:     "22222222222222222222222222222222",
		Status:     store.StatusActive,
		NotBefore:  now,
		NotAfter:   now.Add(90 * 24 * time.Hour),
		CertPEM:    []byte("C2"),
		CreatedAt:  now.Add(time.Second),
	}
	if err := s.SaveX509Cert(ctx, "PKI-Intermediate", cert1); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveX509Cert(ctx, "PKI-Intermediate", cert2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetX509Cert(ctx, "PKI-Intermediate", "api.internal"); !errors.Is(err, store.ErrAmbiguous) {
		t.Fatalf("expected ErrAmbiguous for duplicate CN, got %v", err)
	}
	if got, err := s.GetX509Cert(ctx, "PKI-Intermediate", cert1.Serial); err != nil || got.Serial != cert1.Serial {
		t.Fatalf("GetX509Cert by serial failed: %v", err)
	}

	expiring, err := s.ListX509Certs(ctx, "PKI-Intermediate", store.X509CertFilter{
		Status:         "expiring",
		ExpiringWithin: 30 * 24 * time.Hour,
		Now:            now,
	})
	if err != nil || len(expiring) != 1 || expiring[0].Serial != cert1.Serial {
		t.Fatalf("expected 1 expiring cert, got %+v err=%v", expiring, err)
	}

	// Revoke cert1
	revTime := now.Add(time.Minute)
	cert1.Status = store.StatusRevoked
	cert1.RevokedAt = &revTime
	cert1.RevocationReason = "superseded"
	if err := s.UpdateX509Cert(ctx, "PKI-Intermediate", cert1); err != nil {
		t.Fatal(err)
	}
	revoked, err := s.ListX509Certs(ctx, "PKI-Intermediate", store.X509CertFilter{Status: "revoked", Now: now})
	if err != nil || len(revoked) != 1 {
		t.Fatalf("expected 1 revoked cert, got %+v err=%v", revoked, err)
	}

	// SSH CA + Cert + KRL
	sshCA := &store.SSHCARecord{
		Name:              "eng-user",
		Role:              "user",
		KeyType:           "ed25519",
		FingerprintSHA256: "SHA256:xyz",
		PublicKey:         "ssh-ed25519 AAAA...",
		PrivateKeyPEM:     []byte("OPENSSH-KEY"),
		CreatedAt:         now,
	}
	if err := s.SaveSSHCA(ctx, "PKI-Intermediate", sshCA); err != nil {
		t.Fatal(err)
	}
	sshCert := &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@example.com",
		Principals:     []string{"alice"},
		Serial:         "12345",
		Status:         store.StatusActive,
		ValidAfter:     now,
		ValidBefore:    now.Add(8 * time.Hour),
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com ...",
		CreatedAt:      now,
	}
	if err := s.SaveSSHCert(ctx, "PKI-Intermediate", sshCert); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSSHCert(ctx, "PKI-Intermediate", "alice@example.com"); err != nil || got.Serial != "12345" {
		t.Fatalf("GetSSHCert failed: %v", err)
	}
	krl := &store.KRLRecord{CAName: "eng-user", Version: 1, GeneratedAt: now, KRLBytes: []byte("SSHKRL")}
	if err := s.SaveKRL(ctx, "PKI-Intermediate", krl); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetKRL(ctx, "PKI-Intermediate", "eng-user"); err != nil || got.Version != 1 {
		t.Fatalf("GetKRL failed: %v", err)
	}

	// UpdateX509CA
	gotCA.Status = store.StatusRevoked
	gotCA.RevokedAt = &revTime
	gotCA.RevocationReason = "ca-compromise"
	if err := s.UpdateX509CA(ctx, "PKI-Root", gotCA); err != nil {
		t.Fatalf("UpdateX509CA: %v", err)
	}
	gotCARev, err := s.GetX509CA(ctx, "PKI-Root", "homelab-root")
	if err != nil || gotCARev.Status != store.StatusRevoked {
		t.Fatalf("expected revoked CA, got=%+v err=%v", gotCARev, err)
	}

	// Stable destination upsert (X.509 & SSH) reuses same ItemID and ItemTitle across renewals
	d1 := &store.X509CertRecord{
		CommonName: "svc/internal",
		CAName:     "homelab-inter",
		Serial:     "aaaa1111",
		Status:     store.StatusActive,
		CertPEM:    []byte("D1"),
		NotAfter:   now.Add(90 * 24 * time.Hour),
		CreatedAt:  now,
	}
	if err := s.UpsertDestX509Cert(ctx, "App-Secrets", d1); err != nil {
		t.Fatal(err)
	}
	if d1.ItemTitle != "TLS: svc_internal" {
		t.Fatalf("expected sanitized stable title, got %q", d1.ItemTitle)
	}
	d2 := &store.X509CertRecord{
		ItemID:     d1.ItemID,
		ItemTitle:  d1.ItemTitle,
		CommonName: "svc/internal",
		CAName:     "homelab-inter",
		Serial:     "bbbb2222",
		Status:     store.StatusActive,
		CertPEM:    []byte("D2"),
		NotAfter:   now.Add(180 * 24 * time.Hour),
		CreatedAt:  now.Add(time.Second),
	}
	if err := s.UpsertDestX509Cert(ctx, "App-Secrets", d2); err != nil {
		t.Fatal(err)
	}
	if d2.ItemID != d1.ItemID {
		t.Fatalf("expected destination upsert to reuse ItemID %q, got %q", d1.ItemID, d2.ItemID)
	}
	if _, err := s.GetX509Cert(ctx, "App-Secrets", "aaaa1111"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected old destination serial replaced, got err=%v", err)
	}

	sd1 := &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "ci/runner",
		Serial:         "777",
		Status:         store.StatusActive,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com AAA",
		ValidBefore:    now.Add(time.Hour),
		CreatedAt:      now,
	}
	if err := s.UpsertDestSSHCert(ctx, "App-Secrets", sd1); err != nil {
		t.Fatal(err)
	}
	sd2 := &store.SSHCertRecord{
		ItemID:         sd1.ItemID,
		ItemTitle:      sd1.ItemTitle,
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "ci/runner",
		Serial:         "888",
		Status:         store.StatusActive,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com BBB",
		ValidBefore:    now.Add(2 * time.Hour),
		CreatedAt:      now.Add(time.Second),
	}
	if err := s.UpsertDestSSHCert(ctx, "App-Secrets", sd2); err != nil {
		t.Fatal(err)
	}
	if sd2.ItemID != sd1.ItemID {
		t.Fatalf("expected SSH destination upsert to reuse ItemID %q, got %q", sd1.ItemID, sd2.ItemID)
	}

	// ResolveSecret & ArchiveItem
	s.SetSecret("op://Personal/Laptop Key/public key", "ssh-ed25519 AAAAC3Nza test")
	sec, err := s.ResolveSecret(ctx, "op://Personal/Laptop Key/public key")
	if err != nil || sec != "ssh-ed25519 AAAAC3Nza test" {
		t.Fatalf("ResolveSecret explicit: got=%q err=%v", sec, err)
	}
	if gotCertPEM, err := s.ResolveSecret(ctx, store.SecretRef("App-Secrets", d2.ItemTitle, "certificate")); err != nil || gotCertPEM != "D2" {
		t.Fatalf("ResolveSecret stored item: got=%q err=%v", gotCertPEM, err)
	}
	if err := s.ArchiveItem(ctx, "App-Secrets", d2.ItemID); err != nil {
		t.Fatalf("ArchiveItem: %v", err)
	}
	if _, err := s.GetX509Cert(ctx, "App-Secrets", d2.Serial); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected archived item excluded from lookups, got %v", err)
	}
}
