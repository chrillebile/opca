package onepassword

import (
	"strings"
	"testing"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
)

func TestMapperRoundTrips(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// X.509 CA round-trip
	caRec := &store.X509CARecord{
		Name:                  "root-ca",
		Role:                  "root",
		CommonName:            "Root CA",
		Serial:                "0001",
		FingerprintSHA256:     "deadbeef",
		KeyType:               "ecdsa-p384",
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		CRLDistributionPoints: []string{"http://ca.internal/crl.pem"},
		OCSPServers:           []string{"http://ca.internal/ocsp"},
		CertPEM:               []byte("CERT-PEM"),
		ChainPEM:              []byte("CHAIN-PEM"),
		PrivateKeyPEM:         []byte("PRIV-KEY"),
		CreatedAt:             now,
	}
	caParams := x509CAToCreateParams("v1", caRec)
	caItem := sdk.Item{
		ID:      "i1",
		VaultID: "v1",
		Title:   caParams.Title,
		Fields:  caParams.Fields,
		Tags:    caParams.Tags,
	}
	gotCA := itemToX509CA("PKI-Root", caItem, true)
	if gotCA.Name != caRec.Name || gotCA.Role != "root" || string(gotCA.PrivateKeyPEM) != "PRIV-KEY" {
		t.Fatalf("X509CA round-trip mismatch: %+v", gotCA)
	}
	gotCANoKey := itemToX509CA("PKI-Root", caItem, false)
	if len(gotCANoKey.PrivateKeyPEM) != 0 {
		t.Fatalf("expected private key omitted when includeKey=false")
	}

	// X.509 Cert + revocation update round-trip
	certRec := &store.X509CertRecord{
		CommonName:        "api.internal",
		SANs:              []string{"dns:api.internal", "ip:10.0.0.1"},
		Profile:           "server",
		KeyType:           "ecdsa-p256",
		CAName:            "inter-ca",
		CAVault:           "PKI-Intermediate",
		Serial:            "abcd1234",
		FingerprintSHA256: "beef",
		NotBefore:         now,
		NotAfter:          now.Add(time.Hour),
		Status:            store.StatusActive,
		CertPEM:           []byte("LEAF-PEM"),
		FullChainPEM:      []byte("FULL-PEM"),
		PrivateKeyPEM:     []byte("LEAF-KEY"),
		CreatedAt:         now,
	}
	certParams := x509CertToCreateParams("v2", certRec)
	certItem := sdk.Item{
		ID:      "i2",
		VaultID: "v2",
		Title:   certParams.Title,
		Fields:  certParams.Fields,
		Tags:    certParams.Tags,
	}
	revAt := now.Add(time.Minute)
	certRec.Status = store.StatusRevoked
	certRec.RevokedAt = &revAt
	certRec.RevocationReason = "key-compromise"
	applyX509CertUpdate(&certItem, certRec)

	gotCert := itemToX509Cert("PKI-Intermediate", certItem, true)
	if gotCert.Status != store.StatusRevoked || gotCert.RevocationReason != "key-compromise" || !hasTag(certItem.Tags, tagRevoked) {
		t.Fatalf("X509Cert revocation update mismatch: %+v tags=%v", gotCert, certItem.Tags)
	}

	// CRL round-trip
	crlRec := &store.CRLRecord{
		CAName:       "inter-ca",
		CRLNumber:    7,
		ThisUpdate:   now,
		NextUpdate:   now.Add(7 * 24 * time.Hour),
		RevokedCount: 2,
		CRLPEM:       []byte("CRL-PEM"),
	}
	crlParams := crlToCreateParams("v2", crlRec)
	gotCRL := itemToCRL("PKI-Intermediate", sdk.Item{
		ID:      "i3",
		VaultID: "v2",
		Title:   crlParams.Title,
		Fields:  crlParams.Fields,
	}, crlRec.CRLPEM)
	if gotCRL.CRLNumber != 7 || gotCRL.RevokedCount != 2 || string(gotCRL.CRLPEM) != "CRL-PEM" {
		t.Fatalf("CRL round-trip mismatch: %+v", gotCRL)
	}

	// SSH CA + Cert + KRL round-trips
	sshCARec := &store.SSHCARecord{
		Name:              "eng-user",
		Role:              "user",
		KeyType:           "ed25519",
		FingerprintSHA256: "SHA256:abc",
		PublicKey:         "ssh-ed25519 AAAA",
		PrivateKeyPEM:     []byte("SSH-CA-KEY"),
		CreatedAt:         now,
	}
	sshCAParams := sshCAToCreateParams("v3", sshCARec)
	gotSSHCA := itemToSSHCA("SSH", sdk.Item{
		ID:      "i4",
		VaultID: "v3",
		Title:   sshCAParams.Title,
		Fields:  sshCAParams.Fields,
	}, true)
	if gotSSHCA.Name != "eng-user" || string(gotSSHCA.PrivateKeyPEM) != "SSH-CA-KEY" {
		t.Fatalf("SSHCA round-trip mismatch: %+v", gotSSHCA)
	}

	sshCertRec := &store.SSHCertRecord{
		CAName:            "eng-user",
		Role:              "user",
		KeyType:           "ed25519",
		KeyID:             "alice@corp",
		Principals:        []string{"alice", "deploy"},
		Serial:            "987654321",
		FingerprintSHA256: "SHA256:def",
		Extensions:        []string{"permit-pty"},
		ForceCommand:      "/bin/date",
		SourceAddress:     []string{"10.0.0.0/8"},
		ValidAfter:        now,
		ValidBefore:       now.Add(8 * time.Hour),
		Status:            store.StatusActive,
		CertAuthorized:    "ssh-ed25519-cert-v01@openssh.com AAAA",
		CreatedAt:         now,
	}
	sshCertParams, err := sshCertToCreateParams("v3", sshCertRec)
	if err != nil {
		t.Fatalf("sshCertToCreateParams: %v", err)
	}
	sshCertItem := sdk.Item{
		ID:       "i5",
		VaultID:  "v3",
		Category: sshCertParams.Category,
		Title:    sshCertParams.Title,
		Fields:   sshCertParams.Fields,
		Tags:     sshCertParams.Tags,
	}
	sshCertRec.Status = store.StatusRevoked
	sshCertRec.RevokedAt = &revAt
	sshCertRec.RevocationReason = "superseded"
	applySSHCertUpdate(&sshCertItem, sshCertRec)

	gotSSHCert := itemToSSHCert("SSH", sshCertItem, false)
	if gotSSHCert.Status != store.StatusRevoked || len(gotSSHCert.Principals) != 2 || !hasTag(sshCertItem.Tags, tagRevoked) {
		t.Fatalf("SSHCert round-trip mismatch: %+v", gotSSHCert)
	}

	krlRec := &store.KRLRecord{
		CAName:       "eng-user",
		Version:      3,
		GeneratedAt:  now,
		Comment:      "revoked test",
		RevokedCount: 1,
		KRLBytes:     []byte("SSHKRL"),
	}
	krlParams := krlToCreateParams("v3", krlRec)
	gotKRL := itemToKRL("SSH", sdk.Item{
		ID:      "i6",
		VaultID: "v3",
		Title:   krlParams.Title,
		Fields:  krlParams.Fields,
	}, krlRec.KRLBytes)
	if gotKRL.Version != 3 || gotKRL.Comment != "revoked test" || string(gotKRL.KRLBytes) != "SSHKRL" {
		t.Fatalf("KRL round-trip mismatch: %+v", gotKRL)
	}
}

func TestNativeSSHKeyItemRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	gen, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "alice@corp")
	if err != nil {
		t.Fatal(err)
	}

	rec := &store.SSHCertRecord{
		CAName:            "eng-user",
		Role:              "user",
		KeyType:           "ed25519",
		KeyID:             "alice@corp",
		Principals:        []string{"alice"},
		Serial:            "424242",
		FingerprintSHA256: gen.Fingerprint,
		ValidAfter:        now,
		ValidBefore:       now.Add(8 * time.Hour),
		Status:            store.StatusActive,
		CertAuthorized:    "ssh-ed25519-cert-v01@openssh.com AAAA",
		PrivateKeyPEM:     gen.PrivateKeyPEM,
		NativeSSHItem:     true,
		CreatedAt:         now,
	}

	params, err := sshCertToCreateParams("v3", rec)
	if err != nil {
		t.Fatalf("sshCertToCreateParams(native): %v", err)
	}
	if params.Category != sdk.ItemCategorySSHKey {
		t.Fatalf("expected ItemCategorySSHKey, got %q", params.Category)
	}

	var privField *sdk.ItemField
	for i := range params.Fields {
		if params.Fields[i].ID == "private_key" {
			privField = &params.Fields[i]
			break
		}
	}
	if privField == nil {
		t.Fatal("missing private_key field")
	}
	if privField.FieldType != sdk.ItemFieldTypeSSHKey {
		t.Fatalf("expected ItemFieldTypeSSHKey, got %q", privField.FieldType)
	}
	if !strings.Contains(privField.Value, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("expected PKCS#8 PEM inside SshKey field, got:\n%s", privField.Value)
	}

	got := itemToSSHCert("SSH", sdk.Item{
		ID:       "i9",
		VaultID:  "v3",
		Category: params.Category,
		Title:    params.Title,
		Fields:   params.Fields,
		Tags:     params.Tags,
	}, true)
	if !got.NativeSSHItem {
		t.Fatal("expected NativeSSHItem=true after round-trip")
	}
	if !strings.Contains(string(got.PrivateKeyPEM), "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("expected OpenSSH private key PEM on read-back, got:\n%s", string(got.PrivateKeyPEM))
	}
	signer, err := sshca.ParsePrivateKeyPEM(got.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM(round-trip): %v", err)
	}
	if sshca.FingerprintSHA256(signer.PublicKey()) != gen.Fingerprint {
		t.Fatalf("fingerprint mismatch after native SSH Key item round-trip")
	}
}

func TestCARevocationAndDestReplacementMapping(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	caParams := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:   "inter",
		Role:   "intermediate",
		Serial: "1111",
		Status: store.StatusActive,
	})
	caItem := sdk.Item{ID: "ca1", VaultID: "v1", Title: caParams.Title, Fields: caParams.Fields, Tags: caParams.Tags}
	revAt := now
	applyX509CAUpdate(&caItem, &store.X509CARecord{
		Status:           store.StatusRevoked,
		RevokedAt:        &revAt,
		RevocationReason: "ca-compromise",
	})
	gotCA := itemToX509CA("PKI-Intermediate", caItem, false)
	if gotCA.Status != store.StatusRevoked || gotCA.RevocationReason != "ca-compromise" || !hasTag(caItem.Tags, tagRevoked) {
		t.Fatalf("CA revocation mapping mismatch: %+v tags=%v", gotCA, caItem.Tags)
	}

	initCert := x509CertToCreateParams("v2", &store.X509CertRecord{
		ItemTitle:        "TLS: api.internal",
		CommonName:       "api.internal",
		CAName:           "inter",
		Serial:           "aaaa",
		Status:           store.StatusActive,
		CertPEM:          []byte("CERT-1"),
		PKCS12:           []byte("P12-1"),
		PKCS12Passphrase: "pass-1",
		CreatedAt:        now,
	})
	var foundP12File bool
	for _, f := range initCert.Files {
		if f.FieldID == fileIDPKCS12 && f.Name == "api.internal.p12" && string(f.Content) == "P12-1" && f.SectionID == sectionArtifacts {
			foundP12File = true
		}
	}
	if !foundP12File {
		t.Fatalf("expected %s file attachment in Artifacts, got %+v", fileIDPKCS12, initCert.Files)
	}
	initItem := sdk.Item{ID: "d0", VaultID: "v2", Title: initCert.Title, Fields: initCert.Fields, Tags: initCert.Tags}
	if got := itemToX509Cert("App-Secrets", initItem, false); got.PKCS12Passphrase != "" {
		t.Fatalf("expected p12_passphrase omitted when includeKey=false")
	}
	if got := itemToX509Cert("App-Secrets", initItem, true); got.PKCS12Passphrase != "pass-1" {
		t.Fatalf("expected p12_passphrase=pass-1 when includeKey=true, got %q", got.PKCS12Passphrase)
	}

	destItem := sdk.Item{ID: "d1", VaultID: "v2", Title: initCert.Title, Fields: initCert.Fields, Tags: initCert.Tags}
	applyDestX509CertReplace(&destItem, &store.X509CertRecord{
		ItemTitle:        "TLS: api.internal",
		CommonName:       "api.internal",
		CAName:           "inter",
		Serial:           "bbbb",
		Status:           store.StatusActive,
		CertPEM:          []byte("CERT-2"),
		FullChainPEM:     []byte("CHAIN-2"),
		PrivateKeyPEM:    []byte("KEY-2"),
		PKCS12Passphrase: "pass-2",
		DestVault:        "App-Secrets",
		DestItemID:       "d1",
		DestItemTitle:    "TLS: api.internal",
		CreatedAt:        now,
	})
	gotDest := itemToX509Cert("App-Secrets", destItem, true)
	if gotDest.Serial != "bbbb" || string(gotDest.CertPEM) != "CERT-2" || string(gotDest.PrivateKeyPEM) != "KEY-2" || gotDest.PKCS12Passphrase != "pass-2" || !hasTag(destItem.Tags, tagDest) {
		t.Fatalf("destination cert replace mismatch: %+v tags=%v", gotDest, destItem.Tags)
	}

	applyDestX509CertReplace(&destItem, &store.X509CertRecord{
		ItemTitle:  "TLS: api.internal",
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "cccc",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT-3"),
		CreatedAt:  now,
	})
	if gotCleared := itemToX509Cert("App-Secrets", destItem, true); gotCleared.PKCS12Passphrase != "" {
		t.Fatalf("expected p12_passphrase cleared when replaced without passphrase, got %q", gotCleared.PKCS12Passphrase)
	}
}

func TestCSVSANInjectionRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	commaURI := "uri:https://app.internal/cb?a=1,dns:injected.internal"
	certParams := x509CertToCreateParams("v2", &store.X509CertRecord{
		CommonName: "app.internal",
		SANs:       []string{commaURI, "dns:app.internal"},
		Profile:    "server",
		CAName:     "inter",
		Serial:     "feedface",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT"),
		CreatedAt:  now,
	})
	got := itemToX509Cert("PKI", sdk.Item{
		ID:      "i-csv",
		VaultID: "v2",
		Title:   certParams.Title,
		Fields:  certParams.Fields,
		Tags:    certParams.Tags,
	}, false)
	if len(got.SANs) != 2 || got.SANs[0] != commaURI || got.SANs[1] != "dns:app.internal" {
		t.Fatalf("CSV round-trip split comma-containing SAN: got %#v", got.SANs)
	}

	// Backward compatibility with legacy unquoted comma-separated fields
	legacy := splitCSV("dns:api.internal, ip:10.0.0.1")
	if len(legacy) != 2 || legacy[0] != "dns:api.internal" || legacy[1] != "ip:10.0.0.1" {
		t.Fatalf("legacy unquoted CSV split mismatch: got %#v", legacy)
	}
}
