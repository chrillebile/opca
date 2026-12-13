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

func findFieldByID(fields []sdk.ItemField, id string) (sdk.ItemField, bool) {
	for _, f := range fields {
		if f.ID == id {
			return f, true
		}
	}
	return sdk.ItemField{}, false
}

func assertTopDateExpires(t *testing.T, fields []sdk.ItemField, want string) {
	t.Helper()
	f, ok := findFieldByID(fields, "expires")
	if !ok {
		t.Fatalf("expected top-level expires field, got none")
	}
	if f.Title != "Expires" {
		t.Fatalf("expires Title = %q, want %q", f.Title, "Expires")
	}
	if f.SectionID != nil {
		t.Fatalf("expires SectionID = %q, want nil (top-level)", *f.SectionID)
	}
	if f.FieldType != sdk.ItemFieldTypeDate {
		t.Fatalf("expires FieldType = %q, want %q", f.FieldType, sdk.ItemFieldTypeDate)
	}
	if f.Value != want {
		t.Fatalf("expires Value = %q, want %q", f.Value, want)
	}
}

func assertNoExpiresField(t *testing.T, fields []sdk.ItemField) {
	t.Helper()
	if f, ok := findFieldByID(fields, "expires"); ok {
		t.Fatalf("unexpected expires field: %+v", f)
	}
}

func TestExpiryDateFieldMapping(t *testing.T) {
	// formatDate converts non-UTC timezones to UTC and rejects zero/out-of-range years.
	cet := time.FixedZone("CET", 3600)
	nearMidnightUTC := time.Date(2027, 1, 1, 0, 30, 0, 0, cet) // 2026-12-31 23:30:00 UTC
	if got := formatDate(nearMidnightUTC); got != "2026-12-31" {
		t.Fatalf("formatDate(non-UTC) = %q, want 2026-12-31", got)
	}
	if got := formatDate(time.Time{}); got != "" {
		t.Fatalf("formatDate(zero) = %q, want empty", got)
	}
	if got := formatDate(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); got != "" {
		t.Fatalf("formatDate(year 10000) = %q, want empty", got)
	}

	exp1 := time.Date(2028, 5, 14, 15, 30, 45, 0, time.UTC)
	exp2 := time.Date(2029, 8, 20, 9, 15, 0, 0, time.UTC)

	// X.509 CA: non-zero NotAfter adds top-level Date field and preserves exact timestamp.
	caParams := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:      "root-ca",
		Role:      "root",
		Serial:    "0001",
		NotAfter:  exp1,
		CreatedAt: exp1,
	})
	assertTopDateExpires(t, caParams.Fields, "2028-05-14")
	gotCA := itemToX509CA("PKI", sdk.Item{ID: "ca1", VaultID: "v1", Title: caParams.Title, Fields: caParams.Fields, Tags: caParams.Tags}, false)
	if !gotCA.NotAfter.Equal(exp1) {
		t.Fatalf("X509CA NotAfter = %v, want %v", gotCA.NotAfter, exp1)
	}
	caZeroParams := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:   "zero-ca",
		Role:   "root",
		Serial: "0002",
	})
	assertNoExpiresField(t, caZeroParams.Fields)

	// X.509 Cert create + destination replace (update, backfill legacy, delete on zero).
	certParams := x509CertToCreateParams("v2", &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "aaaa",
		Status:     store.StatusActive,
		NotAfter:   exp1,
		CertPEM:    []byte("CERT-1"),
		CreatedAt:  exp1,
	})
	assertTopDateExpires(t, certParams.Fields, "2028-05-14")
	certZeroParams := x509CertToCreateParams("v2", &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "aaab",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT-Z"),
	})
	assertNoExpiresField(t, certZeroParams.Fields)

	destItem := sdk.Item{ID: "d1", VaultID: "v2", Title: certParams.Title, Fields: certParams.Fields, Tags: certParams.Tags}
	applyDestX509CertReplace(&destItem, &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "bbbb",
		Status:     store.StatusActive,
		NotAfter:   exp2,
		CertPEM:    []byte("CERT-2"),
		CreatedAt:  exp2,
	})
	assertTopDateExpires(t, destItem.Fields, "2029-08-20")
	applyDestX509CertReplace(&destItem, &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "cccc",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT-3"),
	})
	assertNoExpiresField(t, destItem.Fields)

	legacyCertItem := sdk.Item{ID: "d-legacy", VaultID: "v2", Title: certZeroParams.Title, Fields: certZeroParams.Fields, Tags: certZeroParams.Tags}
	applyDestX509CertReplace(&legacyCertItem, &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		Serial:     "dddd",
		Status:     store.StatusActive,
		NotAfter:   exp1,
		CertPEM:    []byte("CERT-4"),
	})
	assertTopDateExpires(t, legacyCertItem.Fields, "2028-05-14")

	// X.509 CRL create + update (and backfill legacy CRL without expires).
	crlParams := crlToCreateParams("v2", &store.CRLRecord{
		CAName:       "inter",
		CRLNumber:    1,
		ThisUpdate:   exp1,
		NextUpdate:   exp1,
		RevokedCount: 0,
		CRLPEM:       []byte("CRL-1"),
	})
	assertTopDateExpires(t, crlParams.Fields, "2028-05-14")
	crlZeroParams := crlToCreateParams("v2", &store.CRLRecord{
		CAName:    "inter",
		CRLNumber: 1,
		CRLPEM:    []byte("CRL-Z"),
	})
	assertNoExpiresField(t, crlZeroParams.Fields)

	crlItem := sdk.Item{ID: "crl1", VaultID: "v2", Title: crlParams.Title, Fields: crlParams.Fields, Tags: crlParams.Tags}
	applyCRLUpdate(&crlItem, &store.CRLRecord{
		CAName:       "inter",
		CRLNumber:    2,
		ThisUpdate:   exp1,
		NextUpdate:   exp2,
		RevokedCount: 1,
	})
	assertTopDateExpires(t, crlItem.Fields, "2029-08-20")

	legacyCRLItem := sdk.Item{ID: "crl-legacy", VaultID: "v2", Title: crlZeroParams.Title, Fields: crlZeroParams.Fields, Tags: crlZeroParams.Tags}
	applyCRLUpdate(&legacyCRLItem, &store.CRLRecord{
		CAName:       "inter",
		CRLNumber:    3,
		ThisUpdate:   exp1,
		NextUpdate:   exp1,
		RevokedCount: 0,
	})
	assertTopDateExpires(t, legacyCRLItem.Fields, "2028-05-14")

	// SSH Cert (SecureNote & native SSH Key item) + destination replace.
	sshParams, err := sshCertToCreateParams("v3", &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "101",
		Status:         store.StatusActive,
		ValidBefore:    exp1,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com AAAA",
		CreatedAt:      exp1,
	})
	if err != nil {
		t.Fatalf("sshCertToCreateParams: %v", err)
	}
	assertTopDateExpires(t, sshParams.Fields, "2028-05-14")

	sshZeroParams, err := sshCertToCreateParams("v3", &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "102",
		Status:         store.StatusActive,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com AAAA",
	})
	if err != nil {
		t.Fatalf("sshCertToCreateParams(zero): %v", err)
	}
	assertNoExpiresField(t, sshZeroParams.Fields)

	gen, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "alice@corp")
	if err != nil {
		t.Fatal(err)
	}
	sshNativeParams, err := sshCertToCreateParams("v3", &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "103",
		Status:         store.StatusActive,
		ValidBefore:    exp1,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com AAAA",
		PrivateKeyPEM:  gen.PrivateKeyPEM,
		NativeSSHItem:  true,
		CreatedAt:      exp1,
	})
	if err != nil {
		t.Fatalf("sshCertToCreateParams(native): %v", err)
	}
	assertTopDateExpires(t, sshNativeParams.Fields, "2028-05-14")

	sshDestItem := sdk.Item{ID: "sd1", VaultID: "v3", Category: sshParams.Category, Title: sshParams.Title, Fields: sshParams.Fields, Tags: sshParams.Tags}
	if err := applyDestSSHCertReplace(&sshDestItem, &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "104",
		Status:         store.StatusActive,
		ValidBefore:    exp2,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com BBBB",
	}); err != nil {
		t.Fatalf("applyDestSSHCertReplace: %v", err)
	}
	assertTopDateExpires(t, sshDestItem.Fields, "2029-08-20")

	if err := applyDestSSHCertReplace(&sshDestItem, &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "105",
		Status:         store.StatusActive,
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com CCCC",
	}); err != nil {
		t.Fatalf("applyDestSSHCertReplace(zero): %v", err)
	}
	assertNoExpiresField(t, sshDestItem.Fields)

	// SSH CA and SSH KRL have no expiration timestamp and must not get an expires field.
	sshCAParams := sshCAToCreateParams("v3", &store.SSHCARecord{
		Name:      "eng-user",
		Role:      "user",
		PublicKey: "ssh-ed25519 AAAA",
	})
	assertNoExpiresField(t, sshCAParams.Fields)

	krlParams := krlToCreateParams("v3", &store.KRLRecord{
		CAName:      "eng-user",
		Version:     1,
		GeneratedAt: exp1,
		KRLBytes:    []byte("KRL"),
	})
	assertNoExpiresField(t, krlParams.Fields)
}

func assertMetaRefField(t *testing.T, fields []sdk.ItemField, id, title, wantVal string) {
	t.Helper()
	f, ok := findFieldByID(fields, id)
	if !ok {
		t.Fatalf("expected metadata Reference field %q, got none", id)
	}
	if f.Title != title {
		t.Fatalf("%s Title = %q, want %q", id, f.Title, title)
	}
	if f.SectionID == nil || *f.SectionID != sectionMetadata {
		t.Fatalf("%s SectionID = %v, want %q", id, f.SectionID, sectionMetadata)
	}
	if f.FieldType != sdk.ItemFieldTypeReference {
		t.Fatalf("%s FieldType = %q, want %q", id, f.FieldType, sdk.ItemFieldTypeReference)
	}
	if f.Value != wantVal {
		t.Fatalf("%s Value = %q, want %q", id, f.Value, wantVal)
	}
}

func assertNoField(t *testing.T, fields []sdk.ItemField, id string) {
	t.Helper()
	if f, ok := findFieldByID(fields, id); ok {
		t.Fatalf("unexpected field %q: %+v", id, f)
	}
}

func TestReferenceURLAndSSHHostFieldMapping(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Reference fields: emitted iff same vault & non-empty item ID; skipped cross-vault.
	interSame := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:          "inter",
		Role:          "intermediate",
		IssuerName:    "root",
		IssuerItemID:  "root-item-1",
		IssuerVaultID: "v1",
		Serial:        "0002",
	})
	assertMetaRefField(t, interSame.Fields, "issuer_ca_ref", "Issuer CA Item", "root-item-1")
	gotInter := itemToX509CA("PKI", sdk.Item{ID: "i-inter", VaultID: "v1", Title: interSame.Title, Fields: interSame.Fields, Tags: interSame.Tags}, false)
	if gotInter.IssuerItemID != "root-item-1" || gotInter.IssuerVaultID != "v1" {
		t.Fatalf("X509CA IssuerItemID round-trip = (%q, %q), want (root-item-1, v1)", gotInter.IssuerItemID, gotInter.IssuerVaultID)
	}

	interCross := x509CAToCreateParams("v2", &store.X509CARecord{
		Name:          "inter-cross",
		Role:          "intermediate",
		IssuerName:    "root",
		IssuerItemID:  "root-item-1",
		IssuerVaultID: "v1",
		Serial:        "0003",
	})
	assertNoField(t, interCross.Fields, "issuer_ca_ref")

	// X.509 Cert: same-vault Reference present; cross-vault dest replace deletes any old ref.
	certSame := x509CertToCreateParams("v2", &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		CAItemID:   "ca-item-1",
		CAVaultID:  "v2",
		Serial:     "aaaa",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT"),
	})
	assertMetaRefField(t, certSame.Fields, "ca_item_ref", "Issuer CA Item", "ca-item-1")
	gotCert := itemToX509Cert("PKI", sdk.Item{ID: "c1", VaultID: "v2", Title: certSame.Title, Fields: certSame.Fields, Tags: certSame.Tags}, false)
	if gotCert.CAItemID != "ca-item-1" || gotCert.CAVaultID != "v2" {
		t.Fatalf("X509Cert CAItemID round-trip = (%q, %q), want (ca-item-1, v2)", gotCert.CAItemID, gotCert.CAVaultID)
	}

	certCross := x509CertToCreateParams("v-dest", &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		CAItemID:   "ca-item-1",
		CAVaultID:  "v2",
		Serial:     "aaab",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT"),
	})
	assertNoField(t, certCross.Fields, "ca_item_ref")

	destCertItem := sdk.Item{ID: "dc1", VaultID: "v2", Title: certSame.Title, Fields: certSame.Fields, Tags: certSame.Tags}
	applyDestX509CertReplace(&destCertItem, &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		CAItemID:   "ca-item-2",
		CAVaultID:  "v2",
		Serial:     "bbbb",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT-2"),
	})
	assertMetaRefField(t, destCertItem.Fields, "ca_item_ref", "Issuer CA Item", "ca-item-2")
	destCertCross := sdk.Item{ID: "dc2", VaultID: "v-dest", Title: certSame.Title, Fields: certSame.Fields, Tags: certSame.Tags}
	applyDestX509CertReplace(&destCertCross, &store.X509CertRecord{
		CommonName: "api.internal",
		CAName:     "inter",
		CAItemID:   "ca-item-2",
		CAVaultID:  "v2",
		Serial:     "cccc",
		Status:     store.StatusActive,
		CertPEM:    []byte("CERT-3"),
	})
	assertNoField(t, destCertCross.Fields, "ca_item_ref")

	// CRL & KRL: same-vault Reference on create and update.
	crlParams := crlToCreateParams("v2", &store.CRLRecord{
		CAName:    "inter",
		CAItemID:  "ca-item-1",
		CAVaultID: "v2",
		CRLNumber: 1,
		CRLPEM:    []byte("CRL"),
	})
	assertMetaRefField(t, crlParams.Fields, "ca_item_ref", "CA Item", "ca-item-1")
	crlItem := sdk.Item{ID: "crl1", VaultID: "v2", Title: crlParams.Title, Fields: crlParams.Fields, Tags: crlParams.Tags}
	applyCRLUpdate(&crlItem, &store.CRLRecord{CAName: "inter", CAItemID: "ca-item-2", CAVaultID: "v2", CRLNumber: 2})
	assertMetaRefField(t, crlItem.Fields, "ca_item_ref", "CA Item", "ca-item-2")
	if got := itemToCRL("PKI", crlItem, []byte("CRL")); got.CAItemID != "ca-item-2" || got.CAVaultID != "v2" {
		t.Fatalf("CRL CAItemID round-trip = (%q, %q)", got.CAItemID, got.CAVaultID)
	}

	krlParams := krlToCreateParams("v3", &store.KRLRecord{
		CAName:      "eng-user",
		CAItemID:    "ssh-ca-1",
		CAVaultID:   "v3",
		Version:     1,
		GeneratedAt: now,
		KRLBytes:    []byte("KRL"),
	})
	assertMetaRefField(t, krlParams.Fields, "ca_item_ref", "CA Item", "ssh-ca-1")
	krlItem := sdk.Item{ID: "krl1", VaultID: "v3", Title: krlParams.Title, Fields: krlParams.Fields, Tags: krlParams.Tags}
	applyKRLUpdate(&krlItem, &store.KRLRecord{CAName: "eng-user", CAItemID: "ssh-ca-2", CAVaultID: "v3", Version: 2, GeneratedAt: now})
	assertMetaRefField(t, krlItem.Fields, "ca_item_ref", "CA Item", "ssh-ca-2")
	if got := itemToKRL("SSH", krlItem, []byte("KRL")); got.CAItemID != "ssh-ca-2" || got.CAVaultID != "v3" {
		t.Fatalf("KRL CAItemID round-trip = (%q, %q)", got.CAItemID, got.CAVaultID)
	}

	// 2. X.509 CA URL fields: 0 URLs (omitted), 1 URL, multiple URLs, comma URLs, legacy Text CSV.
	caZeroURLs := x509CAToCreateParams("v1", &store.X509CARecord{Name: "u0", Role: "root", Serial: "1"})
	assertNoField(t, caZeroURLs.Fields, "crl_distribution_points")
	assertNoField(t, caZeroURLs.Fields, "ocsp_servers")

	commaURL := "http://ca.internal/crl?a=1,2"
	caSingleURL := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:                  "u1",
		Role:                  "root",
		Serial:                "2",
		CRLDistributionPoints: []string{commaURL},
		OCSPServers:           []string{"http://ocsp.internal"},
	})
	crlF, ok := findFieldByID(caSingleURL.Fields, "crl_distribution_points")
	if !ok || crlF.FieldType != sdk.ItemFieldTypeURL || crlF.Title != "CRL URL" || crlF.Value != commaURL {
		t.Fatalf("single CRL URL field mismatch: ok=%v field=%+v", ok, crlF)
	}
	ocspF, ok := findFieldByID(caSingleURL.Fields, "ocsp_servers")
	if !ok || ocspF.FieldType != sdk.ItemFieldTypeURL || ocspF.Title != "OCSP URL" || ocspF.Value != "http://ocsp.internal" {
		t.Fatalf("single OCSP URL field mismatch: ok=%v field=%+v", ok, ocspF)
	}
	gotSingle := itemToX509CA("PKI", sdk.Item{ID: "u1", VaultID: "v1", Title: caSingleURL.Title, Fields: caSingleURL.Fields}, false)
	if len(gotSingle.CRLDistributionPoints) != 1 || gotSingle.CRLDistributionPoints[0] != commaURL || len(gotSingle.OCSPServers) != 1 || gotSingle.OCSPServers[0] != "http://ocsp.internal" {
		t.Fatalf("single URL round-trip mismatch: crl=%#v ocsp=%#v", gotSingle.CRLDistributionPoints, gotSingle.OCSPServers)
	}

	caMultiURL := x509CAToCreateParams("v1", &store.X509CARecord{
		Name:                  "u2",
		Role:                  "root",
		Serial:                "3",
		CRLDistributionPoints: []string{"http://crl1.internal/a.crl", "http://crl2.internal/b.crl"},
		OCSPServers:           []string{"http://ocsp1.internal", "http://ocsp2.internal"},
	})
	crl1, ok1 := findFieldByID(caMultiURL.Fields, "crl_url_1")
	crl2, ok2 := findFieldByID(caMultiURL.Fields, "crl_url_2")
	if !ok1 || !ok2 || crl1.FieldType != sdk.ItemFieldTypeURL || crl1.Title != "CRL URL 1" || crl2.Title != "CRL URL 2" {
		t.Fatalf("multi CRL URL fields mismatch: %+v %+v", crl1, crl2)
	}
	gotMulti := itemToX509CA("PKI", sdk.Item{ID: "u2", VaultID: "v1", Title: caMultiURL.Title, Fields: caMultiURL.Fields}, false)
	if len(gotMulti.CRLDistributionPoints) != 2 || gotMulti.CRLDistributionPoints[0] != "http://crl1.internal/a.crl" || gotMulti.CRLDistributionPoints[1] != "http://crl2.internal/b.crl" {
		t.Fatalf("multi CRL URL round-trip mismatch: %#v", gotMulti.CRLDistributionPoints)
	}
	if len(gotMulti.OCSPServers) != 2 || gotMulti.OCSPServers[0] != "http://ocsp1.internal" || gotMulti.OCSPServers[1] != "http://ocsp2.internal" {
		t.Fatalf("multi OCSP URL round-trip mismatch: %#v", gotMulti.OCSPServers)
	}

	// Legacy Text CSV CRL/OCSP fields still decode properly.
	legacyCA := itemToX509CA("PKI", sdk.Item{
		ID:      "u-legacy",
		VaultID: "v1",
		Fields: []sdk.ItemField{
			metaTextField("crl_distribution_points", "CRL URLs", "http://a.internal/crl, http://b.internal/crl"),
			metaTextField("ocsp_servers", "OCSP URLs", "http://ocsp.internal"),
		},
	}, false)
	if len(legacyCA.CRLDistributionPoints) != 2 || legacyCA.CRLDistributionPoints[1] != "http://b.internal/crl" || len(legacyCA.OCSPServers) != 1 {
		t.Fatalf("legacy Text CSV URL decode mismatch: crl=%#v ocsp=%#v", legacyCA.CRLDistributionPoints, legacyCA.OCSPServers)
	}

	// 3. SSH Cert / SSHKey host bookmarks + same-vault Reference.
	gen, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "alice@corp")
	if err != nil {
		t.Fatal(err)
	}
	rawHosts := []string{
		"ssh:alice@prod.internal",
		"SSH://ALICE@PROD.INTERNAL", // duplicate case-insensitively
		"deploy@staging.internal:2222",
		"sftp:files@nas.internal",
		"ssh://", // invalid empty host ignored
	}
	sshNative, err := sshCertToCreateParams("v3", &store.SSHCertRecord{
		CAName:         "eng-user",
		CAItemID:       "ssh-ca-1",
		CAVaultID:      "v3",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "501",
		Status:         store.StatusActive,
		ValidBefore:    now.Add(8 * time.Hour),
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com AAAA",
		PrivateKeyPEM:  gen.PrivateKeyPEM,
		NativeSSHItem:  true,
		Hosts:          rawHosts,
		CreatedAt:      now,
	})
	if err != nil {
		t.Fatalf("sshCertToCreateParams(native hosts): %v", err)
	}
	if len(sshNative.Websites) != 0 {
		t.Fatalf("Websites must remain empty on ItemCategorySSHKey, got %+v", sshNative.Websites)
	}
	assertMetaRefField(t, sshNative.Fields, "ca_item_ref", "Issuer CA Item", "ssh-ca-1")
	h1, okH1 := findFieldByID(sshNative.Fields, "ssh_host_1")
	h2, okH2 := findFieldByID(sshNative.Fields, "ssh_host_2")
	h3, okH3 := findFieldByID(sshNative.Fields, "ssh_host_3")
	if !okH1 || !okH2 || !okH3 {
		t.Fatalf("expected 3 normalized SSH host fields, got h1=%v h2=%v h3=%v", okH1, okH2, okH3)
	}
	assertNoField(t, sshNative.Fields, "ssh_host_4")
	if h1.SectionID != nil || h1.FieldType != sdk.ItemFieldTypeURL || h1.Title != "SSH Host 1" || h1.Value != "ssh://alice@prod.internal" {
		t.Fatalf("ssh_host_1 mismatch: %+v", h1)
	}
	if h2.Value != "ssh://deploy@staging.internal:2222" || h3.Value != "sftp://files@nas.internal" {
		t.Fatalf("ssh_host_2/3 mismatch: h2=%+v h3=%+v", h2, h3)
	}

	gotSSH := itemToSSHCert("SSH", sdk.Item{
		ID:       "sc1",
		VaultID:  "v3",
		Category: sshNative.Category,
		Title:    sshNative.Title,
		Fields:   sshNative.Fields,
		Tags:     sshNative.Tags,
	}, false)
	if gotSSH.CAItemID != "ssh-ca-1" || gotSSH.CAVaultID != "v3" {
		t.Fatalf("SSHCert CAItemID round-trip = (%q, %q)", gotSSH.CAItemID, gotSSH.CAVaultID)
	}
	if len(gotSSH.Hosts) != 3 || gotSSH.Hosts[0] != "ssh://alice@prod.internal" || gotSSH.Hosts[1] != "ssh://deploy@staging.internal:2222" || gotSSH.Hosts[2] != "sftp://files@nas.internal" {
		t.Fatalf("SSHCert Hosts round-trip mismatch: %#v", gotSSH.Hosts)
	}

	// Single host uses singular "SSH Host" title, and dest replace updates / clears hosts + cross-vault ref.
	sshDestItem := sdk.Item{ID: "sd-hosts", VaultID: "v-app", Category: sshNative.Category, Title: sshNative.Title, Fields: sshNative.Fields, Tags: sshNative.Tags}
	if err := applyDestSSHCertReplace(&sshDestItem, &store.SSHCertRecord{
		CAName:         "eng-user",
		CAItemID:       "ssh-ca-1",
		CAVaultID:      "v3",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "502",
		Status:         store.StatusActive,
		ValidBefore:    now.Add(8 * time.Hour),
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com BBBB",
		Hosts:          []string{"bastion.internal"},
	}); err != nil {
		t.Fatalf("applyDestSSHCertReplace(1 host): %v", err)
	}
	assertNoField(t, sshDestItem.Fields, "ca_item_ref")
	assertNoField(t, sshDestItem.Fields, "ssh_host_2")
	singleH, okSH := findFieldByID(sshDestItem.Fields, "ssh_host_1")
	if !okSH || singleH.Title != "SSH Host" || singleH.Value != "ssh://bastion.internal" {
		t.Fatalf("single SSH host after dest replace mismatch: ok=%v field=%+v", okSH, singleH)
	}

	if err := applyDestSSHCertReplace(&sshDestItem, &store.SSHCertRecord{
		CAName:         "eng-user",
		Role:           "user",
		KeyID:          "alice@corp",
		Serial:         "503",
		Status:         store.StatusActive,
		ValidBefore:    now.Add(8 * time.Hour),
		CertAuthorized: "ssh-ed25519-cert-v01@openssh.com CCCC",
	}); err != nil {
		t.Fatalf("applyDestSSHCertReplace(0 hosts): %v", err)
	}
	assertNoField(t, sshDestItem.Fields, "ssh_host_1")
}
