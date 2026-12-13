package onepassword

import (
	"slices"
	"testing"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
)

func TestMigrateItem(t *testing.T) {
	exp := time.Date(2028, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. Legacy X.509 Root CA with CSV CRL URL, empty OCSP placeholder, no Expires Date,
	// plus user custom field, files, notes, and tags that must remain intact.
	rootItem := sdk.Item{
		ID:      "root-id-1",
		VaultID: "v-root",
		Title:   "CA: home-root",
		Notes:   "original-notes",
		Tags:    []string{tagRoot, tagTypeX509Root, caTag("home-root")},
		Sections: []sdk.ItemSection{
			{ID: sectionMetadata, Title: "Metadata"},
			{ID: sectionArtifacts, Title: "Artifacts"},
		},
		Files: []sdk.ItemFile{
			{FieldID: fileIDCACertPEM, SectionID: sectionArtifacts, Attributes: sdk.FileAttributes{ID: "f1", Name: "ca.crt.pem", Size: 10}},
		},
		Fields: []sdk.ItemField{
			topConcealedField("private_key", "private_key", "ROOT-PRIV-KEY"),
			topTextField("certificate", "certificate", "ROOT-CERT-PEM"),
			topTextField("chain", "chain", "ROOT-CHAIN-PEM"),
			metaTextField("ca_name", "CA Name", "home-root"),
			metaTextField("role", "Role", "root"),
			metaTextField("not_after", "Not After", exp.Format(time.RFC3339)),
			metaTextField("crl_distribution_points", "CRL URLs", "http://crl1.internal/root.crl, http://crl2.internal/root.crl"),
			metaTextField("ocsp_servers", "OCSP URLs", ""),
			topTextField("user_custom", "User Note", "keep-me"),
		},
	}

	x509CAs := map[string]string{
		"home-root":  "root-id-1",
		"home-inter": "inter-id-1",
	}
	sshCAs := map[string]string{
		"eng-user": "ssh-ca-1",
	}

	kind, changes := migrateItem(&rootItem, x509CAs, sshCAs)
	if kind != "x509-ca" || len(changes) != 3 {
		t.Fatalf("rootItem migrate = (%q, %v), want x509-ca with 3 changes", kind, changes)
	}
	assertTopDateExpires(t, rootItem.Fields, "2028-06-15")
	assertNoField(t, rootItem.Fields, "ocsp_servers")
	crl1, ok1 := findFieldByID(rootItem.Fields, "crl_url_1")
	crl2, ok2 := findFieldByID(rootItem.Fields, "crl_url_2")
	if !ok1 || !ok2 || crl1.FieldType != sdk.ItemFieldTypeURL || crl2.Value != "http://crl2.internal/root.crl" {
		t.Fatalf("expected converted CRL URL fields, got %+v %+v", crl1, crl2)
	}

	// Verify secrets, files, notes, tags, and custom user fields were not altered.
	fMap := fieldMap(rootItem.Fields)
	if fMap["private_key"] != "ROOT-PRIV-KEY" || fMap["certificate"] != "ROOT-CERT-PEM" || fMap["user_custom"] != "keep-me" {
		t.Fatalf("expected secrets and custom fields preserved, got %+v", fMap)
	}
	if rootItem.Notes != "original-notes" || len(rootItem.Files) != 1 || !slices.Equal(rootItem.Tags, []string{tagRoot, tagTypeX509Root, caTag("home-root")}) {
		t.Fatalf("expected notes/files/tags preserved")
	}

	// Idempotency: second run yields 0 changes.
	if _, again := migrateItem(&rootItem, x509CAs, sshCAs); len(again) != 0 {
		t.Fatalf("expected idempotent second pass on rootItem, got changes=%v", again)
	}

	// 2. Legacy Intermediate CA: same-vault gets issuer_ca_ref; cross-vault omits it.
	interSame := sdk.Item{
		ID:    "inter-id-1",
		Title: "CA: home-inter",
		Tags:  []string{tagRoot, tagTypeX509Inter, caTag("home-inter")},
		Fields: []sdk.ItemField{
			metaTextField("ca_name", "CA Name", "home-inter"),
			metaTextField("role", "Role", "intermediate"),
			metaTextField("issuer_name", "Issuer Name", "home-root"),
			metaTextField("not_after", "Not After", exp.Format(time.RFC3339)),
			metaTextField("ocsp_servers", "OCSP URLs", "http://ocsp.internal"),
		},
	}
	kind, changes = migrateItem(&interSame, x509CAs, sshCAs)
	if kind != "x509-ca" || len(changes) != 3 {
		t.Fatalf("interSame migrate = (%q, %v), want 3 changes", kind, changes)
	}
	assertMetaRefField(t, interSame.Fields, "issuer_ca_ref", "Issuer CA Item", "root-id-1")
	if _, again := migrateItem(&interSame, x509CAs, sshCAs); len(again) != 0 {
		t.Fatalf("expected idempotent second pass on interSame, got %v", again)
	}

	interCross := sdk.Item{
		ID:    "inter-cross-1",
		Title: "CA: cross-inter",
		Tags:  []string{tagRoot, tagTypeX509Inter, caTag("cross-inter")},
		Fields: []sdk.ItemField{
			metaTextField("ca_name", "CA Name", "cross-inter"),
			metaTextField("issuer_name", "Issuer Name", "external-root"),
			metaTextField("not_after", "Not After", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&interCross, x509CAs, sshCAs)
	if kind != "x509-ca" || len(changes) != 1 {
		t.Fatalf("interCross migrate = (%q, %v), want 1 change (expires only)", kind, changes)
	}
	assertNoField(t, interCross.Fields, "issuer_ca_ref")

	// 3. Legacy X.509 Cert: same-vault gets ca_item_ref + expires; dest vault gets expires only.
	certSame := sdk.Item{
		ID:    "cert-1",
		Title: "Cert: api.internal [aaaa]",
		Tags:  []string{tagRoot, tagTypeX509Cert, caTag("home-inter")},
		Fields: []sdk.ItemField{
			topTextField("certificate", "certificate", "CERT"),
			metaTextField("ca_name", "Issuer CA", "home-inter"),
			metaTextField("not_after", "Not After", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&certSame, x509CAs, sshCAs)
	if kind != "x509-cert" || len(changes) != 2 {
		t.Fatalf("certSame migrate = (%q, %v), want 2 changes", kind, changes)
	}
	assertTopDateExpires(t, certSame.Fields, "2028-06-15")
	assertMetaRefField(t, certSame.Fields, "ca_item_ref", "Issuer CA Item", "inter-id-1")
	if _, again := migrateItem(&certSame, x509CAs, sshCAs); len(again) != 0 {
		t.Fatalf("expected idempotent second pass on certSame, got %v", again)
	}

	certDest := sdk.Item{
		ID:    "cert-dest-1",
		Title: "TLS: api.internal",
		Tags:  []string{tagRoot, tagTypeX509Cert, tagDest},
		Fields: []sdk.ItemField{
			topTextField("certificate", "certificate", "CERT"),
			metaTextField("ca_name", "Issuer CA", "home-inter"),
			metaTextField("not_after", "Not After", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&certDest, nil, nil)
	if kind != "x509-cert" || len(changes) != 1 {
		t.Fatalf("certDest migrate = (%q, %v), want 1 change", kind, changes)
	}
	assertTopDateExpires(t, certDest.Fields, "2028-06-15")
	assertNoField(t, certDest.Fields, "ca_item_ref")

	// 4. Legacy CRL
	crlItem := sdk.Item{
		ID:    "crl-1",
		Title: "CRL: home-inter",
		Tags:  []string{tagRoot, tagTypeX509CRL, caTag("home-inter")},
		Fields: []sdk.ItemField{
			metaTextField("ca_name", "CA Name", "home-inter"),
			metaTextField("next_update", "Next Update", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&crlItem, x509CAs, sshCAs)
	if kind != "x509-crl" || len(changes) != 2 {
		t.Fatalf("crlItem migrate = (%q, %v), want 2 changes", kind, changes)
	}
	assertTopDateExpires(t, crlItem.Fields, "2028-06-15")
	assertMetaRefField(t, crlItem.Fields, "ca_item_ref", "CA Item", "inter-id-1")
	if _, again := migrateItem(&crlItem, x509CAs, sshCAs); len(again) != 0 {
		t.Fatalf("expected idempotent second pass on crlItem, got %v", again)
	}

	// 5. Legacy SSH Cert (SecureNote and SSHKey) and SSH KRL
	sshCertNote := sdk.Item{
		ID:       "ssh-cert-1",
		Category: sdk.ItemCategorySecureNote,
		Title:    "SSH Cert: alice@corp [1234]",
		Tags:     []string{tagRoot, tagTypeSSHCert, caTag("eng-user")},
		Fields: []sdk.ItemField{
			topTextField("certificate", "certificate", "SSH-CERT"),
			metaTextField("ca_name", "CA Name", "eng-user"),
			metaTextField("valid_before", "Valid Before", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&sshCertNote, x509CAs, sshCAs)
	if kind != "ssh-cert" || len(changes) != 2 {
		t.Fatalf("sshCertNote migrate = (%q, %v), want 2 changes", kind, changes)
	}
	assertTopDateExpires(t, sshCertNote.Fields, "2028-06-15")
	assertMetaRefField(t, sshCertNote.Fields, "ca_item_ref", "Issuer CA Item", "ssh-ca-1")

	sshKeyItem := sdk.Item{
		ID:       "ssh-cert-2",
		Category: sdk.ItemCategorySSHKey,
		Title:    "SSH: alice@corp",
		Tags:     []string{tagRoot, tagTypeSSHCert, caTag("eng-user")},
		Fields: []sdk.ItemField{
			topTextField("certificate", "certificate", "SSH-CERT"),
			{ID: "private_key", Title: "private key", FieldType: sdk.ItemFieldTypeSSHKey, Value: "PKCS8"},
			metaTextField("ca_name", "CA Name", "eng-user"),
			metaTextField("valid_before", "Valid Before", exp.Format(time.RFC3339)),
		},
	}
	kind, changes = migrateItem(&sshKeyItem, x509CAs, sshCAs)
	if kind != "ssh-cert" || len(changes) != 2 {
		t.Fatalf("sshKeyItem migrate = (%q, %v), want 2 changes", kind, changes)
	}
	assertTopDateExpires(t, sshKeyItem.Fields, "2028-06-15")
	assertMetaRefField(t, sshKeyItem.Fields, "ca_item_ref", "Issuer CA Item", "ssh-ca-1")

	krlItem := sdk.Item{
		ID:    "krl-1",
		Title: "SSH KRL: eng-user",
		Tags:  []string{tagRoot, tagTypeSSHKRL, caTag("eng-user")},
		Fields: []sdk.ItemField{
			metaTextField("ca_name", "CA Name", "eng-user"),
		},
	}
	kind, changes = migrateItem(&krlItem, x509CAs, sshCAs)
	if kind != "ssh-krl" || len(changes) != 1 {
		t.Fatalf("krlItem migrate = (%q, %v), want 1 change", kind, changes)
	}
	assertMetaRefField(t, krlItem.Fields, "ca_item_ref", "CA Item", "ssh-ca-1")

	// 6. SSH CA yields no changes.
	sshCAItem := sdk.Item{
		ID:    "ssh-ca-1",
		Title: "SSH CA: eng-user",
		Tags:  []string{tagRoot, tagTypeSSHUserCA, caTag("eng-user")},
		Fields: []sdk.ItemField{
			metaTextField("ca_name", "CA Name", "eng-user"),
		},
	}
	kind, changes = migrateItem(&sshCAItem, x509CAs, sshCAs)
	if kind != "ssh-ca" || len(changes) != 0 {
		t.Fatalf("sshCAItem migrate = (%q, %v), want ssh-ca with 0 changes", kind, changes)
	}

	// 7. Ambiguous CA names in the same vault must not emit a Reference link.
	ambiguous := indexVaultCAs([]sdk.Item{
		{ID: "ca-a", Tags: []string{tagRoot, tagTypeX509Root}, Fields: []sdk.ItemField{metaTextField("ca_name", "CA Name", "dup")}},
		{ID: "ca-b", Tags: []string{tagRoot, tagTypeX509Root}, Fields: []sdk.ItemField{metaTextField("ca_name", "CA Name", "dup")}},
	}, tagTypeX509Root, tagTypeX509Inter)
	if ambiguous["dup"] != "" {
		t.Fatalf("expected ambiguous CA index entry to be empty, got %q", ambiguous["dup"])
	}
}
