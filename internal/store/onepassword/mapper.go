package onepassword

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
)

const (
	tagRoot          = "opca"
	tagTypeX509Root  = "opca:root"
	tagTypeX509Inter = "opca:intermediate"
	tagTypeX509Cert  = "opca:cert"
	tagTypeX509CRL   = "opca:crl"
	tagTypeSSHUserCA = "opca:ssh-user-ca"
	tagTypeSSHHostCA = "opca:ssh-host-ca"
	tagTypeSSHCert   = "opca:ssh-cert"
	tagTypeSSHKRL    = "opca:ssh-krl"

	tagPrefixCA       = "opca:ca:"
	tagPrefixIssuer   = "opca:issuer:"
	tagPrefixSerial   = "opca:serial:"
	tagRevoked        = "opca:revoked"
	tagDest           = "opca:dest"
	tagPrefixDestX509 = "opca:dest:x509:"
	tagPrefixDestSSH  = "opca:dest:ssh:"

	sectionMetadata  = "metadata"
	sectionArtifacts = "artifacts"

	fileIDCertPEM      = "cert_pem"
	fileIDFullChainPEM = "fullchain_pem"
	fileIDPKCS12       = "cert_p12"
	fileIDCACertPEM    = "ca_cert_pem"
	fileIDCAChainPEM   = "ca_chain_pem"
	fileIDCRLPEM       = "crl_pem"
	fileIDSSHPub       = "ssh_pub"
	fileIDSSHCert      = "ssh_cert"
	fileIDSSHKRL       = "ssh_krl"
)

func metaSections() []sdk.ItemSection {
	return []sdk.ItemSection{
		{ID: sectionMetadata, Title: "Metadata"},
		{ID: sectionArtifacts, Title: "Artifacts"},
	}
}

func topTextField(id, title, val string) sdk.ItemField {
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		FieldType: sdk.ItemFieldTypeText,
		Value:     val,
	}
}

func topConcealedField(id, title, val string) sdk.ItemField {
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		FieldType: sdk.ItemFieldTypeConcealed,
		Value:     val,
	}
}

func topDateField(id, title, val string) sdk.ItemField {
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		FieldType: sdk.ItemFieldTypeDate,
		Value:     val,
	}
}

func topURLField(id, title, val string) sdk.ItemField {
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		FieldType: sdk.ItemFieldTypeURL,
		Value:     val,
	}
}

func metaTextField(id, title, val string) sdk.ItemField {
	sec := sectionMetadata
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		SectionID: &sec,
		FieldType: sdk.ItemFieldTypeText,
		Value:     val,
	}
}

func metaURLField(id, title, val string) sdk.ItemField {
	sec := sectionMetadata
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		SectionID: &sec,
		FieldType: sdk.ItemFieldTypeURL,
		Value:     val,
	}
}

func metaRefField(id, title, val string) sdk.ItemField {
	sec := sectionMetadata
	return sdk.ItemField{
		ID:        id,
		Title:     title,
		SectionID: &sec,
		FieldType: sdk.ItemFieldTypeReference,
		Value:     val,
	}
}

func fieldMap(fields []sdk.ItemField) map[string]string {
	m := make(map[string]string, len(fields))
	for _, f := range fields {
		if f.ID != "" {
			m[f.ID] = f.Value
		}
		if f.Title != "" && m[f.Title] == "" {
			m[f.Title] = f.Value
		}
	}
	return m
}

func setField(item *sdk.Item, id, title string, sectionID *string, fieldType sdk.ItemFieldType, val string) {
	for i := range item.Fields {
		if item.Fields[i].ID == id {
			item.Fields[i].Value = val
			item.Fields[i].FieldType = fieldType
			return
		}
	}
	item.Fields = append(item.Fields, sdk.ItemField{
		ID:        id,
		Title:     title,
		SectionID: sectionID,
		FieldType: fieldType,
		Value:     val,
	})
}

func deleteField(item *sdk.Item, id string) {
	item.Fields = slices.DeleteFunc(item.Fields, func(f sdk.ItemField) bool {
		return f.ID == id
	})
}

func setOrAppendMetaField(item *sdk.Item, id, title, val string) {
	sec := sectionMetadata
	setField(item, id, title, &sec, sdk.ItemFieldTypeText, val)
}

func setTopDateField(item *sdk.Item, id, title string, t time.Time) {
	if d := formatDate(t); d != "" {
		setField(item, id, title, nil, sdk.ItemFieldTypeDate, d)
	} else {
		deleteField(item, id)
	}
}

func sameVaultRef(targetVaultID, refVaultID, refItemID string) bool {
	tv := strings.TrimSpace(targetVaultID)
	rv := strings.TrimSpace(refVaultID)
	ri := strings.TrimSpace(refItemID)
	return tv != "" && rv != "" && ri != "" && tv == rv
}

func setMetaRefField(item *sdk.Item, id, title, targetVaultID, refVaultID, refItemID string) {
	if sameVaultRef(targetVaultID, refVaultID, refItemID) {
		sec := sectionMetadata
		setField(item, id, title, &sec, sdk.ItemFieldTypeReference, strings.TrimSpace(refItemID))
	} else {
		deleteField(item, id)
	}
}

func appendMetaURLFields(fields []sdk.ItemField, singleID, multiPrefix, titleBase string, urls []string) []sdk.ItemField {
	var clean []string
	for _, raw := range urls {
		if u := strings.TrimSpace(raw); u != "" {
			clean = append(clean, u)
		}
	}
	switch len(clean) {
	case 0:
		return fields
	case 1:
		return append(fields, metaURLField(singleID, titleBase, clean[0]))
	default:
		for i, u := range clean {
			fields = append(fields, metaURLField(
				fmt.Sprintf("%s_%d", multiPrefix, i+1),
				fmt.Sprintf("%s %d", titleBase, i+1),
				u,
			))
		}
		return fields
	}
}

func extractURLFields(fields []sdk.ItemField, singleID, multiPrefix string) []string {
	var out []string
	prefix := multiPrefix + "_"
	for _, f := range fields {
		switch {
		case f.ID == singleID:
			if f.FieldType == sdk.ItemFieldTypeURL {
				if u := strings.TrimSpace(f.Value); u != "" {
					out = append(out, u)
				}
			} else {
				out = append(out, splitCSV(f.Value)...)
			}
		case strings.HasPrefix(f.ID, prefix):
			if u := strings.TrimSpace(f.Value); u != "" {
				out = append(out, u)
			}
		}
	}
	return out
}

func appendSSHHostFields(fields []sdk.ItemField, hosts []string) []sdk.ItemField {
	clean := store.NormalizeSSHHosts(hosts)
	switch len(clean) {
	case 0:
		return fields
	case 1:
		return append(fields, topURLField("ssh_host_1", "SSH Host", clean[0]))
	default:
		for i, h := range clean {
			fields = append(fields, topURLField(
				fmt.Sprintf("ssh_host_%d", i+1),
				fmt.Sprintf("SSH Host %d", i+1),
				h,
			))
		}
		return fields
	}
}

func setSSHHostFields(item *sdk.Item, hosts []string) {
	item.Fields = slices.DeleteFunc(item.Fields, func(f sdk.ItemField) bool {
		return strings.HasPrefix(f.ID, "ssh_host_")
	})
	item.Fields = appendSSHHostFields(item.Fields, hosts)
}

func extractSSHHostFields(fields []sdk.ItemField) []string {
	var out []string
	for _, f := range fields {
		if strings.HasPrefix(f.ID, "ssh_host_") {
			if h := strings.TrimSpace(f.Value); h != "" {
				out = append(out, h)
			}
		}
	}
	return out
}

func syncRevokedTag(tags []string, status store.CertStatus) []string {
	if status == store.StatusRevoked {
		if !hasTag(tags, tagRevoked) {
			tags = append(tags, tagRevoked)
		}
		return tags
	}
	return slices.DeleteFunc(tags, func(t string) bool {
		return strings.EqualFold(t, tagRevoked)
	})
}

func destTag(prefix, key string) string {
	return prefix + strings.ToLower(strings.TrimSpace(key))
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

func caTag(name string) string {
	return tagPrefixCA + strings.ToLower(strings.TrimSpace(name))
}

func issuerTag(name string) string {
	return tagPrefixIssuer + strings.ToLower(strings.TrimSpace(name))
}

func serialTag(serial string) string {
	return tagPrefixSerial + strings.ToLower(strings.TrimSpace(serial))
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func formatDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	u := t.UTC()
	if u.Year() < 1 || u.Year() > 9999 {
		return ""
	}
	return u.Format("2006-01-02")
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	r := csv.NewReader(strings.NewReader(s))
	r.FieldsPerRecord = -1
	parts, err := r.Read()
	if err != nil {
		parts = strings.Split(s, ",")
	}
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func joinCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(items)
	w.Flush()
	return strings.TrimSuffix(buf.String(), "\n")
}

func x509CAToCreateParams(vaultID string, rec *store.X509CARecord) sdk.ItemCreateParams {
	title := rec.ItemTitle
	if title == "" {
		title = "CA: " + rec.Name
	}
	roleTag := tagTypeX509Root
	if strings.EqualFold(rec.Role, "intermediate") {
		roleTag = tagTypeX509Inter
	}
	tags := []string{tagRoot, roleTag, caTag(rec.Name), serialTag(rec.Serial)}
	if rec.IssuerName != "" {
		tags = append(tags, issuerTag(rec.IssuerName))
	}
	status := rec.Status
	if status == "" {
		status = store.StatusActive
	}
	tags = syncRevokedTag(tags, status)

	notes := fmt.Sprintf("opca X.509 %s CA\nName: %s\nCommon Name: %s\nSerial: %s\nExpires: %s",
		rec.Role, rec.Name, rec.CommonName, rec.Serial, formatTime(rec.NotAfter))

	fields := []sdk.ItemField{
		topConcealedField("private_key", "private_key", string(rec.PrivateKeyPEM)),
		topTextField("certificate", "certificate", string(rec.CertPEM)),
		topTextField("chain", "chain", string(rec.ChainPEM)),
	}
	if d := formatDate(rec.NotAfter); d != "" {
		fields = append(fields, topDateField("expires", "Expires", d))
	}
	fields = append(fields,
		metaTextField("ca_name", "CA Name", rec.Name),
		metaTextField("role", "Role", rec.Role),
		metaTextField("issuer_name", "Issuer Name", rec.IssuerName),
		metaTextField("issuer_vault", "Issuer Vault", rec.IssuerVault),
	)
	if sameVaultRef(vaultID, rec.IssuerVaultID, rec.IssuerItemID) {
		fields = append(fields, metaRefField("issuer_ca_ref", "Issuer CA Item", rec.IssuerItemID))
	}
	fields = append(fields,
		metaTextField("cn", "Common Name", rec.CommonName),
		metaTextField("serial", "Serial", rec.Serial),
		metaTextField("fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256),
		metaTextField("key_type", "Key Type", rec.KeyType),
		metaTextField("not_before", "Not Before", formatTime(rec.NotBefore)),
		metaTextField("not_after", "Not After", formatTime(rec.NotAfter)),
	)
	fields = appendMetaURLFields(fields, "crl_distribution_points", "crl_url", "CRL URL", rec.CRLDistributionPoints)
	fields = appendMetaURLFields(fields, "ocsp_servers", "ocsp_url", "OCSP URL", rec.OCSPServers)
	fields = append(fields,
		metaTextField("status", "Status", string(status)),
		metaTextField("revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt)),
		metaTextField("revocation_reason", "Revocation Reason", rec.RevocationReason),
		metaTextField("created_at", "Created At", formatTime(rec.CreatedAt)),
	)

	files := []sdk.FileCreateParams{
		{
			Name:      "ca.crt.pem",
			Content:   rec.CertPEM,
			SectionID: sectionArtifacts,
			FieldID:   fileIDCACertPEM,
		},
	}
	if len(rec.ChainPEM) > 0 {
		files = append(files, sdk.FileCreateParams{
			Name:      "chain.pem",
			Content:   rec.ChainPEM,
			SectionID: sectionArtifacts,
			FieldID:   fileIDCAChainPEM,
		})
	}

	return sdk.ItemCreateParams{
		Category: sdk.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields:   fields,
		Sections: metaSections(),
		Tags:     tags,
		Files:    files,
	}
}

func itemToX509CA(vaultName string, item sdk.Item, includeKey bool) *store.X509CARecord {
	f := fieldMap(item.Fields)
	status := store.CertStatus(f["status"])
	if status == "" {
		status = store.StatusActive
	}
	var revokedAt *time.Time
	if t := parseTime(f["revoked_at"]); !t.IsZero() {
		revokedAt = &t
	}
	rec := &store.X509CARecord{
		ItemID:                item.ID,
		VaultID:               item.VaultID,
		VaultName:             vaultName,
		ItemTitle:             item.Title,
		Name:                  f["ca_name"],
		Role:                  f["role"],
		IssuerName:            f["issuer_name"],
		IssuerVault:           f["issuer_vault"],
		IssuerItemID:          f["issuer_ca_ref"],
		CommonName:            f["cn"],
		Serial:                f["serial"],
		FingerprintSHA256:     f["fingerprint_sha256"],
		KeyType:               f["key_type"],
		NotBefore:             parseTime(f["not_before"]),
		NotAfter:              parseTime(f["not_after"]),
		CRLDistributionPoints: extractURLFields(item.Fields, "crl_distribution_points", "crl_url"),
		OCSPServers:           extractURLFields(item.Fields, "ocsp_servers", "ocsp_url"),
		CertPEM:               []byte(f["certificate"]),
		ChainPEM:              []byte(f["chain"]),
		Status:                status,
		RevokedAt:             revokedAt,
		RevocationReason:      f["revocation_reason"],
		CreatedAt:             parseTime(f["created_at"]),
	}
	if rec.IssuerItemID != "" {
		rec.IssuerVaultID = item.VaultID
	}
	if includeKey && f["private_key"] != "" {
		rec.PrivateKeyPEM = []byte(f["private_key"])
	}
	return rec
}

func applyX509CAUpdate(item *sdk.Item, rec *store.X509CARecord) {
	status := rec.Status
	if status == "" {
		status = store.StatusActive
	}
	setOrAppendMetaField(item, "status", "Status", string(status))
	setOrAppendMetaField(item, "revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt))
	setOrAppendMetaField(item, "revocation_reason", "Revocation Reason", rec.RevocationReason)
	item.Tags = syncRevokedTag(item.Tags, status)
}

func x509CertToCreateParams(vaultID string, rec *store.X509CertRecord) sdk.ItemCreateParams {
	title := rec.ItemTitle
	if title == "" {
		short := rec.Serial
		if len(short) > 8 {
			short = short[:8]
		}
		title = fmt.Sprintf("Cert: %s [%s]", rec.CommonName, short)
	}
	tags := []string{
		tagRoot,
		tagTypeX509Cert,
		caTag(rec.CAName),
		serialTag(rec.Serial),
	}
	if rec.Status == store.StatusRevoked {
		tags = append(tags, tagRevoked)
	}

	notes := fmt.Sprintf("opca X.509 Certificate\nCommon Name: %s\nSANs: %s\nProfile: %s\nIssuer CA: %s\nSerial: %s\nExpires: %s",
		rec.CommonName, joinCSV(rec.SANs), rec.Profile, rec.CAName, rec.Serial, formatTime(rec.NotAfter))

	fields := []sdk.ItemField{
		topTextField("certificate", "certificate", string(rec.CertPEM)),
		topTextField("fullchain", "fullchain", string(rec.FullChainPEM)),
	}
	if len(rec.PrivateKeyPEM) > 0 {
		fields = append(fields, topConcealedField("private_key", "private_key", string(rec.PrivateKeyPEM)))
	}
	if rec.PKCS12Passphrase != "" {
		fields = append(fields, topConcealedField("p12_passphrase", "p12_passphrase", rec.PKCS12Passphrase))
	}
	if d := formatDate(rec.NotAfter); d != "" {
		fields = append(fields, topDateField("expires", "Expires", d))
	}
	fields = append(fields,
		metaTextField("cn", "Common Name", rec.CommonName),
		metaTextField("sans", "SANs", joinCSV(rec.SANs)),
		metaTextField("profile", "Profile", rec.Profile),
		metaTextField("key_type", "Key Type", rec.KeyType),
		metaTextField("ca_name", "Issuer CA", rec.CAName),
		metaTextField("ca_vault", "Issuer Vault", rec.CAVault),
	)
	if sameVaultRef(vaultID, rec.CAVaultID, rec.CAItemID) {
		fields = append(fields, metaRefField("ca_item_ref", "Issuer CA Item", rec.CAItemID))
	}
	fields = append(fields,
		metaTextField("serial", "Serial", rec.Serial),
		metaTextField("fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256),
		metaTextField("not_before", "Not Before", formatTime(rec.NotBefore)),
		metaTextField("not_after", "Not After", formatTime(rec.NotAfter)),
		metaTextField("status", "Status", string(rec.Status)),
		metaTextField("revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt)),
		metaTextField("revocation_reason", "Revocation Reason", rec.RevocationReason),
		metaTextField("dest_vault", "Destination Vault", rec.DestVault),
		metaTextField("dest_item_id", "Destination Item ID", rec.DestItemID),
		metaTextField("dest_item_title", "Destination Item Title", rec.DestItemTitle),
		metaTextField("created_at", "Created At", formatTime(rec.CreatedAt)),
	)

	files := []sdk.FileCreateParams{
		{
			Name:      "cert.pem",
			Content:   rec.CertPEM,
			SectionID: sectionArtifacts,
			FieldID:   fileIDCertPEM,
		},
	}
	if len(rec.FullChainPEM) > 0 {
		files = append(files, sdk.FileCreateParams{
			Name:      "fullchain.pem",
			Content:   rec.FullChainPEM,
			SectionID: sectionArtifacts,
			FieldID:   fileIDFullChainPEM,
		})
	}
	if len(rec.PKCS12) > 0 {
		files = append(files, sdk.FileCreateParams{
			Name:      p12FileName(rec.CommonName),
			Content:   rec.PKCS12,
			SectionID: sectionArtifacts,
			FieldID:   fileIDPKCS12,
		})
	}

	return sdk.ItemCreateParams{
		Category: sdk.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields:   fields,
		Sections: metaSections(),
		Tags:     tags,
		Files:    files,
	}
}

func itemToX509Cert(vaultName string, item sdk.Item, includeKey bool) *store.X509CertRecord {
	f := fieldMap(item.Fields)
	status := store.CertStatus(f["status"])
	if status == "" {
		status = store.StatusActive
	}
	var revokedAt *time.Time
	if t := parseTime(f["revoked_at"]); !t.IsZero() {
		revokedAt = &t
	}
	rec := &store.X509CertRecord{
		ItemID:            item.ID,
		VaultID:           item.VaultID,
		VaultName:         vaultName,
		ItemTitle:         item.Title,
		CommonName:        f["cn"],
		SANs:              splitCSV(f["sans"]),
		Profile:           f["profile"],
		KeyType:           f["key_type"],
		CAName:            f["ca_name"],
		CAVault:           f["ca_vault"],
		CAItemID:          f["ca_item_ref"],
		Serial:            f["serial"],
		FingerprintSHA256: f["fingerprint_sha256"],
		NotBefore:         parseTime(f["not_before"]),
		NotAfter:          parseTime(f["not_after"]),
		Status:            status,
		RevokedAt:         revokedAt,
		RevocationReason:  f["revocation_reason"],
		DestVault:         f["dest_vault"],
		DestItemID:        f["dest_item_id"],
		DestItemTitle:     f["dest_item_title"],
		CertPEM:           []byte(f["certificate"]),
		FullChainPEM:      []byte(f["fullchain"]),
		CreatedAt:         parseTime(f["created_at"]),
	}
	if rec.CAItemID != "" {
		rec.CAVaultID = item.VaultID
	}
	if includeKey && f["private_key"] != "" {
		rec.PrivateKeyPEM = []byte(f["private_key"])
	}
	if includeKey && f["p12_passphrase"] != "" {
		rec.PKCS12Passphrase = f["p12_passphrase"]
	}
	return rec
}

func applyX509CertUpdate(item *sdk.Item, rec *store.X509CertRecord) {
	setOrAppendMetaField(item, "status", "Status", string(rec.Status))
	setOrAppendMetaField(item, "revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt))
	setOrAppendMetaField(item, "revocation_reason", "Revocation Reason", rec.RevocationReason)
	item.Tags = syncRevokedTag(item.Tags, rec.Status)
}

func applyDestX509CertReplace(item *sdk.Item, rec *store.X509CertRecord) {
	title := strings.TrimSpace(rec.ItemTitle)
	if title == "" {
		title = store.StableX509DestTitle(rec.CommonName)
	}
	item.Title = title
	item.Notes = fmt.Sprintf("opca X.509 Certificate\nCommon Name: %s\nSANs: %s\nProfile: %s\nIssuer CA: %s\nSerial: %s\nExpires: %s",
		rec.CommonName, joinCSV(rec.SANs), rec.Profile, rec.CAName, rec.Serial, formatTime(rec.NotAfter))

	setField(item, "certificate", "certificate", nil, sdk.ItemFieldTypeText, string(rec.CertPEM))
	setField(item, "fullchain", "fullchain", nil, sdk.ItemFieldTypeText, string(rec.FullChainPEM))
	if len(rec.PrivateKeyPEM) > 0 {
		setField(item, "private_key", "private_key", nil, sdk.ItemFieldTypeConcealed, string(rec.PrivateKeyPEM))
	} else {
		deleteField(item, "private_key")
	}
	if rec.PKCS12Passphrase != "" {
		setField(item, "p12_passphrase", "p12_passphrase", nil, sdk.ItemFieldTypeConcealed, rec.PKCS12Passphrase)
	} else {
		deleteField(item, "p12_passphrase")
	}
	setTopDateField(item, "expires", "Expires", rec.NotAfter)

	status := rec.Status
	if status == "" {
		status = store.StatusActive
	}
	setOrAppendMetaField(item, "cn", "Common Name", rec.CommonName)
	setOrAppendMetaField(item, "sans", "SANs", joinCSV(rec.SANs))
	setOrAppendMetaField(item, "profile", "Profile", rec.Profile)
	setOrAppendMetaField(item, "key_type", "Key Type", rec.KeyType)
	setOrAppendMetaField(item, "ca_name", "Issuer CA", rec.CAName)
	setOrAppendMetaField(item, "ca_vault", "Issuer Vault", rec.CAVault)
	setMetaRefField(item, "ca_item_ref", "Issuer CA Item", item.VaultID, rec.CAVaultID, rec.CAItemID)
	setOrAppendMetaField(item, "serial", "Serial", rec.Serial)
	setOrAppendMetaField(item, "fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256)
	setOrAppendMetaField(item, "not_before", "Not Before", formatTime(rec.NotBefore))
	setOrAppendMetaField(item, "not_after", "Not After", formatTime(rec.NotAfter))
	setOrAppendMetaField(item, "status", "Status", string(status))
	setOrAppendMetaField(item, "revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt))
	setOrAppendMetaField(item, "revocation_reason", "Revocation Reason", rec.RevocationReason)
	setOrAppendMetaField(item, "dest_vault", "Destination Vault", rec.DestVault)
	setOrAppendMetaField(item, "dest_item_id", "Destination Item ID", rec.DestItemID)
	setOrAppendMetaField(item, "dest_item_title", "Destination Item Title", rec.DestItemTitle)
	setOrAppendMetaField(item, "created_at", "Created At", formatTime(rec.CreatedAt))

	tags := []string{
		tagRoot,
		tagTypeX509Cert,
		caTag(rec.CAName),
		serialTag(rec.Serial),
		tagDest,
		destTag(tagPrefixDestX509, rec.CommonName),
	}
	item.Tags = syncRevokedTag(tags, status)
}

func crlToCreateParams(vaultID string, rec *store.CRLRecord) sdk.ItemCreateParams {
	title := rec.ItemTitle
	if title == "" {
		title = "CRL: " + rec.CAName
	}
	notes := fmt.Sprintf("opca X.509 CRL\nCA: %s\nCRL Number: %d\nRevoked Count: %d\nNext Update: %s",
		rec.CAName, rec.CRLNumber, rec.RevokedCount, formatTime(rec.NextUpdate))

	fields := make([]sdk.ItemField, 0, 7)
	if d := formatDate(rec.NextUpdate); d != "" {
		fields = append(fields, topDateField("expires", "Expires", d))
	}
	fields = append(fields,
		metaTextField("ca_name", "CA Name", rec.CAName),
	)
	if sameVaultRef(vaultID, rec.CAVaultID, rec.CAItemID) {
		fields = append(fields, metaRefField("ca_item_ref", "CA Item", rec.CAItemID))
	}
	fields = append(fields,
		metaTextField("crl_number", "CRL Number", strconv.FormatUint(rec.CRLNumber, 10)),
		metaTextField("this_update", "This Update", formatTime(rec.ThisUpdate)),
		metaTextField("next_update", "Next Update", formatTime(rec.NextUpdate)),
		metaTextField("revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount)),
		metaTextField("active_file_id", "Active File ID", fileIDCRLPEM),
	)

	return sdk.ItemCreateParams{
		Category: sdk.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields:   fields,
		Sections: metaSections(),
		Tags:     []string{tagRoot, tagTypeX509CRL, caTag(rec.CAName)},
		Files: []sdk.FileCreateParams{
			{
				Name:      "crl.pem",
				Content:   rec.CRLPEM,
				SectionID: sectionArtifacts,
				FieldID:   fileIDCRLPEM,
			},
		},
	}
}

func applyCRLUpdate(item *sdk.Item, rec *store.CRLRecord) {
	setTopDateField(item, "expires", "Expires", rec.NextUpdate)
	setMetaRefField(item, "ca_item_ref", "CA Item", item.VaultID, rec.CAVaultID, rec.CAItemID)
	setOrAppendMetaField(item, "crl_number", "CRL Number", strconv.FormatUint(rec.CRLNumber, 10))
	setOrAppendMetaField(item, "this_update", "This Update", formatTime(rec.ThisUpdate))
	setOrAppendMetaField(item, "next_update", "Next Update", formatTime(rec.NextUpdate))
	setOrAppendMetaField(item, "revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount))
	item.Notes = fmt.Sprintf("opca X.509 CRL\nCA: %s\nCRL Number: %d\nRevoked Count: %d\nNext Update: %s",
		rec.CAName, rec.CRLNumber, rec.RevokedCount, formatTime(rec.NextUpdate))
}

func itemToCRL(vaultName string, item sdk.Item, crlBytes []byte) *store.CRLRecord {
	f := fieldMap(item.Fields)
	num, _ := strconv.ParseUint(f["crl_number"], 10, 64)
	revCount, _ := strconv.Atoi(f["revoked_count"])
	rec := &store.CRLRecord{
		ItemID:       item.ID,
		VaultID:      item.VaultID,
		VaultName:    vaultName,
		ItemTitle:    item.Title,
		CAName:       f["ca_name"],
		CAItemID:     f["ca_item_ref"],
		CRLNumber:    num,
		ThisUpdate:   parseTime(f["this_update"]),
		NextUpdate:   parseTime(f["next_update"]),
		RevokedCount: revCount,
		CRLPEM:       crlBytes,
	}
	if rec.CAItemID != "" {
		rec.CAVaultID = item.VaultID
	}
	return rec
}

func sshCAToCreateParams(vaultID string, rec *store.SSHCARecord) sdk.ItemCreateParams {
	title := rec.ItemTitle
	if title == "" {
		title = "SSH CA: " + rec.Name
	}
	roleTag := tagTypeSSHUserCA
	if strings.EqualFold(rec.Role, "host") {
		roleTag = tagTypeSSHHostCA
	}
	notes := fmt.Sprintf("opca OpenSSH %s CA\nName: %s\nKey Type: %s\nFingerprint: %s",
		rec.Role, rec.Name, rec.KeyType, rec.FingerprintSHA256)

	return sdk.ItemCreateParams{
		Category: sdk.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields: []sdk.ItemField{
			topConcealedField("private_key", "private_key", string(rec.PrivateKeyPEM)),
			topTextField("public_key", "public_key", rec.PublicKey),
			metaTextField("ca_name", "CA Name", rec.Name),
			metaTextField("role", "Role", rec.Role),
			metaTextField("key_type", "Key Type", rec.KeyType),
			metaTextField("fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256),
			metaTextField("created_at", "Created At", formatTime(rec.CreatedAt)),
		},
		Sections: metaSections(),
		Tags:     []string{tagRoot, roleTag, caTag(rec.Name)},
		Files: []sdk.FileCreateParams{
			{
				Name:      "ca.pub",
				Content:   []byte(rec.PublicKey),
				SectionID: sectionArtifacts,
				FieldID:   fileIDSSHPub,
			},
		},
	}
}

func itemToSSHCA(vaultName string, item sdk.Item, includeKey bool) *store.SSHCARecord {
	f := fieldMap(item.Fields)
	rec := &store.SSHCARecord{
		ItemID:            item.ID,
		VaultID:           item.VaultID,
		VaultName:         vaultName,
		ItemTitle:         item.Title,
		Name:              f["ca_name"],
		Role:              f["role"],
		KeyType:           f["key_type"],
		FingerprintSHA256: f["fingerprint_sha256"],
		PublicKey:         f["public_key"],
		CreatedAt:         parseTime(f["created_at"]),
	}
	if includeKey && f["private_key"] != "" {
		rec.PrivateKeyPEM = []byte(f["private_key"])
	}
	return rec
}

func sshCertToCreateParams(vaultID string, rec *store.SSHCertRecord) (sdk.ItemCreateParams, error) {
	title := rec.ItemTitle
	if title == "" {
		short := rec.Serial
		if len(short) > 8 {
			short = short[:8]
		}
		title = fmt.Sprintf("SSH Cert: %s [%s]", rec.KeyID, short)
	}
	tags := []string{
		tagRoot,
		tagTypeSSHCert,
		caTag(rec.CAName),
		serialTag(rec.Serial),
	}
	if rec.Status == store.StatusRevoked {
		tags = append(tags, tagRevoked)
	}

	notes := fmt.Sprintf("opca OpenSSH %s Certificate\nKey ID: %s\nPrincipals: %s\nCA: %s\nSerial: %s\nValid Until: %s",
		rec.Role, rec.KeyID, joinCSV(rec.Principals), rec.CAName, rec.Serial, formatTime(rec.ValidBefore))

	category := sdk.ItemCategorySecureNote
	fields := []sdk.ItemField{
		topTextField("certificate", "certificate", rec.CertAuthorized),
	}
	if len(rec.PrivateKeyPEM) > 0 {
		if rec.NativeSSHItem {
			pkcs8PEM, err := sshca.ToPKCS8PrivateKeyPEM(rec.PrivateKeyPEM)
			if err != nil {
				return sdk.ItemCreateParams{}, fmt.Errorf("convert SSH private key to PKCS#8 for 1Password SSH Key item: %w", err)
			}
			category = sdk.ItemCategorySSHKey
			fields = append(fields, sdk.ItemField{
				ID:        "private_key",
				Title:     "private key",
				FieldType: sdk.ItemFieldTypeSSHKey,
				Value:     string(pkcs8PEM),
			})
			clear(pkcs8PEM)
		} else {
			fields = append(fields, topConcealedField("private_key", "private_key", string(rec.PrivateKeyPEM)))
		}
	}
	if d := formatDate(rec.ValidBefore); d != "" {
		fields = append(fields, topDateField("expires", "Expires", d))
	}
	fields = appendSSHHostFields(fields, rec.Hosts)
	fields = append(fields,
		metaTextField("ca_name", "CA Name", rec.CAName),
		metaTextField("ca_vault", "CA Vault", rec.CAVault),
	)
	if sameVaultRef(vaultID, rec.CAVaultID, rec.CAItemID) {
		fields = append(fields, metaRefField("ca_item_ref", "Issuer CA Item", rec.CAItemID))
	}
	fields = append(fields,
		metaTextField("role", "Role", rec.Role),
		metaTextField("key_type", "Key Type", rec.KeyType),
		metaTextField("key_id", "Key ID", rec.KeyID),
		metaTextField("principals", "Principals", joinCSV(rec.Principals)),
		metaTextField("serial", "Serial", rec.Serial),
		metaTextField("fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256),
		metaTextField("extensions", "Extensions", joinCSV(rec.Extensions)),
		metaTextField("force_command", "Force Command", rec.ForceCommand),
		metaTextField("source_address", "Source Address", joinCSV(rec.SourceAddress)),
		metaTextField("valid_after", "Valid After", formatTime(rec.ValidAfter)),
		metaTextField("valid_before", "Valid Before", formatTime(rec.ValidBefore)),
		metaTextField("status", "Status", string(rec.Status)),
		metaTextField("revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt)),
		metaTextField("revocation_reason", "Revocation Reason", rec.RevocationReason),
		metaTextField("dest_vault", "Destination Vault", rec.DestVault),
		metaTextField("dest_item_id", "Destination Item ID", rec.DestItemID),
		metaTextField("dest_item_title", "Destination Item Title", rec.DestItemTitle),
		metaTextField("created_at", "Created At", formatTime(rec.CreatedAt)),
	)

	return sdk.ItemCreateParams{
		Category: category,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields:   fields,
		Sections: metaSections(),
		Tags:     tags,
		Files: []sdk.FileCreateParams{
			{
				Name:      "cert.pub",
				Content:   []byte(rec.CertAuthorized),
				SectionID: sectionArtifacts,
				FieldID:   fileIDSSHCert,
			},
		},
	}, nil
}

func itemToSSHCert(vaultName string, item sdk.Item, includeKey bool) *store.SSHCertRecord {
	f := fieldMap(item.Fields)
	status := store.CertStatus(f["status"])
	if status == "" {
		status = store.StatusActive
	}
	var revokedAt *time.Time
	if t := parseTime(f["revoked_at"]); !t.IsZero() {
		revokedAt = &t
	}
	nativeSSH := item.Category == sdk.ItemCategorySSHKey
	rec := &store.SSHCertRecord{
		ItemID:            item.ID,
		VaultID:           item.VaultID,
		VaultName:         vaultName,
		ItemTitle:         item.Title,
		CAName:            f["ca_name"],
		CAVault:           f["ca_vault"],
		CAItemID:          f["ca_item_ref"],
		Role:              f["role"],
		KeyType:           f["key_type"],
		KeyID:             f["key_id"],
		Principals:        splitCSV(f["principals"]),
		Serial:            f["serial"],
		FingerprintSHA256: f["fingerprint_sha256"],
		Extensions:        splitCSV(f["extensions"]),
		ForceCommand:      f["force_command"],
		SourceAddress:     splitCSV(f["source_address"]),
		ValidAfter:        parseTime(f["valid_after"]),
		ValidBefore:       parseTime(f["valid_before"]),
		Status:            status,
		RevokedAt:         revokedAt,
		RevocationReason:  f["revocation_reason"],
		CertAuthorized:    f["certificate"],
		NativeSSHItem:     nativeSSH,
		Hosts:             extractSSHHostFields(item.Fields),
		DestVault:         f["dest_vault"],
		DestItemID:        f["dest_item_id"],
		DestItemTitle:     f["dest_item_title"],
		CreatedAt:         parseTime(f["created_at"]),
	}
	if rec.CAItemID != "" {
		rec.CAVaultID = item.VaultID
	}
	if includeKey && f["private_key"] != "" {
		if nativeSSH {
			if opensshPEM, err := sshca.ToOpenSSHPrivateKeyPEM([]byte(f["private_key"]), rec.KeyID); err == nil {
				rec.PrivateKeyPEM = opensshPEM
			} else {
				rec.PrivateKeyPEM = []byte(f["private_key"])
			}
		} else {
			rec.PrivateKeyPEM = []byte(f["private_key"])
		}
	}
	return rec
}

func applySSHCertUpdate(item *sdk.Item, rec *store.SSHCertRecord) {
	setOrAppendMetaField(item, "status", "Status", string(rec.Status))
	setOrAppendMetaField(item, "revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt))
	setOrAppendMetaField(item, "revocation_reason", "Revocation Reason", rec.RevocationReason)
	item.Tags = syncRevokedTag(item.Tags, rec.Status)
}

func applyDestSSHCertReplace(item *sdk.Item, rec *store.SSHCertRecord) error {
	title := strings.TrimSpace(rec.ItemTitle)
	if title == "" {
		title = store.StableSSHDestTitle(rec.KeyID)
	}
	item.Title = title
	item.Notes = fmt.Sprintf("opca OpenSSH %s Certificate\nKey ID: %s\nPrincipals: %s\nCA: %s\nSerial: %s\nValid Until: %s",
		rec.Role, rec.KeyID, joinCSV(rec.Principals), rec.CAName, rec.Serial, formatTime(rec.ValidBefore))

	setField(item, "certificate", "certificate", nil, sdk.ItemFieldTypeText, rec.CertAuthorized)
	if len(rec.PrivateKeyPEM) > 0 {
		if rec.NativeSSHItem {
			pkcs8PEM, err := sshca.ToPKCS8PrivateKeyPEM(rec.PrivateKeyPEM)
			if err != nil {
				return fmt.Errorf("convert SSH private key to PKCS#8 for 1Password SSH Key item: %w", err)
			}
			setField(item, "private_key", "private key", nil, sdk.ItemFieldTypeSSHKey, string(pkcs8PEM))
			clear(pkcs8PEM)
		} else {
			setField(item, "private_key", "private_key", nil, sdk.ItemFieldTypeConcealed, string(rec.PrivateKeyPEM))
		}
	} else {
		deleteField(item, "private_key")
	}
	setTopDateField(item, "expires", "Expires", rec.ValidBefore)
	setSSHHostFields(item, rec.Hosts)

	status := rec.Status
	if status == "" {
		status = store.StatusActive
	}
	setOrAppendMetaField(item, "ca_name", "CA Name", rec.CAName)
	setOrAppendMetaField(item, "ca_vault", "CA Vault", rec.CAVault)
	setMetaRefField(item, "ca_item_ref", "Issuer CA Item", item.VaultID, rec.CAVaultID, rec.CAItemID)
	setOrAppendMetaField(item, "role", "Role", rec.Role)
	setOrAppendMetaField(item, "key_type", "Key Type", rec.KeyType)
	setOrAppendMetaField(item, "key_id", "Key ID", rec.KeyID)
	setOrAppendMetaField(item, "principals", "Principals", joinCSV(rec.Principals))
	setOrAppendMetaField(item, "serial", "Serial", rec.Serial)
	setOrAppendMetaField(item, "fingerprint_sha256", "Fingerprint SHA-256", rec.FingerprintSHA256)
	setOrAppendMetaField(item, "extensions", "Extensions", joinCSV(rec.Extensions))
	setOrAppendMetaField(item, "force_command", "Force Command", rec.ForceCommand)
	setOrAppendMetaField(item, "source_address", "Source Address", joinCSV(rec.SourceAddress))
	setOrAppendMetaField(item, "valid_after", "Valid After", formatTime(rec.ValidAfter))
	setOrAppendMetaField(item, "valid_before", "Valid Before", formatTime(rec.ValidBefore))
	setOrAppendMetaField(item, "status", "Status", string(status))
	setOrAppendMetaField(item, "revoked_at", "Revoked At", formatTimePtr(rec.RevokedAt))
	setOrAppendMetaField(item, "revocation_reason", "Revocation Reason", rec.RevocationReason)
	setOrAppendMetaField(item, "dest_vault", "Destination Vault", rec.DestVault)
	setOrAppendMetaField(item, "dest_item_id", "Destination Item ID", rec.DestItemID)
	setOrAppendMetaField(item, "dest_item_title", "Destination Item Title", rec.DestItemTitle)
	setOrAppendMetaField(item, "created_at", "Created At", formatTime(rec.CreatedAt))

	tags := []string{
		tagRoot,
		tagTypeSSHCert,
		caTag(rec.CAName),
		serialTag(rec.Serial),
		tagDest,
		destTag(tagPrefixDestSSH, rec.KeyID),
	}
	item.Tags = syncRevokedTag(tags, status)
	return nil
}

func krlToCreateParams(vaultID string, rec *store.KRLRecord) sdk.ItemCreateParams {
	title := rec.ItemTitle
	if title == "" {
		title = "SSH KRL: " + rec.CAName
	}
	notes := fmt.Sprintf("opca OpenSSH Key Revocation List\nCA: %s\nKRL Version: %d\nRevoked Count: %d\nGenerated At: %s",
		rec.CAName, rec.Version, rec.RevokedCount, formatTime(rec.GeneratedAt))

	fields := []sdk.ItemField{
		metaTextField("ca_name", "CA Name", rec.CAName),
	}
	if sameVaultRef(vaultID, rec.CAVaultID, rec.CAItemID) {
		fields = append(fields, metaRefField("ca_item_ref", "CA Item", rec.CAItemID))
	}
	fields = append(fields,
		metaTextField("krl_version", "KRL Version", strconv.FormatUint(rec.Version, 10)),
		metaTextField("generated_at", "Generated At", formatTime(rec.GeneratedAt)),
		metaTextField("comment", "Comment", rec.Comment),
		metaTextField("revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount)),
		metaTextField("active_file_id", "Active File ID", fileIDSSHKRL),
	)

	return sdk.ItemCreateParams{
		Category: sdk.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    title,
		Notes:    &notes,
		Fields:   fields,
		Sections: metaSections(),
		Tags:     []string{tagRoot, tagTypeSSHKRL, caTag(rec.CAName)},
		Files: []sdk.FileCreateParams{
			{
				Name:      "revoked.krl",
				Content:   rec.KRLBytes,
				SectionID: sectionArtifacts,
				FieldID:   fileIDSSHKRL,
			},
		},
	}
}

func applyKRLUpdate(item *sdk.Item, rec *store.KRLRecord) {
	setMetaRefField(item, "ca_item_ref", "CA Item", item.VaultID, rec.CAVaultID, rec.CAItemID)
	setOrAppendMetaField(item, "krl_version", "KRL Version", strconv.FormatUint(rec.Version, 10))
	setOrAppendMetaField(item, "generated_at", "Generated At", formatTime(rec.GeneratedAt))
	setOrAppendMetaField(item, "comment", "Comment", rec.Comment)
	setOrAppendMetaField(item, "revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount))
	item.Notes = fmt.Sprintf("opca OpenSSH Key Revocation List\nCA: %s\nKRL Version: %d\nRevoked Count: %d\nGenerated At: %s",
		rec.CAName, rec.Version, rec.RevokedCount, formatTime(rec.GeneratedAt))
}

func itemToKRL(vaultName string, item sdk.Item, krlBytes []byte) *store.KRLRecord {
	f := fieldMap(item.Fields)
	ver, _ := strconv.ParseUint(f["krl_version"], 10, 64)
	revCount, _ := strconv.Atoi(f["revoked_count"])
	rec := &store.KRLRecord{
		ItemID:       item.ID,
		VaultID:      item.VaultID,
		VaultName:    vaultName,
		ItemTitle:    item.Title,
		CAName:       f["ca_name"],
		CAItemID:     f["ca_item_ref"],
		Version:      ver,
		GeneratedAt:  parseTime(f["generated_at"]),
		Comment:      f["comment"],
		RevokedCount: revCount,
		KRLBytes:     krlBytes,
	}
	if rec.CAItemID != "" {
		rec.CAVaultID = item.VaultID
	}
	return rec
}

func formatTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return formatTime(*t)
}

func p12FileName(commonName string) string {
	return fsutil.SafeFileBase(commonName) + ".p12"
}
