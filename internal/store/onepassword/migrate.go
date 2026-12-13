package onepassword

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
	"github.com/chrillebile/opca/internal/store"
)

// MigrateVault scans active opca items in vault and updates legacy entries in place with
// newly introduced native fields (Expires Date, same-vault CA References, and CRL/OCSP URLs).
func (s *Store) MigrateVault(ctx context.Context, vault string, dryRun bool) (*store.VaultMigrationResult, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}

	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(overviews))
	for _, ov := range overviews {
		ids = append(ids, ov.ID)
	}
	items, err := s.getItemsBatch(ctx, vaultID, ids)
	if err != nil {
		return nil, err
	}

	x509CAs := indexVaultCAs(items, tagTypeX509Root, tagTypeX509Inter)
	sshCAs := indexVaultCAs(items, tagTypeSSHUserCA, tagTypeSSHHostCA)

	res := &store.VaultMigrationResult{
		Vault:   vaultName,
		Scanned: len(items),
	}
	for i := range items {
		it := items[i]
		kind, changes := migrateItem(&it, x509CAs, sshCAs)
		if len(changes) == 0 {
			continue
		}
		if !dryRun {
			if _, err := s.client.Items().Put(ctx, it); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("failed to migrate %q (%s) in vault %q: %v", it.Title, it.ID, vaultName, err))
				continue
			}
		}
		res.Items = append(res.Items, store.MigratedItem{
			Kind:      kind,
			Vault:     vaultName,
			ItemID:    it.ID,
			ItemTitle: it.Title,
			Changes:   changes,
		})
	}

	slices.SortFunc(res.Items, func(a, b store.MigratedItem) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := strings.Compare(a.ItemTitle, b.ItemTitle); c != 0 {
			return c
		}
		return strings.Compare(a.ItemID, b.ItemID)
	})
	return res, nil
}

func indexVaultCAs(items []sdk.Item, typeTags ...string) map[string]string {
	out := make(map[string]string)
	for _, it := range items {
		matched := false
		for _, tag := range typeTags {
			if hasTag(it.Tags, tag) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(fieldMap(it.Fields)["ca_name"]))
		if name == "" {
			continue
		}
		if prev, exists := out[name]; exists && prev != it.ID {
			out[name] = ""
			continue
		}
		out[name] = it.ID
	}
	return out
}

func migrateItem(item *sdk.Item, x509CAs, sshCAs map[string]string) (kind string, changes []string) {
	f := fieldMap(item.Fields)
	switch {
	case hasTag(item.Tags, tagTypeX509Root), hasTag(item.Tags, tagTypeX509Inter):
		kind = "x509-ca"
		if ch := ensureTopDateField(item, "expires", "Expires", parseTime(f["not_after"])); ch != "" {
			changes = append(changes, ch)
		}
		if hasTag(item.Tags, tagTypeX509Inter) {
			if issuerName := strings.TrimSpace(f["issuer_name"]); issuerName != "" {
				if ch := ensureMetaRefField(item, "issuer_ca_ref", "Issuer CA Item", x509CAs[strings.ToLower(issuerName)]); ch != "" {
					changes = append(changes, ch)
				}
			}
		}
		if ch := migrateMetaURLFields(item, "crl_distribution_points", "crl_url", "CRL URL"); ch != "" {
			changes = append(changes, ch)
		}
		if ch := migrateMetaURLFields(item, "ocsp_servers", "ocsp_url", "OCSP URL"); ch != "" {
			changes = append(changes, ch)
		}

	case hasTag(item.Tags, tagTypeX509Cert):
		kind = "x509-cert"
		if ch := ensureTopDateField(item, "expires", "Expires", parseTime(f["not_after"])); ch != "" {
			changes = append(changes, ch)
		}
		if caName := strings.TrimSpace(f["ca_name"]); caName != "" {
			if ch := ensureMetaRefField(item, "ca_item_ref", "Issuer CA Item", x509CAs[strings.ToLower(caName)]); ch != "" {
				changes = append(changes, ch)
			}
		}

	case hasTag(item.Tags, tagTypeX509CRL):
		kind = "x509-crl"
		if ch := ensureTopDateField(item, "expires", "Expires", parseTime(f["next_update"])); ch != "" {
			changes = append(changes, ch)
		}
		if caName := strings.TrimSpace(f["ca_name"]); caName != "" {
			if ch := ensureMetaRefField(item, "ca_item_ref", "CA Item", x509CAs[strings.ToLower(caName)]); ch != "" {
				changes = append(changes, ch)
			}
		}

	case hasTag(item.Tags, tagTypeSSHCert):
		kind = "ssh-cert"
		if ch := ensureTopDateField(item, "expires", "Expires", parseTime(f["valid_before"])); ch != "" {
			changes = append(changes, ch)
		}
		if caName := strings.TrimSpace(f["ca_name"]); caName != "" {
			if ch := ensureMetaRefField(item, "ca_item_ref", "Issuer CA Item", sshCAs[strings.ToLower(caName)]); ch != "" {
				changes = append(changes, ch)
			}
		}

	case hasTag(item.Tags, tagTypeSSHKRL):
		kind = "ssh-krl"
		if caName := strings.TrimSpace(f["ca_name"]); caName != "" {
			if ch := ensureMetaRefField(item, "ca_item_ref", "CA Item", sshCAs[strings.ToLower(caName)]); ch != "" {
				changes = append(changes, ch)
			}
		}

	case hasTag(item.Tags, tagTypeSSHUserCA), hasTag(item.Tags, tagTypeSSHHostCA):
		kind = "ssh-ca"
	}
	return kind, changes
}

func ensureSection(item *sdk.Item, id, title string) {
	for _, s := range item.Sections {
		if s.ID == id {
			return
		}
	}
	item.Sections = append(item.Sections, sdk.ItemSection{ID: id, Title: title})
}

func ensureTopDateField(item *sdk.Item, id, title string, t time.Time) string {
	want := formatDate(t)
	if want == "" {
		return ""
	}
	for i := range item.Fields {
		if item.Fields[i].ID == id {
			if item.Fields[i].SectionID == nil &&
				item.Fields[i].FieldType == sdk.ItemFieldTypeDate &&
				item.Fields[i].Value == want &&
				item.Fields[i].Title == title {
				return ""
			}
			item.Fields[i].Title = title
			item.Fields[i].SectionID = nil
			item.Fields[i].FieldType = sdk.ItemFieldTypeDate
			item.Fields[i].Value = want
			return fmt.Sprintf("update %s date field (%s)", title, want)
		}
	}

	field := topDateField(id, title, want)
	insertIdx := 0
	for i, f := range item.Fields {
		if f.SectionID != nil {
			break
		}
		insertIdx = i + 1
	}
	item.Fields = slices.Insert(item.Fields, insertIdx, field)
	return fmt.Sprintf("add %s date field (%s)", title, want)
}

func ensureMetaRefField(item *sdk.Item, id, title, targetID string) string {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" || targetID == item.ID {
		return ""
	}
	for i := range item.Fields {
		if item.Fields[i].ID == id {
			if item.Fields[i].SectionID != nil &&
				*item.Fields[i].SectionID == sectionMetadata &&
				item.Fields[i].FieldType == sdk.ItemFieldTypeReference &&
				item.Fields[i].Value == targetID &&
				item.Fields[i].Title == title {
				return ""
			}
			ensureSection(item, sectionMetadata, "Metadata")
			sec := sectionMetadata
			item.Fields[i].Title = title
			item.Fields[i].SectionID = &sec
			item.Fields[i].FieldType = sdk.ItemFieldTypeReference
			item.Fields[i].Value = targetID
			return fmt.Sprintf("link %s reference", title)
		}
	}

	ensureSection(item, sectionMetadata, "Metadata")
	item.Fields = append(item.Fields, metaRefField(id, title, targetID))
	return fmt.Sprintf("link %s reference", title)
}

func migrateMetaURLFields(item *sdk.Item, singleID, multiPrefix, titleBase string) string {
	prefix := multiPrefix + "_"
	var existing []sdk.ItemField
	firstIdx := -1
	for i, f := range item.Fields {
		if f.ID == singleID || strings.HasPrefix(f.ID, prefix) {
			if firstIdx < 0 {
				firstIdx = i
			}
			existing = append(existing, f)
		}
	}

	urls := extractURLFields(item.Fields, singleID, multiPrefix)
	want := appendMetaURLFields(nil, singleID, multiPrefix, titleBase, urls)
	if fieldsEqual(existing, want) {
		return ""
	}

	if len(want) > 0 {
		ensureSection(item, sectionMetadata, "Metadata")
	}
	rebuilt := make([]sdk.ItemField, 0, len(item.Fields)-len(existing)+len(want))
	inserted := false
	for _, f := range item.Fields {
		if f.ID == singleID || strings.HasPrefix(f.ID, prefix) {
			if !inserted {
				rebuilt = append(rebuilt, want...)
				inserted = true
			}
			continue
		}
		rebuilt = append(rebuilt, f)
	}
	if !inserted {
		rebuilt = append(rebuilt, want...)
	}
	item.Fields = rebuilt

	switch len(want) {
	case 0:
		return fmt.Sprintf("remove empty legacy %s field", titleBase)
	case 1:
		return fmt.Sprintf("convert %s to native URL field", titleBase)
	default:
		return fmt.Sprintf("convert %s to %d native URL fields", titleBase, len(want))
	}
}

func fieldsEqual(a, b []sdk.ItemField) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Title != b[i].Title || a[i].FieldType != b[i].FieldType || a[i].Value != b[i].Value {
			return false
		}
		if (a[i].SectionID == nil) != (b[i].SectionID == nil) {
			return false
		}
		if a[i].SectionID != nil && *a[i].SectionID != *b[i].SectionID {
			return false
		}
	}
	return true
}
