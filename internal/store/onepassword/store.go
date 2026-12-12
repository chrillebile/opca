package onepassword

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
	"github.com/chrillebile/opca/internal/store"
)

// Store implements store.Store backed by the official 1Password Go SDK.
type Store struct {
	client *sdk.Client

	mu     sync.RWMutex
	vaults []sdk.VaultOverview
}

// NewStore wraps an initialized official 1Password SDK Client as a store.Store.
func NewStore(client *sdk.Client) *Store {
	return &Store{client: client}
}

func (s *Store) ListVaults(ctx context.Context) ([]store.VaultInfo, error) {
	vaults, err := s.client.Vaults().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list 1Password vaults: %w", err)
	}
	s.mu.Lock()
	s.vaults = vaults
	s.mu.Unlock()

	out := make([]store.VaultInfo, 0, len(vaults))
	for _, v := range vaults {
		out = append(out, store.VaultInfo{
			ID:              v.ID,
			Title:           v.Title,
			Description:     v.Description,
			VaultType:       string(v.VaultType),
			ActiveItemCount: v.ActiveItemCount,
		})
	}
	slices.SortFunc(out, func(a, b store.VaultInfo) int {
		return strings.Compare(a.Title, b.Title)
	})
	return out, nil
}

func (s *Store) resolveVault(ctx context.Context, vaultRef string) (id string, title string, err error) {
	ref := strings.TrimSpace(vaultRef)

	s.mu.RLock()
	cached := s.vaults
	s.mu.RUnlock()

	if len(cached) == 0 {
		if _, err := s.ListVaults(ctx); err != nil {
			return "", "", err
		}
		s.mu.RLock()
		cached = s.vaults
		s.mu.RUnlock()
	}

	match := func(list []sdk.VaultOverview) (string, string, bool) {
		if ref == "" {
			if len(list) == 1 {
				return list[0].ID, list[0].Title, true
			}
			return "", "", false
		}
		for _, v := range list {
			if v.ID == ref {
				return v.ID, v.Title, true
			}
		}
		for _, v := range list {
			if v.Title == ref {
				return v.ID, v.Title, true
			}
		}
		var ciMatches []sdk.VaultOverview
		for _, v := range list {
			if strings.EqualFold(v.Title, ref) {
				ciMatches = append(ciMatches, v)
			}
		}
		if len(ciMatches) == 1 {
			return ciMatches[0].ID, ciMatches[0].Title, true
		}
		return "", "", false
	}

	if id, title, ok := match(cached); ok {
		return id, title, nil
	}

	// Refresh once in case a vault was added or renamed.
	if _, err := s.ListVaults(ctx); err != nil {
		return "", "", err
	}
	s.mu.RLock()
	cached = s.vaults
	s.mu.RUnlock()

	if id, title, ok := match(cached); ok {
		return id, title, nil
	}

	var names []string
	for _, v := range cached {
		names = append(names, fmt.Sprintf("%q (%s)", v.Title, v.ID))
	}
	if ref == "" {
		return "", "", fmt.Errorf("vault is required (available vaults: %s)", strings.Join(names, ", "))
	}
	return "", "", fmt.Errorf("vault %q: %w (available vaults: %s)", vaultRef, store.ErrNotFound, strings.Join(names, ", "))
}

func (s *Store) listOverviewsByTags(ctx context.Context, vaultID string, requiredTags ...string) ([]sdk.ItemOverview, error) {
	overviews, err := s.client.Items().List(ctx, vaultID)
	if err != nil {
		return nil, fmt.Errorf("list items in vault %s: %w", vaultID, err)
	}
	var out []sdk.ItemOverview
	for _, ov := range overviews {
		if ov.State != sdk.ItemStateActive {
			continue
		}
		ok := true
		for _, tag := range requiredTags {
			if !hasTag(ov.Tags, tag) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, ov)
		}
	}
	return out, nil
}

func (s *Store) getItemsBatch(ctx context.Context, vaultID string, ids []string) ([]sdk.Item, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	resp, err := s.client.Items().GetAll(ctx, vaultID, ids)
	if err != nil {
		return nil, fmt.Errorf("batch get items: %w", err)
	}
	out := make([]sdk.Item, 0, len(resp.IndividualResponses))
	for _, r := range resp.IndividualResponses {
		if r.Error != nil {
			return nil, fmt.Errorf("batch get item error: %s", r.Error.Type)
		}
		if r.Content != nil {
			out = append(out, *r.Content)
		}
	}
	return out, nil
}

// --- X.509 CAs ---

func (s *Store) SaveX509CA(ctx context.Context, vault string, rec *store.X509CARecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}

	existing, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, caTag(rec.Name))
	if err != nil {
		return err
	}
	for _, ov := range existing {
		if hasTag(ov.Tags, tagTypeX509Root) || hasTag(ov.Tags, tagTypeX509Inter) {
			return fmt.Errorf("X.509 CA %q: %w", rec.Name, store.ErrAlreadyExists)
		}
	}

	created, err := s.client.Items().Create(ctx, x509CAToCreateParams(vaultID, rec))
	if err != nil {
		return fmt.Errorf("create X.509 CA item: %w", err)
	}
	rec.ItemID = created.ID
	rec.VaultID = created.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = created.Title
	return nil
}

func (s *Store) UpdateX509CA(ctx context.Context, vault string, rec *store.X509CARecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	itemID := rec.ItemID
	if itemID == "" {
		found, err := s.GetX509CA(ctx, vault, rec.Name)
		if err != nil {
			return err
		}
		itemID = found.ItemID
	}
	item, err := s.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return fmt.Errorf("fetch X.509 CA %q for update: %w", rec.Name, err)
	}
	applyX509CAUpdate(&item, rec)
	updated, err := s.client.Items().Put(ctx, item)
	if err != nil {
		return fmt.Errorf("update X.509 CA %q: %w", rec.Name, err)
	}
	rec.ItemID = updated.ID
	rec.VaultID = updated.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = updated.Title
	return nil
}

func (s *Store) GetX509CA(ctx context.Context, vault, name string) (*store.X509CARecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, caTag(name))
	if err != nil {
		return nil, err
	}
	for _, ov := range overviews {
		if hasTag(ov.Tags, tagTypeX509Root) || hasTag(ov.Tags, tagTypeX509Inter) {
			item, err := s.client.Items().Get(ctx, vaultID, ov.ID)
			if err != nil {
				return nil, fmt.Errorf("get X.509 CA %q: %w", name, err)
			}
			return itemToX509CA(vaultName, item, true), nil
		}
	}
	return nil, fmt.Errorf("X.509 CA %q in vault %q: %w", name, vaultName, store.ErrNotFound)
}

func (s *Store) ListX509CAs(ctx context.Context, vault string) ([]*store.X509CARecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, ov := range overviews {
		if hasTag(ov.Tags, tagTypeX509Root) || hasTag(ov.Tags, tagTypeX509Inter) {
			ids = append(ids, ov.ID)
		}
	}
	items, err := s.getItemsBatch(ctx, vaultID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]*store.X509CARecord, 0, len(items))
	for _, item := range items {
		out = append(out, itemToX509CA(vaultName, item, false))
	}
	slices.SortFunc(out, func(a, b *store.X509CARecord) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// --- X.509 Certificates ---

func (s *Store) SaveX509Cert(ctx context.Context, vault string, rec *store.X509CertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}

	created, err := s.client.Items().Create(ctx, x509CertToCreateParams(vaultID, rec))
	if err != nil {
		return fmt.Errorf("create certificate item: %w", err)
	}
	rec.ItemID = created.ID
	rec.VaultID = created.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = created.Title
	return nil
}

func (s *Store) UpsertDestX509Cert(ctx context.Context, vault string, rec *store.X509CertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	if strings.TrimSpace(rec.ItemTitle) == "" {
		rec.ItemTitle = store.StableX509DestTitle(rec.CommonName)
	}

	var existing *sdk.Item
	if rec.ItemID != "" {
		if got, err := s.client.Items().Get(ctx, vaultID, rec.ItemID); err == nil && got.VaultID == vaultID {
			existing = &got
		}
	}
	if existing == nil {
		overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeX509Cert, tagDest, destTag(tagPrefixDestX509, rec.CommonName))
		if err != nil {
			return err
		}
		if len(overviews) > 0 {
			got, err := s.client.Items().Get(ctx, vaultID, overviews[0].ID)
			if err != nil {
				return fmt.Errorf("fetch destination certificate %q: %w", rec.CommonName, err)
			}
			existing = &got
		}
	}

	if existing == nil {
		params := x509CertToCreateParams(vaultID, rec)
		params.Tags = append(params.Tags, tagDest, destTag(tagPrefixDestX509, rec.CommonName))
		created, err := s.client.Items().Create(ctx, params)
		if err != nil {
			return fmt.Errorf("create destination certificate item: %w", err)
		}
		rec.ItemID = created.ID
		rec.VaultID = created.VaultID
		rec.VaultName = vaultName
		rec.ItemTitle = created.Title
		return nil
	}

	oldFiles := slices.Clone(existing.Files)
	cur := *existing
	files := []sdk.FileCreateParams{
		{
			Name:      "cert.pem",
			Content:   rec.CertPEM,
			SectionID: sectionArtifacts,
			FieldID:   fmt.Sprintf("%s_%d", fileIDCertPEM, time.Now().UnixNano()),
		},
	}
	if len(rec.FullChainPEM) > 0 {
		files = append(files, sdk.FileCreateParams{
			Name:      "fullchain.pem",
			Content:   rec.FullChainPEM,
			SectionID: sectionArtifacts,
			FieldID:   fmt.Sprintf("%s_%d", fileIDFullChainPEM, time.Now().UnixNano()),
		})
	}
	if len(rec.PKCS12) > 0 {
		files = append(files, sdk.FileCreateParams{
			Name:      p12FileName(rec.CommonName),
			Content:   rec.PKCS12,
			SectionID: sectionArtifacts,
			FieldID:   fmt.Sprintf("%s_%d", fileIDPKCS12, time.Now().UnixNano()),
		})
	}
	applyDestX509CertReplace(&cur, rec)
	updated, err := s.putWithNewFiles(ctx, cur, files, oldFiles)
	if err != nil {
		return fmt.Errorf("update destination certificate %q: %w", rec.ItemTitle, err)
	}
	rec.ItemID = updated.ID
	rec.VaultID = updated.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = updated.Title
	return nil
}

func (s *Store) GetX509Cert(ctx context.Context, vault, query string) (*store.X509CertRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, fmt.Errorf("certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	normSerial := normalizeHexSerial(q)

	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeX509Cert)
	if err != nil {
		return nil, err
	}

	// Fast path: exact serial tag match on overview.
	exactTag := serialTag(normSerial)
	for _, ov := range overviews {
		if hasTag(ov.Tags, exactTag) {
			item, err := s.client.Items().Get(ctx, vaultID, ov.ID)
			if err != nil {
				return nil, fmt.Errorf("get certificate %q: %w", query, err)
			}
			return itemToX509Cert(vaultName, item, true), nil
		}
	}

	// Prefix serial match or CN match.
	var candidateIDs []string
	for _, ov := range overviews {
		for _, t := range ov.Tags {
			if len(normSerial) >= 6 && strings.HasPrefix(strings.ToLower(t), tagPrefixSerial+strings.ToLower(normSerial)) {
				candidateIDs = append(candidateIDs, ov.ID)
				break
			}
		}
	}
	if len(candidateIDs) == 1 {
		item, err := s.client.Items().Get(ctx, vaultID, candidateIDs[0])
		if err != nil {
			return nil, fmt.Errorf("get certificate %q: %w", query, err)
		}
		return itemToX509Cert(vaultName, item, true), nil
	}
	if len(candidateIDs) > 1 {
		return nil, fmt.Errorf("%w (%d serial prefix matches for %q)", store.ErrAmbiguous, len(candidateIDs), query)
	}

	// Match exact Common Name among items whose title contains the query (without scanning all vault keys).
	var allIDs []string
	for _, ov := range overviews {
		if strings.Contains(strings.ToLower(ov.Title), strings.ToLower(q)) {
			allIDs = append(allIDs, ov.ID)
		}
	}
	if len(allIDs) == 0 {
		return nil, fmt.Errorf("certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	items, err := s.getItemsBatch(ctx, vaultID, allIDs)
	if err != nil {
		return nil, err
	}
	var matched []sdk.Item
	for _, item := range items {
		rec := itemToX509Cert(vaultName, item, false)
		if strings.EqualFold(rec.CommonName, q) || strings.EqualFold(rec.Serial, normSerial) {
			matched = append(matched, item)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	if len(matched) > 1 {
		return nil, fmt.Errorf("%w (%d matches for %q)", store.ErrAmbiguous, len(matched), query)
	}
	return itemToX509Cert(vaultName, matched[0], true), nil
}

func (s *Store) ListX509Certs(ctx context.Context, vault string, filter store.X509CertFilter) ([]*store.X509CertRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	required := []string{tagRoot, tagTypeX509Cert}
	if filter.CAName != "" {
		required = append(required, caTag(filter.CAName))
	}
	if strings.EqualFold(filter.Status, "revoked") {
		required = append(required, tagRevoked)
	}

	overviews, err := s.listOverviewsByTags(ctx, vaultID, required...)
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

	now := filter.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var out []*store.X509CertRecord
	for _, item := range items {
		rec := itemToX509Cert(vaultName, item, false)
		if !store.MatchX509Filter(rec, filter, now) {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b *store.X509CertRecord) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out, nil
}

func (s *Store) UpdateX509Cert(ctx context.Context, vault string, rec *store.X509CertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	itemID := rec.ItemID
	if itemID == "" {
		found, err := s.GetX509Cert(ctx, vault, rec.Serial)
		if err != nil {
			return err
		}
		itemID = found.ItemID
	}
	item, err := s.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return fmt.Errorf("fetch certificate %q for update: %w", rec.Serial, err)
	}
	applyX509CertUpdate(&item, rec)
	updated, err := s.client.Items().Put(ctx, item)
	if err != nil {
		return fmt.Errorf("update certificate %q: %w", rec.Serial, err)
	}
	rec.ItemID = updated.ID
	rec.VaultID = updated.VaultID
	rec.VaultName = vaultName
	return nil
}

// --- X.509 CRLs ---

func (s *Store) SaveCRL(ctx context.Context, vault string, rec *store.CRLRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeX509CRL, caTag(rec.CAName))
	if err != nil {
		return err
	}
	if len(overviews) > 1 {
		return fmt.Errorf("multiple CRL items (%d) found for CA %q in vault %q; remove duplicates in 1Password", len(overviews), rec.CAName, vaultName)
	}
	if len(overviews) == 0 {
		created, err := s.client.Items().Create(ctx, crlToCreateParams(vaultID, rec))
		if err != nil {
			return fmt.Errorf("create CRL item: %w", err)
		}
		rec.ItemID = created.ID
		rec.VaultID = created.VaultID
		rec.VaultName = vaultName
		rec.ItemTitle = created.Title
		return nil
	}

	item, err := s.client.Items().Get(ctx, vaultID, overviews[0].ID)
	if err != nil {
		return fmt.Errorf("fetch existing CRL item: %w", err)
	}
	item, err = s.updateArtifactItem(ctx, item, fileIDCRLPEM, "crl.pem", rec.CRLNumber, rec.CRLPEM, func(cur *sdk.Item) {
		setOrAppendMetaField(cur, "crl_number", "CRL Number", strconv.FormatUint(rec.CRLNumber, 10))
		setOrAppendMetaField(cur, "this_update", "This Update", formatTime(rec.ThisUpdate))
		setOrAppendMetaField(cur, "next_update", "Next Update", formatTime(rec.NextUpdate))
		setOrAppendMetaField(cur, "revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount))
		cur.Notes = fmt.Sprintf("opca X.509 CRL\nCA: %s\nCRL Number: %d\nRevoked Count: %d\nNext Update: %s",
			rec.CAName, rec.CRLNumber, rec.RevokedCount, formatTime(rec.NextUpdate))
	})
	if err != nil {
		return fmt.Errorf("save CRL: %w", err)
	}
	rec.ItemID = item.ID
	rec.VaultID = item.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = item.Title
	return nil
}

func (s *Store) GetCRL(ctx context.Context, vault, caName string) (*store.CRLRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeX509CRL, caTag(caName))
	if err != nil {
		return nil, err
	}
	if len(overviews) == 0 {
		return nil, fmt.Errorf("CRL for CA %q in vault %q: %w", caName, vaultName, store.ErrNotFound)
	}
	if len(overviews) > 1 {
		return nil, fmt.Errorf("multiple CRL items (%d) found for CA %q in vault %q; remove duplicates in 1Password", len(overviews), caName, vaultName)
	}
	item, err := s.client.Items().Get(ctx, vaultID, overviews[0].ID)
	if err != nil {
		return nil, fmt.Errorf("get CRL item: %w", err)
	}
	activeID := fieldMap(item.Fields)["active_file_id"]
	if activeID == "" {
		activeID = fileIDCRLPEM
	}
	crlBytes, err := s.readFileByID(ctx, item, activeID)
	if err != nil {
		return nil, err
	}
	return itemToCRL(vaultName, item, crlBytes), nil
}

// --- SSH CAs ---

func (s *Store) SaveSSHCA(ctx context.Context, vault string, rec *store.SSHCARecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	existing, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, caTag(rec.Name))
	if err != nil {
		return err
	}
	for _, ov := range existing {
		if hasTag(ov.Tags, tagTypeSSHUserCA) || hasTag(ov.Tags, tagTypeSSHHostCA) {
			return fmt.Errorf("SSH CA %q: %w", rec.Name, store.ErrAlreadyExists)
		}
	}

	created, err := s.client.Items().Create(ctx, sshCAToCreateParams(vaultID, rec))
	if err != nil {
		return fmt.Errorf("create SSH CA item: %w", err)
	}
	rec.ItemID = created.ID
	rec.VaultID = created.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = created.Title
	return nil
}

func (s *Store) GetSSHCA(ctx context.Context, vault, name string) (*store.SSHCARecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, caTag(name))
	if err != nil {
		return nil, err
	}
	for _, ov := range overviews {
		if hasTag(ov.Tags, tagTypeSSHUserCA) || hasTag(ov.Tags, tagTypeSSHHostCA) {
			item, err := s.client.Items().Get(ctx, vaultID, ov.ID)
			if err != nil {
				return nil, fmt.Errorf("get SSH CA %q: %w", name, err)
			}
			return itemToSSHCA(vaultName, item, true), nil
		}
	}
	return nil, fmt.Errorf("SSH CA %q in vault %q: %w", name, vaultName, store.ErrNotFound)
}

func (s *Store) ListSSHCAs(ctx context.Context, vault string) ([]*store.SSHCARecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, ov := range overviews {
		if hasTag(ov.Tags, tagTypeSSHUserCA) || hasTag(ov.Tags, tagTypeSSHHostCA) {
			ids = append(ids, ov.ID)
		}
	}
	items, err := s.getItemsBatch(ctx, vaultID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]*store.SSHCARecord, 0, len(items))
	for _, item := range items {
		out = append(out, itemToSSHCA(vaultName, item, false))
	}
	slices.SortFunc(out, func(a, b *store.SSHCARecord) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// --- SSH Certificates ---

func (s *Store) SaveSSHCert(ctx context.Context, vault string, rec *store.SSHCertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}

	params, err := sshCertToCreateParams(vaultID, rec)
	if err != nil {
		return err
	}
	created, err := s.client.Items().Create(ctx, params)
	if err != nil {
		return fmt.Errorf("create SSH certificate item: %w", err)
	}
	rec.ItemID = created.ID
	rec.VaultID = created.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = created.Title
	return nil
}

func (s *Store) UpsertDestSSHCert(ctx context.Context, vault string, rec *store.SSHCertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	if strings.TrimSpace(rec.ItemTitle) == "" {
		rec.ItemTitle = store.StableSSHDestTitle(rec.KeyID)
	}

	wantCategory := sdk.ItemCategorySecureNote
	if rec.NativeSSHItem && len(rec.PrivateKeyPEM) > 0 {
		wantCategory = sdk.ItemCategorySSHKey
	}

	var existing *sdk.Item
	if rec.ItemID != "" {
		if got, err := s.client.Items().Get(ctx, vaultID, rec.ItemID); err == nil && got.VaultID == vaultID && got.Category == wantCategory {
			existing = &got
		}
	}
	if existing == nil {
		overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeSSHCert, tagDest, destTag(tagPrefixDestSSH, rec.KeyID))
		if err != nil {
			return err
		}
		for _, ov := range overviews {
			if ov.Category == wantCategory {
				got, err := s.client.Items().Get(ctx, vaultID, ov.ID)
				if err != nil {
					return fmt.Errorf("fetch destination SSH certificate %q: %w", rec.KeyID, err)
				}
				existing = &got
				break
			}
		}
	}

	if existing == nil {
		params, err := sshCertToCreateParams(vaultID, rec)
		if err != nil {
			return err
		}
		params.Tags = append(params.Tags, tagDest, destTag(tagPrefixDestSSH, rec.KeyID))
		created, err := s.client.Items().Create(ctx, params)
		if err != nil {
			return fmt.Errorf("create destination SSH certificate item: %w", err)
		}
		rec.ItemID = created.ID
		rec.VaultID = created.VaultID
		rec.VaultName = vaultName
		rec.ItemTitle = created.Title
		return nil
	}

	oldFiles := slices.Clone(existing.Files)
	cur := *existing
	if err := applyDestSSHCertReplace(&cur, rec); err != nil {
		return err
	}
	files := []sdk.FileCreateParams{
		{
			Name:      "cert.pub",
			Content:   []byte(rec.CertAuthorized),
			SectionID: sectionArtifacts,
			FieldID:   fmt.Sprintf("%s_%d", fileIDSSHCert, time.Now().UnixNano()),
		},
	}
	updated, err := s.putWithNewFiles(ctx, cur, files, oldFiles)
	if err != nil {
		return fmt.Errorf("update destination SSH certificate %q: %w", rec.ItemTitle, err)
	}
	rec.ItemID = updated.ID
	rec.VaultID = updated.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = updated.Title
	return nil
}

func (s *Store) GetSSHCert(ctx context.Context, vault, query string) (*store.SSHCertRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, fmt.Errorf("SSH certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeSSHCert)
	if err != nil {
		return nil, err
	}

	exactTag := serialTag(q)
	for _, ov := range overviews {
		if hasTag(ov.Tags, exactTag) {
			item, err := s.client.Items().Get(ctx, vaultID, ov.ID)
			if err != nil {
				return nil, fmt.Errorf("get SSH certificate %q: %w", query, err)
			}
			return itemToSSHCert(vaultName, item, true), nil
		}
	}

	var candidateIDs []string
	for _, ov := range overviews {
		if strings.Contains(strings.ToLower(ov.Title), strings.ToLower(q)) {
			candidateIDs = append(candidateIDs, ov.ID)
		}
	}
	if len(candidateIDs) == 0 {
		return nil, fmt.Errorf("SSH certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	items, err := s.getItemsBatch(ctx, vaultID, candidateIDs)
	if err != nil {
		return nil, err
	}
	var matched []sdk.Item
	for _, item := range items {
		rec := itemToSSHCert(vaultName, item, false)
		if strings.EqualFold(rec.KeyID, q) || rec.Serial == q {
			matched = append(matched, item)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("SSH certificate %q in vault %q: %w", query, vaultName, store.ErrNotFound)
	}
	if len(matched) > 1 {
		return nil, fmt.Errorf("%w (%d matches for %q)", store.ErrAmbiguous, len(matched), query)
	}
	return itemToSSHCert(vaultName, matched[0], true), nil
}

func (s *Store) ListSSHCerts(ctx context.Context, vault string, filter store.SSHCertFilter) ([]*store.SSHCertRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	required := []string{tagRoot, tagTypeSSHCert}
	if filter.CAName != "" {
		required = append(required, caTag(filter.CAName))
	}
	if strings.EqualFold(filter.Status, "revoked") {
		required = append(required, tagRevoked)
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, required...)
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

	now := filter.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var out []*store.SSHCertRecord
	for _, item := range items {
		rec := itemToSSHCert(vaultName, item, false)
		if filter.Role != "" && !strings.EqualFold(rec.Role, filter.Role) {
			continue
		}
		if !store.MatchSSHFilter(rec, filter, now) {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b *store.SSHCertRecord) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out, nil
}

func (s *Store) UpdateSSHCert(ctx context.Context, vault string, rec *store.SSHCertRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	itemID := rec.ItemID
	if itemID == "" {
		found, err := s.GetSSHCert(ctx, vault, rec.Serial)
		if err != nil {
			return err
		}
		itemID = found.ItemID
	}
	item, err := s.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return fmt.Errorf("fetch SSH certificate %q for update: %w", rec.Serial, err)
	}
	applySSHCertUpdate(&item, rec)
	updated, err := s.client.Items().Put(ctx, item)
	if err != nil {
		return fmt.Errorf("update SSH certificate %q: %w", rec.Serial, err)
	}
	rec.ItemID = updated.ID
	rec.VaultID = updated.VaultID
	rec.VaultName = vaultName
	return nil
}

// --- SSH KRLs ---

func (s *Store) SaveKRL(ctx context.Context, vault string, rec *store.KRLRecord) error {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeSSHKRL, caTag(rec.CAName))
	if err != nil {
		return err
	}
	if len(overviews) > 1 {
		return fmt.Errorf("multiple SSH KRL items (%d) found for CA %q in vault %q; remove duplicates in 1Password", len(overviews), rec.CAName, vaultName)
	}
	if len(overviews) == 0 {
		created, err := s.client.Items().Create(ctx, krlToCreateParams(vaultID, rec))
		if err != nil {
			return fmt.Errorf("create SSH KRL item: %w", err)
		}
		rec.ItemID = created.ID
		rec.VaultID = created.VaultID
		rec.VaultName = vaultName
		rec.ItemTitle = created.Title
		return nil
	}

	item, err := s.client.Items().Get(ctx, vaultID, overviews[0].ID)
	if err != nil {
		return fmt.Errorf("fetch existing SSH KRL item: %w", err)
	}
	item, err = s.updateArtifactItem(ctx, item, fileIDSSHKRL, "revoked.krl", rec.Version, rec.KRLBytes, func(cur *sdk.Item) {
		setOrAppendMetaField(cur, "krl_version", "KRL Version", strconv.FormatUint(rec.Version, 10))
		setOrAppendMetaField(cur, "generated_at", "Generated At", formatTime(rec.GeneratedAt))
		setOrAppendMetaField(cur, "comment", "Comment", rec.Comment)
		setOrAppendMetaField(cur, "revoked_count", "Revoked Count", strconv.Itoa(rec.RevokedCount))
		cur.Notes = fmt.Sprintf("opca OpenSSH Key Revocation List\nCA: %s\nKRL Version: %d\nRevoked Count: %d\nGenerated At: %s",
			rec.CAName, rec.Version, rec.RevokedCount, formatTime(rec.GeneratedAt))
	})
	if err != nil {
		return fmt.Errorf("save SSH KRL: %w", err)
	}
	rec.ItemID = item.ID
	rec.VaultID = item.VaultID
	rec.VaultName = vaultName
	rec.ItemTitle = item.Title
	return nil
}

func (s *Store) GetKRL(ctx context.Context, vault, caName string) (*store.KRLRecord, error) {
	vaultID, vaultName, err := s.resolveVault(ctx, vault)
	if err != nil {
		return nil, err
	}
	overviews, err := s.listOverviewsByTags(ctx, vaultID, tagRoot, tagTypeSSHKRL, caTag(caName))
	if err != nil {
		return nil, err
	}
	if len(overviews) == 0 {
		return nil, fmt.Errorf("SSH KRL for CA %q in vault %q: %w", caName, vaultName, store.ErrNotFound)
	}
	if len(overviews) > 1 {
		return nil, fmt.Errorf("multiple SSH KRL items (%d) found for CA %q in vault %q; remove duplicates in 1Password", len(overviews), caName, vaultName)
	}
	item, err := s.client.Items().Get(ctx, vaultID, overviews[0].ID)
	if err != nil {
		return nil, fmt.Errorf("get SSH KRL item: %w", err)
	}
	activeID := fieldMap(item.Fields)["active_file_id"]
	if activeID == "" {
		activeID = fileIDSSHKRL
	}
	krlBytes, err := s.readFileByID(ctx, item, activeID)
	if err != nil {
		return nil, err
	}
	return itemToKRL(vaultName, item, krlBytes), nil
}

// updateArtifactItem attaches the new payload under a versioned FieldID before updating item
// metadata, then cleans up older attachments so a mid-flight failure never leaves zero files.
func (s *Store) updateArtifactItem(
	ctx context.Context,
	item sdk.Item,
	basePrefix string,
	fileName string,
	version uint64,
	content []byte,
	updateFields func(*sdk.Item),
) (sdk.Item, error) {
	var oldFiles []sdk.ItemFile
	for _, f := range item.Files {
		if strings.HasPrefix(f.FieldID, basePrefix) || f.Attributes.Name == fileName {
			oldFiles = append(oldFiles, f)
		}
	}

	newFieldID := uniqueAttachmentFieldID(item.Files, basePrefix, version)
	cur, err := s.client.Items().Files().Attach(ctx, item, sdk.FileCreateParams{
		Name:      fileName,
		Content:   content,
		SectionID: sectionArtifacts,
		FieldID:   newFieldID,
	})
	if err != nil {
		return item, fmt.Errorf("attach %s: %w", fileName, err)
	}

	updateFields(&cur)
	setOrAppendMetaField(&cur, "active_file_id", "Active File ID", newFieldID)

	cur, err = s.client.Items().Put(ctx, cur)
	if err != nil {
		return cur, fmt.Errorf("update item metadata: %w", err)
	}

	for _, old := range oldFiles {
		if afterDel, dErr := s.client.Items().Files().Delete(ctx, cur, old.SectionID, old.FieldID); dErr == nil {
			cur = afterDel
		}
	}
	return cur, nil
}

func uniqueAttachmentFieldID(existing []sdk.ItemFile, basePrefix string, version uint64) string {
	candidate := fmt.Sprintf("%s_v%d", basePrefix, version)
	for _, f := range existing {
		if f.FieldID == candidate {
			return fmt.Sprintf("%s_%d", candidate, time.Now().UnixNano())
		}
	}
	return candidate
}

func selectAttachment(files []sdk.ItemFile, preferredID string) (sdk.ItemFile, bool) {
	if preferredID != "" {
		for _, f := range files {
			if f.FieldID == preferredID {
				return f, true
			}
		}
	}
	if len(files) > 0 {
		return files[len(files)-1], true
	}
	return sdk.ItemFile{}, false
}

func (s *Store) putWithNewFiles(ctx context.Context, item sdk.Item, files []sdk.FileCreateParams, oldFiles []sdk.ItemFile) (sdk.Item, error) {
	cur := item
	for _, f := range files {
		var err error
		cur, err = s.client.Items().Files().Attach(ctx, cur, f)
		if err != nil {
			return cur, fmt.Errorf("attach %s: %w", f.Name, err)
		}
	}
	cur, err := s.client.Items().Put(ctx, cur)
	if err != nil {
		return cur, err
	}
	for _, old := range oldFiles {
		if afterDel, dErr := s.client.Items().Files().Delete(ctx, cur, old.SectionID, old.FieldID); dErr == nil {
			cur = afterDel
		}
	}
	return cur, nil
}

func (s *Store) readFileByID(ctx context.Context, item sdk.Item, fieldID string) ([]byte, error) {
	f, ok := selectAttachment(item.Files, fieldID)
	if !ok {
		return nil, fmt.Errorf("no file attachment found on item %q", item.Title)
	}
	data, err := s.client.Items().Files().Read(ctx, item.VaultID, item.ID, f.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read attachment %q from item %q: %w", f.Attributes.Name, item.Title, err)
	}
	return data, nil
}

func (s *Store) ArchiveItem(ctx context.Context, vault, itemID string) error {
	vaultID, _, err := s.resolveVault(ctx, vault)
	if err != nil {
		return err
	}
	if err := s.client.Items().Archive(ctx, vaultID, itemID); err != nil {
		return fmt.Errorf("archive item %q in vault %q: %w", itemID, vault, err)
	}
	return nil
}

func (s *Store) ResolveSecret(ctx context.Context, secretRef string) (string, error) {
	ref := strings.TrimSpace(secretRef)
	if !strings.HasPrefix(ref, "op://") {
		return "", fmt.Errorf("invalid 1Password secret reference %q (must start with op://)", secretRef)
	}
	val, err := s.client.Secrets().Resolve(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("resolve 1Password secret %q: %w", ref, err)
	}
	return val, nil
}

func normalizeHexSerial(s string) string {
	clean := strings.TrimSpace(strings.ToLower(s))
	clean = strings.TrimPrefix(clean, "0x")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	return clean
}
