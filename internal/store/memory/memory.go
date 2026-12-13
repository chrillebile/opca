package memory

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chrillebile/opca/internal/store"
)

type vaultData struct {
	info      store.VaultInfo
	x509CAs   map[string]*store.X509CARecord
	x509Certs map[string]*store.X509CertRecord
	crls      map[string]*store.CRLRecord
	sshCAs    map[string]*store.SSHCARecord
	sshCerts  map[string]*store.SSHCertRecord
	krls      map[string]*store.KRLRecord
	archived  map[string]bool
}

// Store is a thread-safe in-memory implementation of store.Store for testing and local verification.
type Store struct {
	mu      sync.RWMutex
	vaults  map[string]*vaultData
	secrets map[string]string
	seq     int
}

// New creates an in-memory Store pre-populated with optional vault names (defaults to "Default" if empty).
func New(vaultNames ...string) *Store {
	s := &Store{
		vaults:  make(map[string]*vaultData),
		secrets: make(map[string]string),
	}
	if len(vaultNames) == 0 {
		vaultNames = []string{"Default"}
	}
	for _, name := range vaultNames {
		s.ensureVaultLocked(name)
	}
	return s
}

func (s *Store) ensureVaultLocked(nameOrID string) *vaultData {
	if nameOrID == "" {
		for _, v := range s.vaults {
			return v
		}
		nameOrID = "Default"
	}
	if v, ok := s.vaults[nameOrID]; ok {
		return v
	}
	for _, v := range s.vaults {
		if strings.EqualFold(v.info.Title, nameOrID) || v.info.ID == nameOrID {
			return v
		}
	}
	s.seq++
	id := fmt.Sprintf("vault-%d", s.seq)
	v := &vaultData{
		info: store.VaultInfo{
			ID:        id,
			Title:     nameOrID,
			VaultType: "userCreated",
		},
		x509CAs:   make(map[string]*store.X509CARecord),
		x509Certs: make(map[string]*store.X509CertRecord),
		crls:      make(map[string]*store.CRLRecord),
		sshCAs:    make(map[string]*store.SSHCARecord),
		sshCerts:  make(map[string]*store.SSHCertRecord),
		krls:      make(map[string]*store.KRLRecord),
		archived:  make(map[string]bool),
	}
	s.vaults[id] = v
	return v
}

func (s *Store) findVaultLocked(nameOrID string) (*vaultData, error) {
	if strings.TrimSpace(nameOrID) == "" {
		if len(s.vaults) == 1 {
			for _, v := range s.vaults {
				return v, nil
			}
		}
		if v, ok := s.vaults["vault-1"]; ok {
			return v, nil
		}
	}
	if v, ok := s.vaults[nameOrID]; ok {
		return v, nil
	}
	for _, v := range s.vaults {
		if strings.EqualFold(v.info.Title, nameOrID) || v.info.ID == nameOrID {
			return v, nil
		}
	}
	return nil, fmt.Errorf("vault %q: %w", nameOrID, store.ErrNotFound)
}

func (s *Store) nextItemIDLocked() string {
	s.seq++
	return fmt.Sprintf("item-%d", s.seq)
}

func (s *Store) ListVaults(_ context.Context) ([]store.VaultInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []store.VaultInfo
	for _, v := range s.vaults {
		info := v.info
		info.ActiveItemCount = uint32(len(v.x509CAs) + len(v.x509Certs) + len(v.crls) + len(v.sshCAs) + len(v.sshCerts) + len(v.krls))
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b store.VaultInfo) int {
		return strings.Compare(a.Title, b.Title)
	})
	return out, nil
}

func (s *Store) SaveX509CA(_ context.Context, vault string, rec *store.X509CARecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	key := strings.ToLower(rec.Name)
	if _, exists := v.x509CAs[key]; exists {
		return fmt.Errorf("X.509 CA %q: %w", rec.Name, store.ErrAlreadyExists)
	}

	cp := cloneX509CA(rec)
	if cp.ItemID == "" {
		cp.ItemID = s.nextItemIDLocked()
	}
	if cp.Status == "" {
		cp.Status = store.StatusActive
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	if cp.ItemTitle == "" {
		cp.ItemTitle = "CA: " + cp.Name
	}
	v.x509CAs[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	rec.Status = cp.Status
	return nil
}

func (s *Store) UpdateX509CA(_ context.Context, vault string, rec *store.X509CARecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return err
	}
	key := strings.ToLower(strings.TrimSpace(rec.Name))
	existing, ok := v.x509CAs[key]
	if !ok {
		return fmt.Errorf("X.509 CA %q: %w", rec.Name, store.ErrNotFound)
	}
	cp := cloneX509CA(rec)
	if len(cp.PrivateKeyPEM) == 0 && len(existing.PrivateKeyPEM) > 0 {
		cp.PrivateKeyPEM = bytes.Clone(existing.PrivateKeyPEM)
	}
	cp.ItemID = existing.ItemID
	cp.VaultID = existing.VaultID
	cp.VaultName = existing.VaultName
	cp.ItemTitle = existing.ItemTitle
	v.x509CAs[key] = cp
	return nil
}

func (s *Store) GetX509CA(_ context.Context, vault, name string) (*store.X509CARecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	rec, ok := v.x509CAs[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("X.509 CA %q: %w", name, store.ErrNotFound)
	}
	return cloneX509CA(rec), nil
}

func (s *Store) ListX509CAs(_ context.Context, vault string) ([]*store.X509CARecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	var out []*store.X509CARecord
	for _, rec := range v.x509CAs {
		cp := cloneX509CA(rec)
		cp.PrivateKeyPEM = nil
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b *store.X509CARecord) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (s *Store) SaveX509Cert(_ context.Context, vault string, rec *store.X509CertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	key := normalizeHexSerial(rec.Serial)
	if _, exists := v.x509Certs[key]; exists {
		return fmt.Errorf("certificate serial %s: %w", rec.Serial, store.ErrAlreadyExists)
	}

	cp := cloneX509Cert(rec)
	if cp.ItemID == "" {
		cp.ItemID = s.nextItemIDLocked()
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	if cp.ItemTitle == "" {
		cp.ItemTitle = fmt.Sprintf("Cert: %s [%s]", cp.CommonName, shortSerial(cp.Serial))
	}
	v.x509Certs[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) UpsertDestX509Cert(_ context.Context, vault string, rec *store.X509CertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	title := strings.TrimSpace(rec.ItemTitle)
	if title == "" {
		title = store.StableX509DestTitle(rec.CommonName)
	}

	var existingKey string
	var existing *store.X509CertRecord
	for k, c := range v.x509Certs {
		if rec.ItemID != "" && c.ItemID == rec.ItemID {
			existingKey, existing = k, c
			break
		}
		if rec.ItemID == "" && strings.EqualFold(c.ItemTitle, title) {
			existingKey, existing = k, c
			break
		}
	}

	cp := cloneX509Cert(rec)
	if existing != nil {
		delete(v.x509Certs, existingKey)
		cp.ItemID = existing.ItemID
		cp.ItemTitle = existing.ItemTitle
		if title != "" {
			cp.ItemTitle = title
		}
	} else {
		cp.ItemID = s.nextItemIDLocked()
		cp.ItemTitle = title
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	key := normalizeHexSerial(cp.Serial)
	v.x509Certs[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) GetX509Cert(_ context.Context, vault, query string) (*store.X509CertRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(query)
	norm := normalizeHexSerial(q)
	if rec, ok := v.x509Certs[norm]; ok {
		return cloneX509Cert(rec), nil
	}

	var matches []*store.X509CertRecord
	for _, rec := range v.x509Certs {
		if strings.EqualFold(rec.CommonName, q) || strings.HasPrefix(strings.ToLower(rec.Serial), strings.ToLower(norm)) && len(norm) >= 6 {
			matches = append(matches, rec)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("certificate %q: %w", query, store.ErrNotFound)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("%w (%d matches for %q)", store.ErrAmbiguous, len(matches), query)
	}
	return cloneX509Cert(matches[0]), nil
}

func (s *Store) ListX509Certs(_ context.Context, vault string, filter store.X509CertFilter) ([]*store.X509CertRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	now := filter.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var out []*store.X509CertRecord
	for _, rec := range v.x509Certs {
		if filter.CAName != "" && !strings.EqualFold(rec.CAName, filter.CAName) {
			continue
		}
		if !store.MatchX509Filter(rec, filter, now) {
			continue
		}
		cp := cloneX509Cert(rec)
		cp.PrivateKeyPEM = nil
		cp.PKCS12 = nil
		cp.PKCS12Passphrase = ""
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b *store.X509CertRecord) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out, nil
}

func (s *Store) UpdateX509Cert(_ context.Context, vault string, rec *store.X509CertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return err
	}
	key := normalizeHexSerial(rec.Serial)
	existing, ok := v.x509Certs[key]
	if !ok {
		return fmt.Errorf("certificate %s: %w", rec.Serial, store.ErrNotFound)
	}
	cp := cloneX509Cert(rec)
	if len(cp.PrivateKeyPEM) == 0 && len(existing.PrivateKeyPEM) > 0 {
		cp.PrivateKeyPEM = bytes.Clone(existing.PrivateKeyPEM)
	}
	if len(cp.PKCS12) == 0 && len(existing.PKCS12) > 0 {
		cp.PKCS12 = bytes.Clone(existing.PKCS12)
	}
	if cp.PKCS12Passphrase == "" && existing.PKCS12Passphrase != "" {
		cp.PKCS12Passphrase = existing.PKCS12Passphrase
	}
	cp.ItemID = existing.ItemID
	cp.VaultID = existing.VaultID
	cp.VaultName = existing.VaultName
	cp.ItemTitle = existing.ItemTitle
	v.x509Certs[key] = cp
	return nil
}

func (s *Store) SaveCRL(_ context.Context, vault string, rec *store.CRLRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	key := strings.ToLower(rec.CAName)
	cp := cloneCRL(rec)
	if existing, ok := v.crls[key]; ok {
		cp.ItemID = existing.ItemID
		cp.ItemTitle = existing.ItemTitle
	} else {
		cp.ItemID = s.nextItemIDLocked()
		cp.ItemTitle = "CRL: " + cp.CAName
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	v.crls[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) GetCRL(_ context.Context, vault, caName string) (*store.CRLRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	rec, ok := v.crls[strings.ToLower(strings.TrimSpace(caName))]
	if !ok {
		return nil, fmt.Errorf("CRL for CA %q: %w", caName, store.ErrNotFound)
	}
	return cloneCRL(rec), nil
}

func (s *Store) SaveSSHCA(_ context.Context, vault string, rec *store.SSHCARecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	key := strings.ToLower(rec.Name)
	if _, exists := v.sshCAs[key]; exists {
		return fmt.Errorf("SSH CA %q: %w", rec.Name, store.ErrAlreadyExists)
	}
	cp := cloneSSHCA(rec)
	if cp.ItemID == "" {
		cp.ItemID = s.nextItemIDLocked()
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	if cp.ItemTitle == "" {
		cp.ItemTitle = "SSH CA: " + cp.Name
	}
	v.sshCAs[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) GetSSHCA(_ context.Context, vault, name string) (*store.SSHCARecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	rec, ok := v.sshCAs[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("SSH CA %q: %w", name, store.ErrNotFound)
	}
	return cloneSSHCA(rec), nil
}

func (s *Store) ListSSHCAs(_ context.Context, vault string) ([]*store.SSHCARecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	var out []*store.SSHCARecord
	for _, rec := range v.sshCAs {
		cp := cloneSSHCA(rec)
		cp.PrivateKeyPEM = nil
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b *store.SSHCARecord) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (s *Store) SaveSSHCert(_ context.Context, vault string, rec *store.SSHCertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	if _, exists := v.sshCerts[rec.Serial]; exists {
		return fmt.Errorf("SSH certificate serial %s: %w", rec.Serial, store.ErrAlreadyExists)
	}
	cp := cloneSSHCert(rec)
	if cp.ItemID == "" {
		cp.ItemID = s.nextItemIDLocked()
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	if cp.ItemTitle == "" {
		cp.ItemTitle = fmt.Sprintf("SSH Cert: %s [%s]", cp.KeyID, shortSerial(cp.Serial))
	}
	v.sshCerts[cp.Serial] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) UpsertDestSSHCert(_ context.Context, vault string, rec *store.SSHCertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	title := strings.TrimSpace(rec.ItemTitle)
	if title == "" {
		title = store.StableSSHDestTitle(rec.KeyID)
	}

	var existingKey string
	var existing *store.SSHCertRecord
	for k, c := range v.sshCerts {
		if c.NativeSSHItem != rec.NativeSSHItem {
			continue
		}
		if rec.ItemID != "" && c.ItemID == rec.ItemID {
			existingKey, existing = k, c
			break
		}
		if rec.ItemID == "" && strings.EqualFold(c.ItemTitle, title) {
			existingKey, existing = k, c
			break
		}
	}

	cp := cloneSSHCert(rec)
	if existing != nil {
		delete(v.sshCerts, existingKey)
		cp.ItemID = existing.ItemID
		cp.ItemTitle = title
	} else {
		cp.ItemID = s.nextItemIDLocked()
		cp.ItemTitle = title
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	v.sshCerts[cp.Serial] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) GetSSHCert(_ context.Context, vault, query string) (*store.SSHCertRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(query)
	if rec, ok := v.sshCerts[q]; ok {
		return cloneSSHCert(rec), nil
	}
	var matches []*store.SSHCertRecord
	for _, rec := range v.sshCerts {
		if strings.EqualFold(rec.KeyID, q) {
			matches = append(matches, rec)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("SSH certificate %q: %w", query, store.ErrNotFound)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("%w (%d matches for %q)", store.ErrAmbiguous, len(matches), query)
	}
	return cloneSSHCert(matches[0]), nil
}

func (s *Store) ListSSHCerts(_ context.Context, vault string, filter store.SSHCertFilter) ([]*store.SSHCertRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	now := filter.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var out []*store.SSHCertRecord
	for _, rec := range v.sshCerts {
		if filter.CAName != "" && !strings.EqualFold(rec.CAName, filter.CAName) {
			continue
		}
		if filter.Role != "" && !strings.EqualFold(rec.Role, filter.Role) {
			continue
		}
		if !store.MatchSSHFilter(rec, filter, now) {
			continue
		}
		cp := cloneSSHCert(rec)
		cp.PrivateKeyPEM = nil
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b *store.SSHCertRecord) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out, nil
}

func (s *Store) UpdateSSHCert(_ context.Context, vault string, rec *store.SSHCertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return err
	}
	existing, ok := v.sshCerts[rec.Serial]
	if !ok {
		return fmt.Errorf("SSH certificate %s: %w", rec.Serial, store.ErrNotFound)
	}
	cp := cloneSSHCert(rec)
	cp.ItemID = existing.ItemID
	cp.VaultID = existing.VaultID
	cp.VaultName = existing.VaultName
	cp.ItemTitle = existing.ItemTitle
	v.sshCerts[rec.Serial] = cp
	return nil
}

func (s *Store) SaveKRL(_ context.Context, vault string, rec *store.KRLRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v := s.ensureVaultLocked(vault)
	key := strings.ToLower(rec.CAName)
	cp := cloneKRL(rec)
	if existing, ok := v.krls[key]; ok {
		cp.ItemID = existing.ItemID
		cp.ItemTitle = existing.ItemTitle
	} else {
		cp.ItemID = s.nextItemIDLocked()
		cp.ItemTitle = "SSH KRL: " + cp.CAName
	}
	cp.VaultID = v.info.ID
	cp.VaultName = v.info.Title
	v.krls[key] = cp

	rec.ItemID = cp.ItemID
	rec.VaultID = cp.VaultID
	rec.VaultName = cp.VaultName
	rec.ItemTitle = cp.ItemTitle
	return nil
}

func (s *Store) GetKRL(_ context.Context, vault, caName string) (*store.KRLRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}
	rec, ok := v.krls[strings.ToLower(strings.TrimSpace(caName))]
	if !ok {
		return nil, fmt.Errorf("SSH KRL for CA %q: %w", caName, store.ErrNotFound)
	}
	return cloneKRL(rec), nil
}

// SetSecret registers a fixed secret reference value returned by ResolveSecret (for tests).
func (s *Store) SetSecret(ref, val string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[strings.TrimSpace(ref)] = val
}

func (s *Store) ArchiveItem(_ context.Context, vault, itemID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return err
	}
	for k, c := range v.x509CAs {
		if c.ItemID == itemID {
			delete(v.x509CAs, k)
			v.archived[itemID] = true
			return nil
		}
	}
	for k, c := range v.x509Certs {
		if c.ItemID == itemID {
			delete(v.x509Certs, k)
			v.archived[itemID] = true
			return nil
		}
	}
	for k, c := range v.crls {
		if c.ItemID == itemID {
			delete(v.crls, k)
			v.archived[itemID] = true
			return nil
		}
	}
	for k, c := range v.sshCAs {
		if c.ItemID == itemID {
			delete(v.sshCAs, k)
			v.archived[itemID] = true
			return nil
		}
	}
	for k, c := range v.sshCerts {
		if c.ItemID == itemID {
			delete(v.sshCerts, k)
			v.archived[itemID] = true
			return nil
		}
	}
	for k, c := range v.krls {
		if c.ItemID == itemID {
			delete(v.krls, k)
			v.archived[itemID] = true
			return nil
		}
	}
	return fmt.Errorf("item %q in vault %q: %w", itemID, vault, store.ErrNotFound)
}

func (s *Store) ResolveSecret(_ context.Context, secretRef string) (string, error) {
	ref := strings.TrimSpace(secretRef)
	if !strings.HasPrefix(ref, "op://") {
		return "", fmt.Errorf("invalid 1Password secret reference %q (must start with op://)", secretRef)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.secrets[ref]; ok {
		return v, nil
	}

	parts := strings.Split(strings.TrimPrefix(ref, "op://"), "/")
	if len(parts) < 3 {
		return "", fmt.Errorf("secret reference %q not found: %w", secretRef, store.ErrNotFound)
	}
	vaultName, itemName, fieldName := parts[0], parts[1], parts[len(parts)-1]
	v, err := s.findVaultLocked(vaultName)
	if err != nil {
		return "", err
	}
	normField := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fieldName), " ", "_"))
	for _, c := range v.x509Certs {
		if strings.EqualFold(c.ItemTitle, itemName) || c.ItemID == itemName {
			switch normField {
			case "certificate":
				return string(c.CertPEM), nil
			case "fullchain":
				return string(c.FullChainPEM), nil
			case "private_key":
				return string(c.PrivateKeyPEM), nil
			case "p12_passphrase":
				if c.PKCS12Passphrase == "" {
					return "", fmt.Errorf("secret reference %q: %w", secretRef, store.ErrNotFound)
				}
				return c.PKCS12Passphrase, nil
			}
		}
	}
	for _, c := range v.sshCerts {
		if strings.EqualFold(c.ItemTitle, itemName) || c.ItemID == itemName {
			switch normField {
			case "certificate":
				return c.CertAuthorized, nil
			case "private_key":
				return string(c.PrivateKeyPEM), nil
			}
		}
	}
	for _, c := range v.sshCAs {
		if strings.EqualFold(c.ItemTitle, itemName) || c.ItemID == itemName {
			switch normField {
			case "public_key":
				return c.PublicKey, nil
			case "private_key":
				return string(c.PrivateKeyPEM), nil
			}
		}
	}
	return "", fmt.Errorf("secret reference %q: %w", secretRef, store.ErrNotFound)
}

func (s *Store) MigrateVault(_ context.Context, vault string, dryRun bool) (*store.VaultMigrationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.findVaultLocked(vault)
	if err != nil {
		return nil, err
	}

	res := &store.VaultMigrationResult{
		Vault:   v.info.Title,
		Scanned: len(v.x509CAs) + len(v.x509Certs) + len(v.crls) + len(v.sshCAs) + len(v.sshCerts) + len(v.krls),
	}

	for _, rec := range v.x509CAs {
		if strings.EqualFold(rec.Role, "intermediate") && rec.IssuerName != "" && rec.IssuerItemID == "" {
			if issuer, ok := v.x509CAs[strings.ToLower(strings.TrimSpace(rec.IssuerName))]; ok {
				if !dryRun {
					rec.IssuerItemID = issuer.ItemID
					rec.IssuerVaultID = issuer.VaultID
				}
				res.Items = append(res.Items, store.MigratedItem{
					Kind:      "x509-ca",
					Vault:     v.info.Title,
					ItemID:    rec.ItemID,
					ItemTitle: rec.ItemTitle,
					Changes:   []string{"link Issuer CA Item reference"},
				})
			}
		}
	}

	for _, rec := range v.x509Certs {
		if rec.CAName != "" && rec.CAItemID == "" {
			if caRec, ok := v.x509CAs[strings.ToLower(strings.TrimSpace(rec.CAName))]; ok {
				if !dryRun {
					rec.CAItemID = caRec.ItemID
					rec.CAVaultID = caRec.VaultID
				}
				res.Items = append(res.Items, store.MigratedItem{
					Kind:      "x509-cert",
					Vault:     v.info.Title,
					ItemID:    rec.ItemID,
					ItemTitle: rec.ItemTitle,
					Changes:   []string{"link Issuer CA Item reference"},
				})
			}
		}
	}

	for _, rec := range v.crls {
		if rec.CAName != "" && rec.CAItemID == "" {
			if caRec, ok := v.x509CAs[strings.ToLower(strings.TrimSpace(rec.CAName))]; ok {
				if !dryRun {
					rec.CAItemID = caRec.ItemID
					rec.CAVaultID = caRec.VaultID
				}
				res.Items = append(res.Items, store.MigratedItem{
					Kind:      "x509-crl",
					Vault:     v.info.Title,
					ItemID:    rec.ItemID,
					ItemTitle: rec.ItemTitle,
					Changes:   []string{"link CA Item reference"},
				})
			}
		}
	}

	for _, rec := range v.sshCerts {
		if rec.CAName != "" && rec.CAItemID == "" {
			if caRec, ok := v.sshCAs[strings.ToLower(strings.TrimSpace(rec.CAName))]; ok {
				if !dryRun {
					rec.CAItemID = caRec.ItemID
					rec.CAVaultID = caRec.VaultID
				}
				res.Items = append(res.Items, store.MigratedItem{
					Kind:      "ssh-cert",
					Vault:     v.info.Title,
					ItemID:    rec.ItemID,
					ItemTitle: rec.ItemTitle,
					Changes:   []string{"link Issuer CA Item reference"},
				})
			}
		}
	}

	for _, rec := range v.krls {
		if rec.CAName != "" && rec.CAItemID == "" {
			if caRec, ok := v.sshCAs[strings.ToLower(strings.TrimSpace(rec.CAName))]; ok {
				if !dryRun {
					rec.CAItemID = caRec.ItemID
					rec.CAVaultID = caRec.VaultID
				}
				res.Items = append(res.Items, store.MigratedItem{
					Kind:      "ssh-krl",
					Vault:     v.info.Title,
					ItemID:    rec.ItemID,
					ItemTitle: rec.ItemTitle,
					Changes:   []string{"link CA Item reference"},
				})
			}
		}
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

func normalizeHexSerial(s string) string {
	clean := strings.TrimSpace(strings.ToLower(s))
	clean = strings.TrimPrefix(clean, "0x")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	return clean
}

func shortSerial(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}

func cloneX509CA(r *store.X509CARecord) *store.X509CARecord {
	cp := *r
	cp.CRLDistributionPoints = slices.Clone(r.CRLDistributionPoints)
	cp.OCSPServers = slices.Clone(r.OCSPServers)
	cp.CertPEM = bytes.Clone(r.CertPEM)
	cp.ChainPEM = bytes.Clone(r.ChainPEM)
	cp.PrivateKeyPEM = bytes.Clone(r.PrivateKeyPEM)
	if r.RevokedAt != nil {
		t := *r.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func cloneX509Cert(r *store.X509CertRecord) *store.X509CertRecord {
	cp := *r
	cp.SANs = slices.Clone(r.SANs)
	cp.CertPEM = bytes.Clone(r.CertPEM)
	cp.FullChainPEM = bytes.Clone(r.FullChainPEM)
	cp.PrivateKeyPEM = bytes.Clone(r.PrivateKeyPEM)
	cp.PKCS12 = bytes.Clone(r.PKCS12)
	if r.RevokedAt != nil {
		t := *r.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func cloneCRL(r *store.CRLRecord) *store.CRLRecord {
	cp := *r
	cp.CRLPEM = bytes.Clone(r.CRLPEM)
	return &cp
}

func cloneSSHCA(r *store.SSHCARecord) *store.SSHCARecord {
	cp := *r
	cp.PrivateKeyPEM = bytes.Clone(r.PrivateKeyPEM)
	return &cp
}

func cloneSSHCert(r *store.SSHCertRecord) *store.SSHCertRecord {
	cp := *r
	cp.Principals = slices.Clone(r.Principals)
	cp.Extensions = slices.Clone(r.Extensions)
	cp.SourceAddress = slices.Clone(r.SourceAddress)
	cp.Hosts = slices.Clone(r.Hosts)
	cp.PrivateKeyPEM = bytes.Clone(r.PrivateKeyPEM)
	if r.RevokedAt != nil {
		t := *r.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func cloneKRL(r *store.KRLRecord) *store.KRLRecord {
	cp := *r
	cp.KRLBytes = bytes.Clone(r.KRLBytes)
	return &cp
}
