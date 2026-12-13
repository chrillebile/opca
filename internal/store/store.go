package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrAmbiguous     = errors.New("multiple matching items found; specify serial number")
)

// CertStatus represents the lifecycle status of an issued certificate.
type CertStatus string

const (
	StatusActive  CertStatus = "active"
	StatusRevoked CertStatus = "revoked"
)

// VaultInfo describes a 1Password (or in-memory) vault.
type VaultInfo struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Description     string `json:"description,omitempty"`
	VaultType       string `json:"vault_type,omitempty"`
	ActiveItemCount uint32 `json:"active_item_count,omitempty"`
}

// MigratedItem describes a single 1Password item that needs or received schema upgrades.
type MigratedItem struct {
	Kind      string   `json:"kind"`
	Vault     string   `json:"vault"`
	ItemID    string   `json:"item_id"`
	ItemTitle string   `json:"item_title"`
	Changes   []string `json:"changes"`
}

// VaultMigrationResult summarizes schema migration for a single vault.
type VaultMigrationResult struct {
	Vault    string         `json:"vault"`
	Scanned  int            `json:"scanned"`
	Items    []MigratedItem `json:"items,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
}

// X509CARecord stores an X.509 Root or Intermediate CA.
type X509CARecord struct {
	ItemID                string     `json:"item_id,omitempty"`
	VaultID               string     `json:"vault_id,omitempty"`
	VaultName             string     `json:"vault_name,omitempty"`
	ItemTitle             string     `json:"item_title,omitempty"`
	Name                  string     `json:"name"`
	Role                  string     `json:"role"` // "root" or "intermediate"
	IssuerName            string     `json:"issuer_name,omitempty"`
	IssuerVault           string     `json:"issuer_vault,omitempty"`
	IssuerItemID          string     `json:"issuer_item_id,omitempty"`
	IssuerVaultID         string     `json:"-"`
	CommonName            string     `json:"common_name"`
	Serial                string     `json:"serial"`
	FingerprintSHA256     string     `json:"fingerprint_sha256"`
	KeyType               string     `json:"key_type"`
	NotBefore             time.Time  `json:"not_before"`
	NotAfter              time.Time  `json:"not_after"`
	CRLDistributionPoints []string   `json:"crl_distribution_points,omitempty"`
	OCSPServers           []string   `json:"ocsp_servers,omitempty"`
	CertPEM               []byte     `json:"-"`
	ChainPEM              []byte     `json:"-"`
	PrivateKeyPEM         []byte     `json:"-"`
	Status                CertStatus `json:"status,omitempty"`
	RevokedAt             *time.Time `json:"revoked_at,omitempty"`
	RevocationReason      string     `json:"revocation_reason,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
}

// X509CertRecord stores an issued X.509 leaf certificate (and optional private key).
type X509CertRecord struct {
	ItemID            string     `json:"item_id,omitempty"`
	VaultID           string     `json:"vault_id,omitempty"`
	VaultName         string     `json:"vault_name,omitempty"`
	ItemTitle         string     `json:"item_title,omitempty"`
	CommonName        string     `json:"common_name"`
	SANs              []string   `json:"sans,omitempty"`
	Profile           string     `json:"profile"`
	KeyType           string     `json:"key_type,omitempty"`
	CAName            string     `json:"ca_name"`
	CAVault           string     `json:"ca_vault,omitempty"`
	CAItemID          string     `json:"ca_item_id,omitempty"`
	CAVaultID         string     `json:"-"`
	Serial            string     `json:"serial"`
	FingerprintSHA256 string     `json:"fingerprint_sha256"`
	NotBefore         time.Time  `json:"not_before"`
	NotAfter          time.Time  `json:"not_after"`
	Status            CertStatus `json:"status"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevocationReason  string     `json:"revocation_reason,omitempty"`
	CertPEM           []byte     `json:"-"`
	FullChainPEM      []byte     `json:"-"`
	PrivateKeyPEM     []byte     `json:"-"`
	PKCS12            []byte     `json:"-"`
	PKCS12Passphrase  string     `json:"-"`
	DestVault         string     `json:"dest_vault,omitempty"`
	DestItemID        string     `json:"dest_item_id,omitempty"`
	DestItemTitle     string     `json:"dest_item_title,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// CRLRecord stores an X.509 Certificate Revocation List for a CA.
type CRLRecord struct {
	ItemID       string    `json:"item_id,omitempty"`
	VaultID      string    `json:"vault_id,omitempty"`
	VaultName    string    `json:"vault_name,omitempty"`
	ItemTitle    string    `json:"item_title,omitempty"`
	CAName       string    `json:"ca_name"`
	CAItemID     string    `json:"ca_item_id,omitempty"`
	CAVaultID    string    `json:"-"`
	CRLNumber    uint64    `json:"crl_number"`
	ThisUpdate   time.Time `json:"this_update"`
	NextUpdate   time.Time `json:"next_update"`
	RevokedCount int       `json:"revoked_count"`
	CRLPEM       []byte    `json:"-"`
}

// SSHCARecord stores an OpenSSH User or Host CA.
type SSHCARecord struct {
	ItemID            string    `json:"item_id,omitempty"`
	VaultID           string    `json:"vault_id,omitempty"`
	VaultName         string    `json:"vault_name,omitempty"`
	ItemTitle         string    `json:"item_title,omitempty"`
	Name              string    `json:"name"`
	Role              string    `json:"role"` // "user" or "host"
	KeyType           string    `json:"key_type"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	PublicKey         string    `json:"public_key"`
	PrivateKeyPEM     []byte    `json:"-"`
	CreatedAt         time.Time `json:"created_at"`
}

// SSHCertRecord stores a signed OpenSSH user or host certificate.
type SSHCertRecord struct {
	ItemID            string     `json:"item_id,omitempty"`
	VaultID           string     `json:"vault_id,omitempty"`
	VaultName         string     `json:"vault_name,omitempty"`
	ItemTitle         string     `json:"item_title,omitempty"`
	CAName            string     `json:"ca_name"`
	CAVault           string     `json:"ca_vault,omitempty"`
	CAItemID          string     `json:"ca_item_id,omitempty"`
	CAVaultID         string     `json:"-"`
	Role              string     `json:"role"`
	KeyType           string     `json:"key_type,omitempty"`
	KeyID             string     `json:"key_id"`
	Principals        []string   `json:"principals"`
	Serial            string     `json:"serial"`
	FingerprintSHA256 string     `json:"fingerprint_sha256"`
	Extensions        []string   `json:"extensions,omitempty"`
	ForceCommand      string     `json:"force_command,omitempty"`
	SourceAddress     []string   `json:"source_address,omitempty"`
	ValidAfter        time.Time  `json:"valid_after"`
	ValidBefore       time.Time  `json:"valid_before"`
	Status            CertStatus `json:"status"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevocationReason  string     `json:"revocation_reason,omitempty"`
	CertAuthorized    string     `json:"-"`
	PrivateKeyPEM     []byte     `json:"-"`
	NativeSSHItem     bool       `json:"native_ssh_item,omitempty"`
	Hosts             []string   `json:"hosts,omitempty"`
	DestVault         string     `json:"dest_vault,omitempty"`
	DestItemID        string     `json:"dest_item_id,omitempty"`
	DestItemTitle     string     `json:"dest_item_title,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// KRLRecord stores an OpenSSH binary Key Revocation List (KRL).
type KRLRecord struct {
	ItemID       string    `json:"item_id,omitempty"`
	VaultID      string    `json:"vault_id,omitempty"`
	VaultName    string    `json:"vault_name,omitempty"`
	ItemTitle    string    `json:"item_title,omitempty"`
	CAName       string    `json:"ca_name"`
	CAItemID     string    `json:"ca_item_id,omitempty"`
	CAVaultID    string    `json:"-"`
	Version      uint64    `json:"version"`
	GeneratedAt  time.Time `json:"generated_at"`
	Comment      string    `json:"comment,omitempty"`
	RevokedCount int       `json:"revoked_count"`
	KRLBytes     []byte    `json:"-"`
}

// X509CertFilter filters X.509 certificate queries.
type X509CertFilter struct {
	CAName         string
	Status         string // "", "active", "revoked", "expired", "expiring"
	ExpiringWithin time.Duration
	Now            time.Time
}

// SSHCertFilter filters SSH certificate queries.
type SSHCertFilter struct {
	CAName string
	Role   string
	Status string // "", "active", "revoked", "expired"
	Now    time.Time
}

// Store defines persistence operations for X.509 and SSH CA data.
type Store interface {
	ListVaults(ctx context.Context) ([]VaultInfo, error)

	// X.509 CAs
	SaveX509CA(ctx context.Context, vault string, rec *X509CARecord) error
	GetX509CA(ctx context.Context, vault, name string) (*X509CARecord, error)
	ListX509CAs(ctx context.Context, vault string) ([]*X509CARecord, error)
	UpdateX509CA(ctx context.Context, vault string, rec *X509CARecord) error

	// X.509 Leaf Certificates
	SaveX509Cert(ctx context.Context, vault string, rec *X509CertRecord) error
	UpsertDestX509Cert(ctx context.Context, vault string, rec *X509CertRecord) error
	GetX509Cert(ctx context.Context, vault, query string) (*X509CertRecord, error)
	ListX509Certs(ctx context.Context, vault string, filter X509CertFilter) ([]*X509CertRecord, error)
	UpdateX509Cert(ctx context.Context, vault string, rec *X509CertRecord) error

	// X.509 CRLs
	SaveCRL(ctx context.Context, vault string, rec *CRLRecord) error
	GetCRL(ctx context.Context, vault, caName string) (*CRLRecord, error)

	// SSH CAs
	SaveSSHCA(ctx context.Context, vault string, rec *SSHCARecord) error
	GetSSHCA(ctx context.Context, vault, name string) (*SSHCARecord, error)
	ListSSHCAs(ctx context.Context, vault string) ([]*SSHCARecord, error)

	// SSH Certificates
	SaveSSHCert(ctx context.Context, vault string, rec *SSHCertRecord) error
	UpsertDestSSHCert(ctx context.Context, vault string, rec *SSHCertRecord) error
	GetSSHCert(ctx context.Context, vault, query string) (*SSHCertRecord, error)
	ListSSHCerts(ctx context.Context, vault string, filter SSHCertFilter) ([]*SSHCertRecord, error)
	UpdateSSHCert(ctx context.Context, vault string, rec *SSHCertRecord) error

	// SSH KRLs
	SaveKRL(ctx context.Context, vault string, rec *KRLRecord) error
	GetKRL(ctx context.Context, vault, caName string) (*KRLRecord, error)

	// Lifecycle & Secrets
	ArchiveItem(ctx context.Context, vault, itemID string) error
	MigrateVault(ctx context.Context, vault string, dryRun bool) (*VaultMigrationResult, error)
	ResolveSecret(ctx context.Context, secretRef string) (string, error)
}

// StableX509DestTitle returns a deterministic, op://-safe title for a certificate
// stored in a destination vault so renewals update the item without breaking secret references.
func StableX509DestTitle(commonName string) string {
	return "TLS: " + sanitizeTitleSegment(commonName, "cert")
}

// StableSSHDestTitle returns a deterministic, op://-safe title for an SSH credential
// stored in a destination vault.
func StableSSHDestTitle(keyID string) string {
	return "SSH: " + sanitizeTitleSegment(keyID, "ssh-key")
}

func sanitizeTitleSegment(s, fallback string) string {
	clean := strings.NewReplacer("/", "_", "\\", "_", "\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
	if clean == "" {
		return fallback
	}
	return clean
}

// SecretRef formats a 1Password secret reference URI (`op://<vault>/<item>/<field>`).
func SecretRef(vaultNameOrID, itemTitleOrID, field string) string {
	v := strings.TrimSpace(vaultNameOrID)
	i := strings.TrimSpace(itemTitleOrID)
	f := strings.TrimSpace(field)
	if v == "" || i == "" || f == "" {
		return ""
	}
	return fmt.Sprintf("op://%s/%s/%s", v, i, f)
}

// NormalizeSSHHostURL normalizes a user-supplied SSH host bookmark into an ssh:// (or sftp://) URL
// suitable for 1Password SSH Bookmarks. Empty or scheme-only inputs return "".
func NormalizeSSHHostURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "ssh://"):
		rest := strings.TrimSpace(s[len("ssh://"):])
		if rest == "" {
			return ""
		}
		return "ssh://" + rest
	case strings.HasPrefix(lower, "sftp://"):
		rest := strings.TrimSpace(s[len("sftp://"):])
		if rest == "" {
			return ""
		}
		return "sftp://" + rest
	case strings.HasPrefix(lower, "ssh:"):
		rest := strings.TrimSpace(strings.TrimLeft(s[len("ssh:"):], "/"))
		if rest == "" {
			return ""
		}
		return "ssh://" + rest
	case strings.HasPrefix(lower, "sftp:"):
		rest := strings.TrimSpace(strings.TrimLeft(s[len("sftp:"):], "/"))
		if rest == "" {
			return ""
		}
		return "sftp://" + rest
	default:
		return "ssh://" + s
	}
}

// NormalizeSSHHosts normalizes and case-insensitively deduplicates SSH host bookmark entries.
func NormalizeSSHHosts(hosts []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		norm := NormalizeSSHHostURL(raw)
		if norm == "" {
			continue
		}
		key := strings.ToLower(norm)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// MatchX509Filter evaluates status and expiry filters for X.509 certificates.
func MatchX509Filter(rec *X509CertRecord, filter X509CertFilter, now time.Time) bool {
	switch strings.ToLower(strings.TrimSpace(filter.Status)) {
	case "":
		return true
	case "active":
		return rec.Status == StatusActive && rec.NotAfter.After(now)
	case "revoked":
		return rec.Status == StatusRevoked
	case "expired":
		return rec.Status == StatusActive && !rec.NotAfter.After(now)
	case "expiring":
		if rec.Status != StatusActive || !rec.NotAfter.After(now) {
			return false
		}
		within := filter.ExpiringWithin
		if within <= 0 {
			within = 30 * 24 * time.Hour
		}
		return !rec.NotAfter.After(now.Add(within))
	default:
		return false
	}
}

// MatchSSHFilter evaluates status filters for SSH certificates.
func MatchSSHFilter(rec *SSHCertRecord, filter SSHCertFilter, now time.Time) bool {
	switch strings.ToLower(strings.TrimSpace(filter.Status)) {
	case "":
		return true
	case "active":
		return rec.Status == StatusActive && rec.ValidBefore.After(now)
	case "revoked":
		return rec.Status == StatusRevoked
	case "expired":
		return rec.Status == StatusActive && !rec.ValidBefore.After(now)
	default:
		return false
	}
}
