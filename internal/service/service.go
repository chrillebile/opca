package service

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
)

// Service coordinates X.509 and OpenSSH CA workflows across crypto engines and storage.
type Service struct {
	Store store.Store
	Now   func() time.Time
}

// New creates a Service backed by s.
func New(s store.Store) *Service {
	return &Service{
		Store: s,
		Now:   func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// --- X.509 Requests & Results ---

type InitRootRequest struct {
	Name                  string
	Vault                 string
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	Country               string
	KeyType               ca.KeyType
	TTL                   time.Duration
	MaxPathLen            *int
	CRLDistributionPoints []string
	OCSPServers           []string
}

type InitIntermediateRequest struct {
	Name                  string
	Vault                 string
	IssuerName            string
	IssuerVault           string
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	Country               string
	KeyType               ca.KeyType
	TTL                   time.Duration
	MaxPathLen            *int
	PermittedDNSDomains   []string
	ExcludedDNSDomains    []string
	PermittedCIDRs        []string
	ExcludedCIDRs         []string
	CRLDistributionPoints []string
	OCSPServers           []string
}

type X509CAResult struct {
	Record  *store.X509CARecord `json:"record"`
	KeyRef  string              `json:"key_ref,omitempty"`
	CertRef string              `json:"cert_ref,omitempty"`
}

type IssueCertRequest struct {
	Vault                 string
	DestVault             string
	DestItemID            string
	DestItemTitle         string
	AllowRootLeaf         bool
	CAName                string
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	KeyType               ca.KeyType
	Profile               ca.Profile
	SANs                  ca.SANSet
	TTL                   time.Duration
	CRLDistributionPoints []string
	OCSPServers           []string
	StorePKCS12           bool
	PKCS12Passphrase      string
	PKCS12EmptyPass       bool
}

type SignCSRRequest struct {
	Vault                 string
	DestVault             string
	DestItemID            string
	DestItemTitle         string
	AllowRootLeaf         bool
	AllowWeakKey          bool
	CAName                string
	CSRPEM                []byte
	CommonName            string
	Profile               ca.Profile
	SANs                  ca.SANSet
	HasSANOverride        bool
	TTL                   time.Duration
	CRLDistributionPoints []string
	OCSPServers           []string
	StorePKCS12           bool
	PKCS12Passphrase      string
	PKCS12EmptyPass       bool
}

type RenewCertRequest struct {
	Vault            string
	DestVault        string
	AllowRootLeaf    bool
	AllowWeakKey     bool
	Query            string
	TTL              time.Duration
	CSRPEM           []byte
	RevokeOld        bool
	StorePKCS12      bool
	PKCS12Passphrase string
	PKCS12EmptyPass  bool
	HasPKCS12Pass    bool
}

type RevokeCertRequest struct {
	Vault     string
	Query     string
	Reason    ca.RevocationReason
	UpdateCRL bool
}

type RevokeX509Result struct {
	Record      *store.X509CertRecord `json:"record"`
	CRL         *store.CRLRecord      `json:"crl,omitempty"`
	DestWarning string                `json:"dest_warning,omitempty"`
}

type RevokeCARequest struct {
	Vault     string
	RootVault string
	CAName    string
	Reason    ca.RevocationReason
	UpdateCRL bool
}

type RevokeCAResult struct {
	Record *store.X509CARecord `json:"record"`
	CRL    *store.CRLRecord    `json:"crl,omitempty"`
}

type PruneRequest struct {
	X509Vault   string
	SSHVault    string
	OlderThan   time.Duration
	DryRun      bool
	IncludeX509 bool
	IncludeSSH  bool
}

type PrunedItem struct {
	Kind       string    `json:"kind"`
	Vault      string    `json:"vault"`
	ItemID     string    `json:"item_id"`
	ItemTitle  string    `json:"item_title"`
	Identifier string    `json:"identifier"`
	ExpiredAt  time.Time `json:"expired_at"`
}

type PruneResult struct {
	DryRun   bool         `json:"dry_run"`
	Cutoff   time.Time    `json:"cutoff"`
	Items    []PrunedItem `json:"items"`
	Warnings []string     `json:"warnings,omitempty"`
}

type MigrateRequest struct {
	Vaults []string
	DryRun bool
}

type MigrateResult struct {
	DryRun   bool                 `json:"dry_run"`
	Vaults   []string             `json:"vaults"`
	Scanned  int                  `json:"scanned"`
	Items    []store.MigratedItem `json:"items"`
	Warnings []string             `json:"warnings,omitempty"`
}

type X509CertResult struct {
	Record           *store.X509CertRecord `json:"record"`
	CertPEM          []byte                `json:"-"`
	FullChainPEM     []byte                `json:"-"`
	KeyPEM           []byte                `json:"-"`
	PKCS12           []byte                `json:"-"`
	PKCS12Passphrase string                `json:"-"`
	KeyRef           string                `json:"key_ref,omitempty"`
	CertRef          string                `json:"cert_ref,omitempty"`
	FullChainRef     string                `json:"fullchain_ref,omitempty"`
	PKCS12PassRef    string                `json:"p12_pass_ref,omitempty"`
}

type GenerateCRLRequest struct {
	Vault     string
	CAName    string
	TTL       time.Duration
	SubVaults []string
}

type VerifyCertRequest struct {
	Vault     string
	RootVault string
	CAName    string
	CertPEM   []byte
	DNSName   string
	CheckCRL  bool
}

type VerifyCertResult struct {
	Valid      bool   `json:"valid"`
	CommonName string `json:"common_name"`
	Serial     string `json:"serial"`
	CAName     string `json:"ca_name"`
	CheckedCRL bool   `json:"checked_crl"`
	ChainDepth int    `json:"chain_depth"`
}

// InitRootCA creates and persists a new self-signed X.509 Root CA.
func (s *Service) InitRootCA(ctx context.Context, req InitRootRequest) (*X509CAResult, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("CA name is required")
	}
	now := s.now()
	res, err := ca.CreateRootCA(ca.RootParams{
		CommonName:            req.CommonName,
		Organization:          req.Organization,
		OrganizationalUnit:    req.OrganizationalUnit,
		Country:               req.Country,
		KeyType:               req.KeyType,
		TTL:                   req.TTL,
		MaxPathLen:            req.MaxPathLen,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		Now:                   now,
	})
	if err != nil {
		return nil, err
	}
	defer clear(res.KeyPEM)

	kt := req.KeyType
	if kt == "" {
		kt = ca.KeyTypeECDSAP384
	}
	rec := &store.X509CARecord{
		Name:                  strings.TrimSpace(req.Name),
		Role:                  "root",
		CommonName:            res.Certificate.Subject.CommonName,
		Serial:                res.Serial,
		FingerprintSHA256:     res.Fingerprint,
		KeyType:               string(kt),
		NotBefore:             res.Certificate.NotBefore.UTC(),
		NotAfter:              res.Certificate.NotAfter.UTC(),
		CRLDistributionPoints: res.Certificate.CRLDistributionPoints,
		OCSPServers:           res.Certificate.OCSPServer,
		CertPEM:               res.CertPEM,
		ChainPEM:              res.ChainPEM,
		PrivateKeyPEM:         res.KeyPEM,
		Status:                store.StatusActive,
		CreatedAt:             now,
	}
	if err := s.Store.SaveX509CA(ctx, req.Vault, rec); err != nil {
		return nil, err
	}
	rec.PrivateKeyPEM = nil
	return &X509CAResult{
		Record:  rec,
		KeyRef:  store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"),
		CertRef: store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"),
	}, nil
}

// InitIntermediateCA creates and persists a new X.509 Intermediate CA signed by IssuerName.
func (s *Service) InitIntermediateCA(ctx context.Context, req InitIntermediateRequest) (*X509CAResult, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("intermediate CA name is required")
	}
	if strings.TrimSpace(req.IssuerName) == "" {
		return nil, fmt.Errorf("issuing CA name (--issuer) is required")
	}
	issuerVault := req.IssuerVault
	if issuerVault == "" {
		issuerVault = req.Vault
	}
	issuerRec, err := s.Store.GetX509CA(ctx, issuerVault, req.IssuerName)
	if err != nil {
		return nil, fmt.Errorf("load issuing CA %q: %w", req.IssuerName, err)
	}
	defer clear(issuerRec.PrivateKeyPEM)
	if issuerRec.Status == store.StatusRevoked {
		return nil, fmt.Errorf("issuing CA %q has been revoked", req.IssuerName)
	}

	issuerCert, err := ca.ParseCertPEM(issuerRec.CertPEM)
	if err != nil {
		return nil, err
	}
	issuerKey, err := ca.ParsePrivateKeyPEM(issuerRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	now := s.now()
	res, err := ca.CreateIntermediateCA(ca.IntermediateParams{
		CommonName:            req.CommonName,
		Organization:          req.Organization,
		OrganizationalUnit:    req.OrganizationalUnit,
		Country:               req.Country,
		KeyType:               req.KeyType,
		TTL:                   req.TTL,
		MaxPathLen:            req.MaxPathLen,
		PermittedDNSDomains:   req.PermittedDNSDomains,
		ExcludedDNSDomains:    req.ExcludedDNSDomains,
		PermittedCIDRs:        req.PermittedCIDRs,
		ExcludedCIDRs:         req.ExcludedCIDRs,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		Now:                   now,
	}, issuerCert, issuerKey, issuerRec.ChainPEM)
	if err != nil {
		return nil, err
	}
	defer clear(res.KeyPEM)

	kt := req.KeyType
	if kt == "" {
		kt = ca.KeyTypeECDSAP256
	}
	rec := &store.X509CARecord{
		Name:                  strings.TrimSpace(req.Name),
		Role:                  "intermediate",
		IssuerName:            issuerRec.Name,
		IssuerVault:           issuerRec.VaultName,
		IssuerItemID:          issuerRec.ItemID,
		IssuerVaultID:         issuerRec.VaultID,
		CommonName:            res.Certificate.Subject.CommonName,
		Serial:                res.Serial,
		FingerprintSHA256:     res.Fingerprint,
		KeyType:               string(kt),
		NotBefore:             res.Certificate.NotBefore.UTC(),
		NotAfter:              res.Certificate.NotAfter.UTC(),
		CRLDistributionPoints: res.Certificate.CRLDistributionPoints,
		OCSPServers:           res.Certificate.OCSPServer,
		CertPEM:               res.CertPEM,
		ChainPEM:              res.ChainPEM,
		PrivateKeyPEM:         res.KeyPEM,
		Status:                store.StatusActive,
		CreatedAt:             now,
	}
	if err := s.Store.SaveX509CA(ctx, req.Vault, rec); err != nil {
		return nil, err
	}
	rec.PrivateKeyPEM = nil
	return &X509CAResult{
		Record:  rec,
		KeyRef:  store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"),
		CertRef: store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"),
	}, nil
}

// RevokeX509CA revokes an Intermediate CA and optionally rebuilds its issuing CA's CRL.
func (s *Service) RevokeX509CA(ctx context.Context, req RevokeCARequest) (*RevokeCAResult, error) {
	reason, _, err := ca.ParseRevocationReason(string(req.Reason))
	if err != nil {
		return nil, err
	}
	rec, err := s.Store.GetX509CA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, err
	}
	clear(rec.PrivateKeyPEM)
	rec.PrivateKeyPEM = nil

	if !strings.EqualFold(rec.Role, "intermediate") {
		return nil, fmt.Errorf("only intermediate CAs can be revoked via CRL (CA %q has role %q)", rec.Name, rec.Role)
	}
	if rec.Status == store.StatusRevoked {
		return nil, fmt.Errorf("CA %q is already revoked (reason: %s)", rec.Name, rec.RevocationReason)
	}
	now := s.now()
	rec.Status = store.StatusRevoked
	rec.RevokedAt = &now
	rec.RevocationReason = string(reason)
	if err := s.Store.UpdateX509CA(ctx, req.Vault, rec); err != nil {
		return nil, err
	}

	res := &RevokeCAResult{Record: rec}
	if req.UpdateCRL {
		if strings.TrimSpace(rec.IssuerName) == "" {
			return nil, fmt.Errorf("revoked CA %q has no recorded issuer name for CRL generation", rec.Name)
		}
		issuerVault := rec.IssuerVault
		if issuerVault == "" {
			issuerVault = req.RootVault
		}
		if issuerVault == "" {
			issuerVault = req.Vault
		}
		crlRec, err := s.GenerateCRL(ctx, GenerateCRLRequest{
			Vault:     issuerVault,
			CAName:    rec.IssuerName,
			SubVaults: []string{req.Vault},
		})
		if err != nil {
			return nil, fmt.Errorf("revoked CA %q, failed to rebuild issuer CRL: %w", rec.Name, err)
		}
		res.CRL = crlRec
	}
	return res, nil
}

func (s *Service) ListX509CAs(ctx context.Context, vault string) ([]*store.X509CARecord, error) {
	return s.Store.ListX509CAs(ctx, vault)
}

func (s *Service) GetX509CA(ctx context.Context, vault, name string) (*store.X509CARecord, error) {
	rec, err := s.Store.GetX509CA(ctx, vault, name)
	if err != nil {
		return nil, err
	}
	// Never leak CA private keys from read/export queries.
	clear(rec.PrivateKeyPEM)
	rec.PrivateKeyPEM = nil
	return rec, nil
}

// IssueX509Cert generates a new keypair and issues a leaf certificate signed by CAName.
func (s *Service) IssueX509Cert(ctx context.Context, req IssueCertRequest) (*X509CertResult, error) {
	caRec, err := s.Store.GetX509CA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, fmt.Errorf("load CA %q: %w", req.CAName, err)
	}
	defer clear(caRec.PrivateKeyPEM)
	if caRec.Status == store.StatusRevoked {
		return nil, fmt.Errorf("issuing CA %q has been revoked", caRec.Name)
	}
	if strings.EqualFold(caRec.Role, "root") && !req.AllowRootLeaf {
		return nil, fmt.Errorf("refusing to sign leaf certificate directly from Root CA %q; use an Intermediate CA or pass --allow-root-leaf", caRec.Name)
	}

	caCert, err := ca.ParseCertPEM(caRec.CertPEM)
	if err != nil {
		return nil, err
	}
	caKey, err := ca.ParsePrivateKeyPEM(caRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	now := s.now()
	res, err := ca.IssueLeafCert(ca.LeafParams{
		CommonName:            req.CommonName,
		Organization:          req.Organization,
		OrganizationalUnit:    req.OrganizationalUnit,
		KeyType:               req.KeyType,
		Profile:               req.Profile,
		SANs:                  req.SANs,
		TTL:                   req.TTL,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		Now:                   now,
	}, caCert, caKey, caRec.ChainPEM)
	if err != nil {
		return nil, err
	}

	kt := req.KeyType
	if kt == "" {
		kt = ca.KeyTypeECDSAP256
	}
	profile := req.Profile
	if profile == "" {
		profile = ca.ProfileServer
	}

	var p12Bytes []byte
	var p12Pass string
	if req.StorePKCS12 {
		p12Pass = req.PKCS12Passphrase
		if req.PKCS12EmptyPass {
			p12Pass = ""
		} else if p12Pass == "" {
			var gErr error
			p12Pass, gErr = ca.GeneratePKCS12Passphrase()
			if gErr != nil {
				return nil, gErr
			}
		}
		var pErr error
		p12Bytes, pErr = ca.EncodePKCS12(res.CertPEM, res.KeyPEM, res.FullChain, p12Pass)
		if pErr != nil {
			return nil, pErr
		}
	}

	return s.persistX509Leaf(ctx, req.Vault, req.DestVault, req.DestItemID, req.DestItemTitle, caRec, res, string(kt), string(profile), req.SANs.Strings(), p12Bytes, p12Pass, now)
}

// SignCSR validates and signs a PEM-encoded CSR using CAName.
func (s *Service) SignCSR(ctx context.Context, req SignCSRRequest) (*X509CertResult, error) {
	caRec, err := s.Store.GetX509CA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, fmt.Errorf("load CA %q: %w", req.CAName, err)
	}
	defer clear(caRec.PrivateKeyPEM)
	if caRec.Status == store.StatusRevoked {
		return nil, fmt.Errorf("issuing CA %q has been revoked", caRec.Name)
	}
	if strings.EqualFold(caRec.Role, "root") && !req.AllowRootLeaf {
		return nil, fmt.Errorf("refusing to sign leaf certificate directly from Root CA %q; use an Intermediate CA or pass --allow-root-leaf", caRec.Name)
	}

	caCert, err := ca.ParseCertPEM(caRec.CertPEM)
	if err != nil {
		return nil, err
	}
	caKey, err := ca.ParsePrivateKeyPEM(caRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	now := s.now()
	res, err := ca.SignCSR(ca.CSRParams{
		CommonName:            req.CommonName,
		Profile:               req.Profile,
		SANs:                  req.SANs,
		HasSANOverride:        req.HasSANOverride,
		TTL:                   req.TTL,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPServers:           req.OCSPServers,
		AllowWeakKey:          req.AllowWeakKey,
		Now:                   now,
	}, req.CSRPEM, caCert, caKey, caRec.ChainPEM)
	if err != nil {
		return nil, err
	}

	profile := req.Profile
	if profile == "" {
		profile = ca.ProfileServer
	}
	kt := string(ca.KeyTypeOf(res.Certificate.PublicKey))
	sanSet := ca.SANSet{
		DNSNames:       res.Certificate.DNSNames,
		IPAddresses:    res.Certificate.IPAddresses,
		EmailAddresses: res.Certificate.EmailAddresses,
		URIs:           res.Certificate.URIs,
	}

	return s.persistX509Leaf(ctx, req.Vault, req.DestVault, req.DestItemID, req.DestItemTitle, caRec, res, kt, string(profile), sanSet.Strings(), nil, "", now)
}

func (s *Service) persistX509Leaf(
	ctx context.Context,
	caVault string,
	destVault string,
	destItemID string,
	destItemTitle string,
	caRec *store.X509CARecord,
	res *ca.CertResult,
	keyType string,
	profile string,
	sans []string,
	p12Bytes []byte,
	p12Pass string,
	now time.Time,
) (*X509CertResult, error) {
	ledgerRec := &store.X509CertRecord{
		CommonName:        res.Certificate.Subject.CommonName,
		SANs:              sans,
		Profile:           profile,
		KeyType:           keyType,
		CAName:            caRec.Name,
		CAVault:           caRec.VaultName,
		CAItemID:          caRec.ItemID,
		CAVaultID:         caRec.VaultID,
		Serial:            res.Serial,
		FingerprintSHA256: res.Fingerprint,
		NotBefore:         res.Certificate.NotBefore.UTC(),
		NotAfter:          res.Certificate.NotAfter.UTC(),
		Status:            store.StatusActive,
		CertPEM:           res.CertPEM,
		FullChainPEM:      res.FullChain,
		CreatedAt:         now,
	}

	targetVault := strings.TrimSpace(destVault)
	if targetVault == "" || strings.EqualFold(targetVault, caVault) || strings.EqualFold(targetVault, caRec.VaultName) || strings.EqualFold(targetVault, caRec.VaultID) {
		ledgerRec.PrivateKeyPEM = res.KeyPEM
		ledgerRec.PKCS12 = p12Bytes
		ledgerRec.PKCS12Passphrase = p12Pass
		if err := s.Store.SaveX509Cert(ctx, caVault, ledgerRec); err != nil {
			return nil, err
		}
		ledgerRec.PrivateKeyPEM = nil
		ledgerRec.PKCS12 = nil
		ledgerRec.PKCS12Passphrase = ""
		var keyRef string
		if len(res.KeyPEM) > 0 {
			keyRef = store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "private_key")
		}
		var p12PassRef string
		if p12Pass != "" {
			p12PassRef = store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "p12_passphrase")
		}
		return &X509CertResult{
			Record:           ledgerRec,
			CertPEM:          res.CertPEM,
			FullChainPEM:     res.FullChain,
			KeyPEM:           res.KeyPEM,
			PKCS12:           p12Bytes,
			PKCS12Passphrase: p12Pass,
			KeyRef:           keyRef,
			CertRef:          store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "certificate"),
			FullChainRef:     store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "fullchain"),
			PKCS12PassRef:    p12PassRef,
		}, nil
	}

	appRec := *ledgerRec
	appRec.ItemID = strings.TrimSpace(destItemID)
	appRec.ItemTitle = strings.TrimSpace(destItemTitle)
	if appRec.ItemTitle == "" {
		appRec.ItemTitle = store.StableX509DestTitle(res.Certificate.Subject.CommonName)
	}
	appRec.VaultID = ""
	appRec.VaultName = ""
	appRec.PrivateKeyPEM = res.KeyPEM
	appRec.PKCS12 = p12Bytes
	appRec.PKCS12Passphrase = p12Pass
	if err := s.Store.UpsertDestX509Cert(ctx, targetVault, &appRec); err != nil {
		return nil, fmt.Errorf("save certificate in destination vault %q: %w", targetVault, err)
	}
	appRec.PrivateKeyPEM = nil
	appRec.PKCS12 = nil
	appRec.PKCS12Passphrase = ""

	ledgerRec.DestVault = appRec.VaultName
	ledgerRec.DestItemID = appRec.ItemID
	ledgerRec.DestItemTitle = appRec.ItemTitle
	if err := s.Store.SaveX509Cert(ctx, caVault, ledgerRec); err != nil {
		return nil, fmt.Errorf("saved destination certificate in %q, failed to save CA ledger in %q: %w", appRec.VaultName, caRec.VaultName, err)
	}
	var keyRef string
	if len(res.KeyPEM) > 0 {
		keyRef = store.SecretRef(appRec.VaultName, appRec.ItemTitle, "private_key")
	}
	var p12PassRef string
	if p12Pass != "" {
		p12PassRef = store.SecretRef(appRec.VaultName, appRec.ItemTitle, "p12_passphrase")
	}
	return &X509CertResult{
		Record:           &appRec,
		CertPEM:          res.CertPEM,
		FullChainPEM:     res.FullChain,
		KeyPEM:           res.KeyPEM,
		PKCS12:           p12Bytes,
		PKCS12Passphrase: p12Pass,
		KeyRef:           keyRef,
		CertRef:          store.SecretRef(appRec.VaultName, appRec.ItemTitle, "certificate"),
		FullChainRef:     store.SecretRef(appRec.VaultName, appRec.ItemTitle, "fullchain"),
		PKCS12PassRef:    p12PassRef,
	}, nil
}

func (s *Service) ListX509Certs(ctx context.Context, vault string, filter store.X509CertFilter) ([]*store.X509CertRecord, error) {
	if filter.Now.IsZero() {
		filter.Now = s.now()
	}
	return s.Store.ListX509Certs(ctx, vault, filter)
}

func (s *Service) GetX509Cert(ctx context.Context, vault, query string) (*store.X509CertRecord, error) {
	return s.Store.GetX509Cert(ctx, vault, query)
}

// RenewX509Cert issues a fresh certificate matching an existing certificate's metadata and optionally revokes the old one.
func (s *Service) RenewX509Cert(ctx context.Context, req RenewCertRequest) (*X509CertResult, error) {
	oldRec, err := s.Store.GetX509Cert(ctx, req.Vault, req.Query)
	if err != nil {
		return nil, err
	}
	clear(oldRec.PrivateKeyPEM)
	oldRec.PrivateKeyPEM = nil

	profile, err := ca.ParseProfile(oldRec.Profile)
	if err != nil {
		profile = ca.ProfileServer
	}
	var sans ca.SANSet
	if len(oldRec.CertPEM) > 0 {
		if oldCert, pErr := ca.ParseCertPEM(oldRec.CertPEM); pErr == nil {
			sans = ca.SANSet{
				DNSNames:       oldCert.DNSNames,
				IPAddresses:    oldCert.IPAddresses,
				EmailAddresses: oldCert.EmailAddresses,
				URIs:           oldCert.URIs,
			}
		} else {
			sans, err = ca.ParseSANs(oldRec.SANs)
			if err != nil {
				return nil, err
			}
		}
	} else {
		sans, err = ca.ParseSANs(oldRec.SANs)
		if err != nil {
			return nil, err
		}
	}
	ttl := req.TTL
	if ttl <= 0 && !oldRec.NotAfter.IsZero() && !oldRec.NotBefore.IsZero() {
		ttl = oldRec.NotAfter.Sub(oldRec.NotBefore)
	}

	destVault := strings.TrimSpace(req.DestVault)
	if destVault == "" && oldRec.DestVault != "" {
		destVault = oldRec.DestVault
	}
	var destItemID, destItemTitle string
	if destVault != "" && strings.EqualFold(destVault, oldRec.DestVault) {
		destItemID = oldRec.DestItemID
		destItemTitle = oldRec.DestItemTitle
	}

	var out *X509CertResult
	if len(req.CSRPEM) > 0 {
		if req.StorePKCS12 {
			return nil, fmt.Errorf("--store-p12 cannot be used with --csr because no private key is available")
		}
		out, err = s.SignCSR(ctx, SignCSRRequest{
			Vault:          req.Vault,
			DestVault:      destVault,
			DestItemID:     destItemID,
			DestItemTitle:  destItemTitle,
			AllowRootLeaf:  req.AllowRootLeaf,
			AllowWeakKey:   req.AllowWeakKey,
			CAName:         oldRec.CAName,
			CSRPEM:         req.CSRPEM,
			CommonName:     oldRec.CommonName,
			Profile:        profile,
			SANs:           sans,
			HasSANOverride: sans.Count() > 0,
			TTL:            ttl,
		})
	} else {
		kt, ktErr := ca.ParseKeyType(oldRec.KeyType)
		if ktErr != nil {
			kt = ca.KeyTypeECDSAP256
		}
		savedPass := oldRec.PKCS12Passphrase
		if savedPass == "" && oldRec.DestVault != "" && oldRec.DestItemTitle != "" {
			if resolved, rErr := s.Store.ResolveSecret(ctx, store.SecretRef(oldRec.DestVault, oldRec.DestItemTitle, "p12_passphrase")); rErr == nil {
				savedPass = resolved
			}
		}
		storeP12 := req.StorePKCS12 || savedPass != ""
		p12Pass := req.PKCS12Passphrase
		p12Empty := req.PKCS12EmptyPass
		if storeP12 && !req.HasPKCS12Pass && !req.PKCS12EmptyPass && savedPass != "" {
			p12Pass = savedPass
		}
		out, err = s.IssueX509Cert(ctx, IssueCertRequest{
			Vault:            req.Vault,
			DestVault:        destVault,
			DestItemID:       destItemID,
			DestItemTitle:    destItemTitle,
			AllowRootLeaf:    req.AllowRootLeaf,
			CAName:           oldRec.CAName,
			CommonName:       oldRec.CommonName,
			KeyType:          kt,
			Profile:          profile,
			SANs:             sans,
			TTL:              ttl,
			StorePKCS12:      storeP12,
			PKCS12Passphrase: p12Pass,
			PKCS12EmptyPass:  p12Empty,
		})
	}
	if err != nil {
		return nil, err
	}

	if req.RevokeOld && oldRec.Status != store.StatusRevoked {
		if _, revErr := s.RevokeX509Cert(ctx, RevokeCertRequest{
			Vault:  req.Vault,
			Query:  oldRec.Serial,
			Reason: ca.ReasonSuperseded,
		}); revErr != nil {
			return nil, fmt.Errorf("issued renewed certificate %s, but failed to revoke old certificate %s: %w", out.Record.Serial, oldRec.Serial, revErr)
		}
	}
	return out, nil
}

// RevokeX509Cert marks a certificate as revoked in the CA ledger, best-effort updates
// any matching copy in DestVault, and optionally rebuilds the CRL.
func (s *Service) RevokeX509Cert(ctx context.Context, req RevokeCertRequest) (*RevokeX509Result, error) {
	reason, _, err := ca.ParseRevocationReason(string(req.Reason))
	if err != nil {
		return nil, err
	}
	rec, err := s.Store.GetX509Cert(ctx, req.Vault, req.Query)
	if err != nil {
		return nil, err
	}
	clear(rec.PrivateKeyPEM)
	rec.PrivateKeyPEM = nil

	if rec.Status == store.StatusRevoked {
		return &RevokeX509Result{Record: rec}, fmt.Errorf("certificate %s is already revoked (reason: %s)", rec.Serial, rec.RevocationReason)
	}
	now := s.now()
	rec.Status = store.StatusRevoked
	rec.RevokedAt = &now
	rec.RevocationReason = string(reason)
	if err := s.Store.UpdateX509Cert(ctx, req.Vault, rec); err != nil {
		return nil, err
	}

	res := &RevokeX509Result{Record: rec}
	if rec.DestVault != "" {
		destRec, dErr := s.Store.GetX509Cert(ctx, rec.DestVault, rec.Serial)
		if dErr == nil {
			clear(destRec.PrivateKeyPEM)
			destRec.PrivateKeyPEM = nil
			if destRec.Serial == rec.Serial && destRec.Status != store.StatusRevoked {
				destRec.Status = store.StatusRevoked
				destRec.RevokedAt = &now
				destRec.RevocationReason = string(reason)
				if uErr := s.Store.UpdateX509Cert(ctx, rec.DestVault, destRec); uErr != nil {
					res.DestWarning = fmt.Sprintf("revoked CA ledger, but failed to update destination item in %q: %v", rec.DestVault, uErr)
				}
			}
		} else if !errors.Is(dErr, store.ErrNotFound) {
			res.DestWarning = fmt.Sprintf("revoked CA ledger, but could not inspect destination item in %q: %v", rec.DestVault, dErr)
		}
	}

	if req.UpdateCRL {
		crlRec, cErr := s.GenerateCRL(ctx, GenerateCRLRequest{
			Vault:  req.Vault,
			CAName: rec.CAName,
		})
		if cErr != nil {
			return nil, fmt.Errorf("revoked certificate %s, failed to rebuild CRL: %w", rec.Serial, cErr)
		}
		res.CRL = crlRec
	}
	return res, nil
}

// GenerateCRL builds and persists a freshly signed X.509 CRL for CAName.
func (s *Service) GenerateCRL(ctx context.Context, req GenerateCRLRequest) (*store.CRLRecord, error) {
	caRec, err := s.Store.GetX509CA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, fmt.Errorf("load CA %q: %w", req.CAName, err)
	}
	defer clear(caRec.PrivateKeyPEM)

	caCert, err := ca.ParseCertPEM(caRec.CertPEM)
	if err != nil {
		return nil, err
	}
	caKey, err := ca.ParsePrivateKeyPEM(caRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	revoked, err := s.Store.ListX509Certs(ctx, req.Vault, store.X509CertFilter{
		CAName: caRec.Name,
		Status: "revoked",
	})
	if err != nil {
		return nil, err
	}

	var crlNumber uint64 = 1
	prev, err := s.Store.GetCRL(ctx, req.Vault, caRec.Name)
	if err == nil {
		crlNumber = prev.CRLNumber + 1
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("load previous CRL for %q: %w", caRec.Name, err)
	}

	now := s.now()
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	seenSerials := make(map[string]struct{}, len(revoked))
	for _, r := range revoked {
		entry, ok := revocationEntry(r.Serial, r.RevocationReason, r.RevokedAt, now)
		if !ok {
			continue
		}
		seenSerials[entry.SerialNumber.String()] = struct{}{}
		entries = append(entries, entry)
	}

	caVaults := append([]string{req.Vault}, req.SubVaults...)
	seenVaults := make(map[string]struct{}, len(caVaults))
	for _, v := range caVaults {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, done := seenVaults[key]; done {
			continue
		}
		seenVaults[key] = struct{}{}

		subCAs, err := s.Store.ListX509CAs(ctx, trimmed)
		if err != nil {
			return nil, err
		}
		for _, sub := range subCAs {
			if sub.Status != store.StatusRevoked || !strings.EqualFold(sub.IssuerName, caRec.Name) {
				continue
			}
			entry, ok := revocationEntry(sub.Serial, sub.RevocationReason, sub.RevokedAt, now)
			if !ok {
				continue
			}
			if _, dup := seenSerials[entry.SerialNumber.String()]; dup {
				continue
			}
			seenSerials[entry.SerialNumber.String()] = struct{}{}
			entries = append(entries, entry)
		}
	}

	ttl := req.TTL
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	crlPEM, _, err := ca.CreateCRL(caCert, caKey, new(big.Int).SetUint64(crlNumber), entries, ttl, now)
	if err != nil {
		return nil, err
	}

	parsed, err := ca.ParseCRLPEM(crlPEM)
	if err != nil {
		return nil, err
	}

	crlRec := &store.CRLRecord{
		CAName:       caRec.Name,
		CAItemID:     caRec.ItemID,
		CAVaultID:    caRec.VaultID,
		CRLNumber:    crlNumber,
		ThisUpdate:   parsed.ThisUpdate.UTC(),
		NextUpdate:   parsed.NextUpdate.UTC(),
		RevokedCount: len(entries),
		CRLPEM:       crlPEM,
	}
	if err := s.Store.SaveCRL(ctx, req.Vault, crlRec); err != nil {
		return nil, err
	}
	return crlRec, nil
}

func (s *Service) GetCRL(ctx context.Context, vault, caName string) (*store.CRLRecord, error) {
	return s.Store.GetCRL(ctx, vault, caName)
}

// VerifyX509Cert validates a certificate PEM against CAName's chain and optionally its latest CRL
// (as well as ancestor CA revocation status and parent CRLs).
func (s *Service) VerifyX509Cert(ctx context.Context, req VerifyCertRequest) (*VerifyCertResult, error) {
	caRec, err := s.GetX509CA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, err
	}

	cert, err := ca.ParseCertPEM(req.CertPEM)
	if err != nil {
		return nil, err
	}

	var (
		crlPEMs         [][]byte
		checkedCRL      bool
		leafCRLErr      error
		revokedAncestor *store.X509CARecord
	)
	if req.CheckCRL {
		crlRec, err := s.Store.GetCRL(ctx, req.Vault, caRec.Name)
		if err != nil {
			leafCRLErr = err
		} else {
			crlPEMs = append(crlPEMs, crlRec.CRLPEM)
		}

		var ancestorCRLs [][]byte
		ancestorCRLs, revokedAncestor, err = s.collectAncestorCRLs(ctx, caRec, req.Vault, req.RootVault)
		if err != nil {
			return nil, err
		}
		crlPEMs = append(crlPEMs, ancestorCRLs...)
		checkedCRL = true
	}

	chains, err := ca.VerifyCertWithCRLs(req.CertPEM, caRec.ChainPEM, crlPEMs, req.DNSName, s.now())
	if err != nil {
		return nil, err
	}
	if req.CheckCRL {
		if caRec.Status == store.StatusRevoked {
			return nil, fmt.Errorf("issuing CA %q (serial %s) has been revoked (reason: %s)", caRec.Name, caRec.Serial, caRec.RevocationReason)
		}
		if revokedAncestor != nil {
			return nil, fmt.Errorf("ancestor CA %q (serial %s) has been revoked (reason: %s)", revokedAncestor.Name, revokedAncestor.Serial, revokedAncestor.RevocationReason)
		}
		if leafCRLErr != nil {
			return nil, fmt.Errorf("load CRL for %q: %w", caRec.Name, leafCRLErr)
		}
	}

	depth := 0
	if len(chains) > 0 {
		depth = len(chains[0])
	}
	return &VerifyCertResult{
		Valid:      true,
		CommonName: cert.Subject.CommonName,
		Serial:     ca.FormatSerial(cert.SerialNumber),
		CAName:     caRec.Name,
		CheckedCRL: checkedCRL,
		ChainDepth: depth,
	}, nil
}

func (s *Service) collectAncestorCRLs(ctx context.Context, startCA *store.X509CARecord, startVault, rootVault string) ([][]byte, *store.X509CARecord, error) {
	var crlPEMs [][]byte
	var revokedAncestor *store.X509CARecord
	visited := map[string]struct{}{
		strings.ToLower(strings.TrimSpace(startCA.Name)): {},
	}

	cur := startCA
	curVault := startVault
	for strings.TrimSpace(cur.IssuerName) != "" {
		issuerName := strings.TrimSpace(cur.IssuerName)
		key := strings.ToLower(issuerName)
		if _, seen := visited[key]; seen {
			break
		}
		visited[key] = struct{}{}

		candidates := uniqueNonEmptyStrings(cur.IssuerVault, rootVault, curVault)
		if len(candidates) == 0 {
			candidates = []string{""}
		}

		var parentCA *store.X509CARecord
		var parentVault string
		for _, v := range candidates {
			rec, err := s.GetX509CA(ctx, v, issuerName)
			if err == nil {
				parentCA = rec
				parentVault = v
				break
			}
			if !errors.Is(err, store.ErrNotFound) {
				return nil, nil, fmt.Errorf("load ancestor CA %q from vault %q: %w", issuerName, v, err)
			}
		}
		if parentCA != nil && parentCA.Status == store.StatusRevoked && revokedAncestor == nil {
			revokedAncestor = parentCA
		}

		crlVaults := candidates
		if parentCA != nil {
			crlVaults = uniqueNonEmptyStrings(parentVault, parentCA.VaultName)
			if len(crlVaults) == 0 {
				crlVaults = []string{""}
			}
		}
		for _, v := range crlVaults {
			crlRec, err := s.Store.GetCRL(ctx, v, issuerName)
			if err == nil {
				crlPEMs = append(crlPEMs, crlRec.CRLPEM)
				break
			}
			if !errors.Is(err, store.ErrNotFound) {
				return nil, nil, fmt.Errorf("load ancestor CRL for %q from vault %q: %w", issuerName, v, err)
			}
		}

		if parentCA == nil {
			break
		}
		cur = parentCA
		curVault = parentVault
	}
	return crlPEMs, revokedAncestor, nil
}

func uniqueNonEmptyStrings(vals ...string) []string {
	var out []string
	seen := make(map[string]struct{}, len(vals))
	for _, raw := range vals {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		k := strings.ToLower(t)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}
	return out
}

// --- SSH Requests & Results ---

type InitSSHCARequest struct {
	Name    string
	Vault   string
	Role    sshca.Role
	KeyType sshca.KeyType
}

type SSHCAResult struct {
	Record *store.SSHCARecord `json:"record"`
	KeyRef string             `json:"key_ref,omitempty"`
	PubRef string             `json:"pub_ref,omitempty"`
}

type SignSSHRequest struct {
	Vault               string
	DestVault           string
	DestItemID          string
	DestItemTitle       string
	CAName              string
	PublicKeyBytes      []byte
	KeyID               string
	Principals          []string
	TTL                 time.Duration
	Extensions          []string
	NoDefaultExtensions bool
	ForceCommand        string
	SourceAddress       []string
	Hosts               []string
	AllowWeakKey        bool
}

type IssueSSHRequest struct {
	Vault               string
	DestVault           string
	DestItemID          string
	DestItemTitle       string
	CAName              string
	KeyType             sshca.KeyType
	KeyID               string
	Principals          []string
	TTL                 time.Duration
	Extensions          []string
	NoDefaultExtensions bool
	ForceCommand        string
	SourceAddress       []string
	Hosts               []string
	NativeSSHItem       bool
}

type SSHCertResult struct {
	Record         *store.SSHCertRecord `json:"record"`
	CertAuthorized string               `json:"cert_authorized"`
	PrivateKeyPEM  []byte               `json:"-"`
	PublicKey      string               `json:"public_key,omitempty"`
	KeyRef         string               `json:"key_ref,omitempty"`
	CertRef        string               `json:"cert_ref,omitempty"`
}

type RevokeSSHRequest struct {
	Vault     string
	Query     string
	Reason    string
	UpdateKRL bool
}

type RevokeSSHResult struct {
	Record      *store.SSHCertRecord `json:"record"`
	KRL         *store.KRLRecord     `json:"krl,omitempty"`
	DestWarning string               `json:"dest_warning,omitempty"`
}

type GenerateKRLRequest struct {
	Vault   string
	CAName  string
	Comment string
}

// InitSSHCA creates and stores a new OpenSSH User or Host CA.
func (s *Service) InitSSHCA(ctx context.Context, req InitSSHCARequest) (*SSHCAResult, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("SSH CA name is required")
	}
	role, err := sshca.ParseRole(string(req.Role))
	if err != nil {
		return nil, err
	}
	kt := req.KeyType
	if kt == "" {
		kt = sshca.KeyTypeEd25519
	}
	gen, err := sshca.GenerateKey(kt, fmt.Sprintf("opca:%s:%s", role, strings.TrimSpace(req.Name)))
	if err != nil {
		return nil, err
	}
	defer clear(gen.PrivateKeyPEM)

	now := s.now()
	rec := &store.SSHCARecord{
		Name:              strings.TrimSpace(req.Name),
		Role:              string(role),
		KeyType:           string(kt),
		FingerprintSHA256: gen.Fingerprint,
		PublicKey:         strings.TrimSpace(gen.AuthorizedKey) + "\n",
		PrivateKeyPEM:     gen.PrivateKeyPEM,
		CreatedAt:         now,
	}
	if err := s.Store.SaveSSHCA(ctx, req.Vault, rec); err != nil {
		return nil, err
	}
	rec.PrivateKeyPEM = nil
	return &SSHCAResult{
		Record: rec,
		KeyRef: store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"),
		PubRef: store.SecretRef(rec.VaultName, rec.ItemTitle, "public_key"),
	}, nil
}

func (s *Service) ListSSHCAs(ctx context.Context, vault string) ([]*store.SSHCARecord, error) {
	return s.Store.ListSSHCAs(ctx, vault)
}

func (s *Service) GetSSHCA(ctx context.Context, vault, name string) (*store.SSHCARecord, error) {
	rec, err := s.Store.GetSSHCA(ctx, vault, name)
	if err != nil {
		return nil, err
	}
	clear(rec.PrivateKeyPEM)
	rec.PrivateKeyPEM = nil
	return rec, nil
}

// SignSSHKey signs an existing SSH public key with CAName.
func (s *Service) SignSSHKey(ctx context.Context, req SignSSHRequest) (*SSHCertResult, error) {
	pubKey, comment, err := sshca.ParsePublicKey(req.PublicKeyBytes)
	if err != nil {
		return nil, err
	}
	caRec, err := s.Store.GetSSHCA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, fmt.Errorf("load SSH CA %q: %w", req.CAName, err)
	}
	defer clear(caRec.PrivateKeyPEM)

	caSigner, err := sshca.ParsePrivateKeyPEM(caRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	role, err := sshca.ParseRole(caRec.Role)
	if err != nil {
		return nil, err
	}

	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" {
		keyID = strings.TrimSpace(comment)
	}
	if keyID == "" && len(req.Principals) > 0 {
		keyID = req.Principals[0]
	}

	now := s.now()
	signed, err := sshca.SignPublicKey(sshca.SignParams{
		PublicKey:           pubKey,
		Role:                role,
		KeyID:               keyID,
		Principals:          req.Principals,
		TTL:                 req.TTL,
		Extensions:          req.Extensions,
		NoDefaultExtensions: req.NoDefaultExtensions,
		ForceCommand:        req.ForceCommand,
		SourceAddress:       req.SourceAddress,
		AllowWeakKey:        req.AllowWeakKey,
		Now:                 now,
	}, caSigner, role)
	if err != nil {
		return nil, err
	}

	return s.persistSSHCert(ctx, req.Vault, req.DestVault, req.DestItemID, req.DestItemTitle, caRec, signed, pubKey.Type(), nil, "", req.Hosts, false, now)
}

// IssueSSHCert generates a brand new SSH keypair and signs a certificate with CAName.
func (s *Service) IssueSSHCert(ctx context.Context, req IssueSSHRequest) (*SSHCertResult, error) {
	caRec, err := s.Store.GetSSHCA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, fmt.Errorf("load SSH CA %q: %w", req.CAName, err)
	}
	defer clear(caRec.PrivateKeyPEM)

	caSigner, err := sshca.ParsePrivateKeyPEM(caRec.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	role, err := sshca.ParseRole(caRec.Role)
	if err != nil {
		return nil, err
	}

	kt := req.KeyType
	if kt == "" {
		kt = sshca.KeyTypeEd25519
	}
	if req.NativeSSHItem {
		if role != sshca.RoleUser {
			return nil, fmt.Errorf("--native-ssh-item is only supported for user SSH certificates so host keys are not exposed to the 1Password SSH Agent")
		}
		if !sshca.SupportsNative1PasswordSSHItem(kt) {
			return nil, fmt.Errorf("--native-ssh-item requires ed25519 or rsa-4096; 1Password SSH Key items do not support %s", kt)
		}
	}
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" && len(req.Principals) > 0 {
		keyID = req.Principals[0]
	}

	gen, err := sshca.GenerateKey(kt, keyID)
	if err != nil {
		return nil, err
	}

	now := s.now()
	signed, err := sshca.SignPublicKey(sshca.SignParams{
		PublicKey:           gen.PublicKey,
		Role:                role,
		KeyID:               keyID,
		Principals:          req.Principals,
		TTL:                 req.TTL,
		Extensions:          req.Extensions,
		NoDefaultExtensions: req.NoDefaultExtensions,
		ForceCommand:        req.ForceCommand,
		SourceAddress:       req.SourceAddress,
		Now:                 now,
	}, caSigner, role)
	if err != nil {
		clear(gen.PrivateKeyPEM)
		return nil, err
	}

	return s.persistSSHCert(ctx, req.Vault, req.DestVault, req.DestItemID, req.DestItemTitle, caRec, signed, string(kt), gen.PrivateKeyPEM, gen.AuthorizedKey, req.Hosts, req.NativeSSHItem, now)
}

func (s *Service) persistSSHCert(
	ctx context.Context,
	caVault string,
	destVault string,
	destItemID string,
	destItemTitle string,
	caRec *store.SSHCARecord,
	signed *sshca.SignedCert,
	keyType string,
	privKeyPEM []byte,
	pubAuth string,
	hosts []string,
	nativeSSHItem bool,
	now time.Time,
) (*SSHCertResult, error) {
	exts := make([]string, 0, len(signed.Certificate.Extensions))
	for k, v := range signed.Certificate.Extensions {
		if v != "" {
			exts = append(exts, k+"="+v)
		} else {
			exts = append(exts, k)
		}
	}
	var srcAddrs []string
	if sa := signed.Certificate.CriticalOptions["source-address"]; sa != "" {
		srcAddrs = strings.Split(sa, ",")
	}

	ledgerRec := &store.SSHCertRecord{
		CAName:            caRec.Name,
		CAVault:           caRec.VaultName,
		CAItemID:          caRec.ItemID,
		CAVaultID:         caRec.VaultID,
		Role:              caRec.Role,
		KeyType:           keyType,
		KeyID:             signed.Certificate.KeyId,
		Principals:        signed.Certificate.ValidPrincipals,
		Serial:            signed.SerialString,
		FingerprintSHA256: signed.Fingerprint,
		Extensions:        exts,
		ForceCommand:      signed.Certificate.CriticalOptions["force-command"],
		SourceAddress:     srcAddrs,
		ValidAfter:        signed.ValidAfter,
		ValidBefore:       signed.ValidBefore,
		Status:            store.StatusActive,
		CertAuthorized:    signed.CertAuthorized,
		Hosts:             store.NormalizeSSHHosts(hosts),
		CreatedAt:         now,
	}

	targetVault := strings.TrimSpace(destVault)
	if targetVault == "" || strings.EqualFold(targetVault, caVault) || strings.EqualFold(targetVault, caRec.VaultName) || strings.EqualFold(targetVault, caRec.VaultID) {
		ledgerRec.PrivateKeyPEM = privKeyPEM
		ledgerRec.NativeSSHItem = nativeSSHItem
		if err := s.Store.SaveSSHCert(ctx, caVault, ledgerRec); err != nil {
			return nil, err
		}
		ledgerRec.PrivateKeyPEM = nil
		var keyRef string
		if len(privKeyPEM) > 0 {
			keyRef = store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "private_key")
		}
		return &SSHCertResult{
			Record:         ledgerRec,
			CertAuthorized: signed.CertAuthorized,
			PrivateKeyPEM:  privKeyPEM,
			PublicKey:      pubAuth,
			KeyRef:         keyRef,
			CertRef:        store.SecretRef(ledgerRec.VaultName, ledgerRec.ItemTitle, "certificate"),
		}, nil
	}

	appRec := *ledgerRec
	appRec.ItemID = strings.TrimSpace(destItemID)
	appRec.ItemTitle = strings.TrimSpace(destItemTitle)
	if appRec.ItemTitle == "" {
		appRec.ItemTitle = store.StableSSHDestTitle(signed.Certificate.KeyId)
	}
	appRec.VaultID = ""
	appRec.VaultName = ""
	appRec.PrivateKeyPEM = privKeyPEM
	appRec.NativeSSHItem = nativeSSHItem
	if err := s.Store.UpsertDestSSHCert(ctx, targetVault, &appRec); err != nil {
		return nil, fmt.Errorf("save SSH certificate in destination vault %q: %w", targetVault, err)
	}
	appRec.PrivateKeyPEM = nil

	ledgerRec.DestVault = appRec.VaultName
	ledgerRec.DestItemID = appRec.ItemID
	ledgerRec.DestItemTitle = appRec.ItemTitle
	if err := s.Store.SaveSSHCert(ctx, caVault, ledgerRec); err != nil {
		return nil, fmt.Errorf("saved destination SSH certificate in %q, failed to save CA ledger in %q: %w", appRec.VaultName, caRec.VaultName, err)
	}
	var keyRef string
	if len(privKeyPEM) > 0 {
		keyRef = store.SecretRef(appRec.VaultName, appRec.ItemTitle, "private_key")
	}
	return &SSHCertResult{
		Record:         &appRec,
		CertAuthorized: signed.CertAuthorized,
		PrivateKeyPEM:  privKeyPEM,
		PublicKey:      pubAuth,
		KeyRef:         keyRef,
		CertRef:        store.SecretRef(appRec.VaultName, appRec.ItemTitle, "certificate"),
	}, nil
}

func (s *Service) ListSSHCerts(ctx context.Context, vault string, filter store.SSHCertFilter) ([]*store.SSHCertRecord, error) {
	if filter.Now.IsZero() {
		filter.Now = s.now()
	}
	return s.Store.ListSSHCerts(ctx, vault, filter)
}

func (s *Service) GetSSHCert(ctx context.Context, vault, query string) (*store.SSHCertRecord, error) {
	return s.Store.GetSSHCert(ctx, vault, query)
}

func (s *Service) RevokeSSHCert(ctx context.Context, req RevokeSSHRequest) (*RevokeSSHResult, error) {
	rec, err := s.Store.GetSSHCert(ctx, req.Vault, req.Query)
	if err != nil {
		return nil, err
	}
	clear(rec.PrivateKeyPEM)
	rec.PrivateKeyPEM = nil

	if rec.Status == store.StatusRevoked {
		return &RevokeSSHResult{Record: rec}, fmt.Errorf("SSH certificate %s is already revoked", rec.Serial)
	}
	now := s.now()
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "revoked"
	}
	rec.Status = store.StatusRevoked
	rec.RevokedAt = &now
	rec.RevocationReason = reason
	if err := s.Store.UpdateSSHCert(ctx, req.Vault, rec); err != nil {
		return nil, err
	}

	res := &RevokeSSHResult{Record: rec}
	if rec.DestVault != "" {
		destRec, dErr := s.Store.GetSSHCert(ctx, rec.DestVault, rec.Serial)
		if dErr == nil {
			clear(destRec.PrivateKeyPEM)
			destRec.PrivateKeyPEM = nil
			if destRec.Serial == rec.Serial && destRec.Status != store.StatusRevoked {
				destRec.Status = store.StatusRevoked
				destRec.RevokedAt = &now
				destRec.RevocationReason = reason
				if uErr := s.Store.UpdateSSHCert(ctx, rec.DestVault, destRec); uErr != nil {
					res.DestWarning = fmt.Sprintf("revoked CA ledger, but failed to update destination item in %q: %v", rec.DestVault, uErr)
				}
			}
		} else if !errors.Is(dErr, store.ErrNotFound) {
			res.DestWarning = fmt.Sprintf("revoked CA ledger, but could not inspect destination item in %q: %v", rec.DestVault, dErr)
		}
	}

	if req.UpdateKRL {
		krlRec, kErr := s.GenerateKRL(ctx, GenerateKRLRequest{
			Vault:  req.Vault,
			CAName: rec.CAName,
		})
		if kErr != nil {
			return nil, fmt.Errorf("revoked SSH certificate %s, failed to rebuild KRL: %w", rec.Serial, kErr)
		}
		res.KRL = krlRec
	}
	return res, nil
}

// GenerateKRL builds and persists a binary OpenSSH KRL containing all revoked certificate serials for CAName.
func (s *Service) GenerateKRL(ctx context.Context, req GenerateKRLRequest) (*store.KRLRecord, error) {
	caRec, err := s.GetSSHCA(ctx, req.Vault, req.CAName)
	if err != nil {
		return nil, err
	}
	caPub, _, err := sshca.ParsePublicKey([]byte(caRec.PublicKey))
	if err != nil {
		return nil, err
	}

	revoked, err := s.Store.ListSSHCerts(ctx, req.Vault, store.SSHCertFilter{
		CAName: caRec.Name,
		Status: "revoked",
	})
	if err != nil {
		return nil, err
	}

	var version uint64 = 1
	prev, err := s.Store.GetKRL(ctx, req.Vault, caRec.Name)
	if err == nil {
		version = prev.Version + 1
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("load previous KRL for %q: %w", caRec.Name, err)
	}

	serials := make([]uint64, 0, len(revoked))
	for _, r := range revoked {
		n, err := strconv.ParseUint(r.Serial, 10, 64)
		if err == nil && n > 0 {
			serials = append(serials, n)
		}
	}

	now := s.now()
	krlBytes, err := sshca.EncodeKRL(sshca.KRLParams{
		CAPublicKey:    caPub,
		Version:        version,
		GeneratedAt:    now,
		Comment:        req.Comment,
		RevokedSerials: serials,
	})
	if err != nil {
		return nil, err
	}

	krlRec := &store.KRLRecord{
		CAName:       caRec.Name,
		CAItemID:     caRec.ItemID,
		CAVaultID:    caRec.VaultID,
		Version:      version,
		GeneratedAt:  now,
		Comment:      req.Comment,
		RevokedCount: len(serials),
		KRLBytes:     krlBytes,
	}
	if err := s.Store.SaveKRL(ctx, req.Vault, krlRec); err != nil {
		return nil, err
	}
	return krlRec, nil
}

func (s *Service) GetKRL(ctx context.Context, vault, caName string) (*store.KRLRecord, error) {
	return s.Store.GetKRL(ctx, vault, caName)
}

// ResolveSecret resolves a 1Password op:// secret reference URI via the underlying store.
func (s *Service) ResolveSecret(ctx context.Context, secretRef string) (string, error) {
	return s.Store.ResolveSecret(ctx, secretRef)
}

// Prune archives expired, non-revoked certificates older than req.OlderThan (default 30d).
func (s *Service) Prune(ctx context.Context, req PruneRequest) (*PruneResult, error) {
	olderThan := req.OlderThan
	if olderThan <= 0 {
		olderThan = 30 * 24 * time.Hour
	}
	now := s.now()
	cutoff := now.Add(-olderThan)
	res := &PruneResult{
		DryRun: req.DryRun,
		Cutoff: cutoff,
	}

	if req.IncludeX509 && strings.TrimSpace(req.X509Vault) != "" {
		expired, err := s.Store.ListX509Certs(ctx, req.X509Vault, store.X509CertFilter{
			Status: "expired",
			Now:    now,
		})
		if err != nil {
			return nil, err
		}
		for _, c := range expired {
			if c.Status != store.StatusActive || c.NotAfter.After(cutoff) {
				continue
			}
			item := PrunedItem{
				Kind:       "x509",
				Vault:      c.VaultName,
				ItemID:     c.ItemID,
				ItemTitle:  c.ItemTitle,
				Identifier: fmt.Sprintf("%s [%s]", c.CommonName, c.Serial),
				ExpiredAt:  c.NotAfter,
			}
			if !req.DryRun {
				if err := s.Store.ArchiveItem(ctx, req.X509Vault, c.ItemID); err != nil {
					return nil, err
				}
				if c.DestVault != "" {
					destRec, dErr := s.Store.GetX509Cert(ctx, c.DestVault, c.Serial)
					if dErr == nil {
						clear(destRec.PrivateKeyPEM)
						if destRec.Serial == c.Serial && destRec.Status == store.StatusActive && !destRec.NotAfter.After(cutoff) {
							if aErr := s.Store.ArchiveItem(ctx, c.DestVault, destRec.ItemID); aErr != nil {
								res.Warnings = append(res.Warnings, fmt.Sprintf("archived ledger item %s, failed to archive destination item in %q: %v", c.Serial, c.DestVault, aErr))
							}
						}
					} else if !errors.Is(dErr, store.ErrNotFound) {
						res.Warnings = append(res.Warnings, fmt.Sprintf("archived ledger item %s, could not inspect destination vault %q: %v", c.Serial, c.DestVault, dErr))
					}
				}
			}
			res.Items = append(res.Items, item)
		}
	}

	if req.IncludeSSH && strings.TrimSpace(req.SSHVault) != "" {
		expired, err := s.Store.ListSSHCerts(ctx, req.SSHVault, store.SSHCertFilter{
			Status: "expired",
			Now:    now,
		})
		if err != nil {
			return nil, err
		}
		for _, c := range expired {
			if c.Status != store.StatusActive || c.ValidBefore.After(cutoff) {
				continue
			}
			item := PrunedItem{
				Kind:       "ssh",
				Vault:      c.VaultName,
				ItemID:     c.ItemID,
				ItemTitle:  c.ItemTitle,
				Identifier: fmt.Sprintf("%s [%s]", c.KeyID, c.Serial),
				ExpiredAt:  c.ValidBefore,
			}
			if !req.DryRun {
				if err := s.Store.ArchiveItem(ctx, req.SSHVault, c.ItemID); err != nil {
					return nil, err
				}
				if c.DestVault != "" {
					destRec, dErr := s.Store.GetSSHCert(ctx, c.DestVault, c.Serial)
					if dErr == nil {
						clear(destRec.PrivateKeyPEM)
						if destRec.Serial == c.Serial && destRec.Status == store.StatusActive && !destRec.ValidBefore.After(cutoff) {
							if aErr := s.Store.ArchiveItem(ctx, c.DestVault, destRec.ItemID); aErr != nil {
								res.Warnings = append(res.Warnings, fmt.Sprintf("archived SSH ledger %s, failed to archive destination item in %q: %v", c.Serial, c.DestVault, aErr))
							}
						}
					} else if !errors.Is(dErr, store.ErrNotFound) {
						res.Warnings = append(res.Warnings, fmt.Sprintf("archived SSH ledger %s, could not inspect destination vault %q: %v", c.Serial, c.DestVault, dErr))
					}
				}
			}
			res.Items = append(res.Items, item)
		}
	}

	return res, nil
}

// Migrate scans opca items across the specified vaults and updates legacy entries in place with
// newly introduced native fields (Expires Date, same-vault CA References, and CRL/OCSP URLs).
func (s *Service) Migrate(ctx context.Context, req MigrateRequest) (*MigrateResult, error) {
	vaults := uniqueNonEmptyStrings(req.Vaults...)
	if len(vaults) == 0 {
		return nil, fmt.Errorf("at least one vault is required (configure vaults or pass --vaults / --all-vaults)")
	}

	res := &MigrateResult{
		DryRun: req.DryRun,
		Vaults: make([]string, 0, len(vaults)),
		Items:  []store.MigratedItem{},
	}
	seenResolved := make(map[string]struct{}, len(vaults))
	for _, v := range vaults {
		vr, err := s.Store.MigrateVault(ctx, v, req.DryRun)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(strings.TrimSpace(vr.Vault))
		if _, dup := seenResolved[key]; dup {
			continue
		}
		seenResolved[key] = struct{}{}
		res.Vaults = append(res.Vaults, vr.Vault)
		res.Scanned += vr.Scanned
		res.Items = append(res.Items, vr.Items...)
		res.Warnings = append(res.Warnings, vr.Warnings...)
	}
	return res, nil
}

func revocationEntry(serialStr, reasonStr string, revokedAt *time.Time, fallbackNow time.Time) (x509.RevocationListEntry, bool) {
	serial, err := ca.ParseSerial(serialStr)
	if err != nil {
		return x509.RevocationListEntry{}, false
	}
	_, code, err := ca.ParseRevocationReason(reasonStr)
	if err != nil {
		code = 0
	}
	revTime := fallbackNow
	if revokedAt != nil && !revokedAt.IsZero() {
		revTime = revokedAt.UTC()
	}
	return x509.RevocationListEntry{
		SerialNumber:   serial,
		RevocationTime: revTime,
		ReasonCode:     code,
	}, true
}
