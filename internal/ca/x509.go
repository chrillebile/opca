package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

const clockSkewGrace = time.Minute

// CAResult holds generated CA cryptographic material.
type CAResult struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
	ChainPEM    []byte
	Serial      string
	Fingerprint string
}

// CertResult holds generated leaf certificate cryptographic material.
type CertResult struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	FullChain   []byte
	KeyPEM      []byte
	Serial      string
	Fingerprint string
}

// RootParams configures Root CA generation.
type RootParams struct {
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	Country               string
	KeyType               KeyType
	TTL                   time.Duration
	MaxPathLen            *int
	CRLDistributionPoints []string
	OCSPServers           []string
	Now                   time.Time
}

// IntermediateParams configures Intermediate CA generation.
type IntermediateParams struct {
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	Country               string
	KeyType               KeyType
	TTL                   time.Duration
	MaxPathLen            *int
	PermittedDNSDomains   []string
	ExcludedDNSDomains    []string
	PermittedCIDRs        []string
	ExcludedCIDRs         []string
	CRLDistributionPoints []string
	OCSPServers           []string
	Now                   time.Time
}

// LeafParams configures direct leaf key + certificate issuance.
type LeafParams struct {
	CommonName            string
	Organization          string
	OrganizationalUnit    string
	KeyType               KeyType
	Profile               Profile
	SANs                  SANSet
	TTL                   time.Duration
	CRLDistributionPoints []string
	OCSPServers           []string
	Now                   time.Time
}

// CSRParams configures signing an external PEM-encoded CSR.
type CSRParams struct {
	CommonName            string
	Profile               Profile
	SANs                  SANSet
	HasSANOverride        bool
	TTL                   time.Duration
	CRLDistributionPoints []string
	OCSPServers           []string
	AllowWeakKey          bool
	Now                   time.Time
}

// RandomSerial generates a positive 128-bit random serial number per RFC 5280.
func RandomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
		// Clear MSB so ASN.1 INTEGER is always positive without extra sign padding.
		b[0] &= 0x7f
		s := new(big.Int).SetBytes(b)
		if s.Sign() > 0 {
			return s, nil
		}
	}
}

// FormatSerial formats a serial number as a 32-character lowercase zero-padded hex string.
func FormatSerial(s *big.Int) string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("%032x", s)
}

// ParseSerial parses a hex serial string (ignoring 0x prefix, colons, hyphens, and whitespace).
func ParseSerial(raw string) (*big.Int, error) {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimPrefix(strings.ToLower(clean), "0x")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	clean = strings.ReplaceAll(clean, " ", "")
	if clean == "" {
		return nil, fmt.Errorf("empty serial number")
	}
	s, ok := new(big.Int).SetString(clean, 16)
	if !ok || s.Sign() <= 0 {
		return nil, fmt.Errorf("invalid serial number %q", raw)
	}
	return s, nil
}

// SubjectKeyID computes a 20-byte SubjectKeyIdentifier derived from SHA-256 of the PKIX public key.
func SubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(pkixBytes)
	return sum[:20], nil
}

// FingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of a certificate's DER encoding.
func FingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ParseCertPEM parses the first CERTIFICATE PEM block from data.
func ParseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("failed to decode certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// ParseCertChainPEM parses all CERTIFICATE PEM blocks from data.
func ParseCertChainPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate in chain: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in PEM")
	}
	return certs, nil
}

// CreateRootCA creates a self-signed X.509 Root CA.
func CreateRootCA(params RootParams) (*CAResult, error) {
	if strings.TrimSpace(params.CommonName) == "" {
		return nil, fmt.Errorf("root CA common name is required")
	}
	kt := params.KeyType
	if kt == "" {
		kt = KeyTypeECDSAP384
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = 10 * year
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	key, err := GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(key.Public())
	if err != nil {
		return nil, err
	}

	maxPath := 1
	if params.MaxPathLen != nil {
		maxPath = *params.MaxPathLen
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               buildSubject(params.CommonName, params.Organization, params.OrganizationalUnit, params.Country),
		NotBefore:             now.Add(-clockSkewGrace),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ski,
		CRLDistributionPoints: compactStrings(params.CRLDistributionPoints),
		OCSPServer:            compactStrings(params.OCSPServers),
	}
	if maxPath == 0 {
		tmpl.MaxPathLen = 0
		tmpl.MaxPathLenZero = true
	} else if maxPath > 0 {
		tmpl.MaxPathLen = maxPath
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("create root CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated root CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}

	return &CAResult{
		Certificate: cert,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		ChainPEM:    certPEM,
		Serial:      FormatSerial(cert.SerialNumber),
		Fingerprint: FingerprintSHA256(cert),
	}, nil
}

// CreateIntermediateCA creates an Intermediate CA signed by an issuing Root or parent CA.
func CreateIntermediateCA(params IntermediateParams, issuerCert *x509.Certificate, issuerKey crypto.Signer, issuerChainPEM []byte) (*CAResult, error) {
	if issuerCert == nil || issuerKey == nil {
		return nil, fmt.Errorf("issuing CA certificate and key are required")
	}
	if !issuerCert.IsCA {
		return nil, fmt.Errorf("issuing certificate %q is not a CA", issuerCert.Subject.CommonName)
	}
	if strings.TrimSpace(params.CommonName) == "" {
		return nil, fmt.Errorf("intermediate CA common name is required")
	}
	kt := params.KeyType
	if kt == "" {
		kt = KeyTypeECDSAP256
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = 3 * year
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	notAfter := now.Add(ttl)
	if notAfter.After(issuerCert.NotAfter) {
		return nil, fmt.Errorf("requested validity (%s) exceeds issuing CA expiration (%s)", notAfter.Format(time.RFC3339), issuerCert.NotAfter.Format(time.RFC3339))
	}

	maxPath := 0
	if params.MaxPathLen != nil {
		maxPath = *params.MaxPathLen
	}
	if maxPath < -1 {
		return nil, fmt.Errorf("max path length cannot be less than -1 (got %d)", maxPath)
	}
	if issuerCert.MaxPathLenZero {
		return nil, fmt.Errorf("issuing CA %q has MaxPathLen=0 and cannot issue subordinate CAs", issuerCert.Subject.CommonName)
	}
	if issuerCert.MaxPathLen > 0 && (maxPath < 0 || maxPath >= issuerCert.MaxPathLen) {
		return nil, fmt.Errorf("requested MaxPathLen (%d) must be less than issuing CA %q MaxPathLen (%d)", maxPath, issuerCert.Subject.CommonName, issuerCert.MaxPathLen)
	}

	key, err := GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(key.Public())
	if err != nil {
		return nil, err
	}

	permittedIPs, err := parseCIDRs(params.PermittedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("permitted CIDRs: %w", err)
	}
	excludedIPs, err := parseCIDRs(params.ExcludedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("excluded CIDRs: %w", err)
	}

	crlURLs := compactStrings(params.CRLDistributionPoints)
	if len(crlURLs) == 0 {
		crlURLs = issuerCert.CRLDistributionPoints
	}
	ocspURLs := compactStrings(params.OCSPServers)
	if len(ocspURLs) == 0 {
		ocspURLs = issuerCert.OCSPServer
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               buildSubject(params.CommonName, params.Organization, params.OrganizationalUnit, params.Country),
		NotBefore:             now.Add(-clockSkewGrace),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        issuerCert.SubjectKeyId,
		PermittedDNSDomains:   compactStrings(params.PermittedDNSDomains),
		ExcludedDNSDomains:    compactStrings(params.ExcludedDNSDomains),
		PermittedIPRanges:     permittedIPs,
		ExcludedIPRanges:      excludedIPs,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
	}
	if len(tmpl.PermittedDNSDomains) > 0 || len(tmpl.ExcludedDNSDomains) > 0 || len(tmpl.PermittedIPRanges) > 0 || len(tmpl.ExcludedIPRanges) > 0 {
		tmpl.PermittedDNSDomainsCritical = true
	}
	if maxPath == 0 {
		tmpl.MaxPathLen = 0
		tmpl.MaxPathLenZero = true
	} else if maxPath > 0 {
		tmpl.MaxPathLen = maxPath
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, key.Public(), issuerKey)
	if err != nil {
		return nil, fmt.Errorf("create intermediate CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse intermediate CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}

	chainPEM := joinPEM(certPEM, issuerChainPEM)
	if len(issuerChainPEM) == 0 {
		issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCert.Raw})
		chainPEM = joinPEM(certPEM, issuerPEM)
	}

	return &CAResult{
		Certificate: cert,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		ChainPEM:    chainPEM,
		Serial:      FormatSerial(cert.SerialNumber),
		Fingerprint: FingerprintSHA256(cert),
	}, nil
}

// IssueLeafCert generates a new keypair and signs a leaf X.509 certificate.
func IssueLeafCert(params LeafParams, issuerCert *x509.Certificate, issuerKey crypto.Signer, issuerChainPEM []byte) (*CertResult, error) {
	if issuerCert == nil || issuerKey == nil {
		return nil, fmt.Errorf("issuing CA certificate and key are required")
	}
	if !issuerCert.IsCA {
		return nil, fmt.Errorf("issuing certificate %q is not a CA", issuerCert.Subject.CommonName)
	}
	if strings.TrimSpace(params.CommonName) == "" {
		return nil, fmt.Errorf("common name is required")
	}
	kt := params.KeyType
	if kt == "" {
		kt = KeyTypeECDSAP256
	}
	profile := params.Profile
	if profile == "" {
		profile = ProfileServer
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = 90 * day
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	key, err := GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	keyPEM, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}

	subj := buildSubject(params.CommonName, params.Organization, params.OrganizationalUnit, "")
	res, err := signPublicKey(subj, key.Public(), profile, params.SANs, ttl, params.CRLDistributionPoints, params.OCSPServers, now, issuerCert, issuerKey, issuerChainPEM)
	if err != nil {
		clear(keyPEM)
		return nil, err
	}
	res.KeyPEM = keyPEM
	return res, nil
}

// SignCSR validates a PEM-encoded PKCS#10 CSR and signs a leaf certificate under CA policy.
// BasicConstraints and KeyUsage from the CSR are intentionally ignored.
func SignCSR(params CSRParams, csrPEM []byte, issuerCert *x509.Certificate, issuerKey crypto.Signer, issuerChainPEM []byte) (*CertResult, error) {
	if issuerCert == nil || issuerKey == nil {
		return nil, fmt.Errorf("issuing CA certificate and key are required")
	}
	if !issuerCert.IsCA {
		return nil, fmt.Errorf("issuing certificate %q is not a CA", issuerCert.Subject.CommonName)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	if warn := CheckPublicKeyStrength(csr.PublicKey); warn != "" && !params.AllowWeakKey {
		return nil, &WeakKeyError{Warning: warn}
	}

	subj := csr.Subject
	if strings.TrimSpace(params.CommonName) != "" {
		subj.CommonName = strings.TrimSpace(params.CommonName)
	}
	if strings.TrimSpace(subj.CommonName) == "" {
		return nil, fmt.Errorf("CSR has empty CommonName and no --cn override was provided")
	}

	profile := params.Profile
	if profile == "" {
		profile = ProfileServer
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = 90 * day
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sans := params.SANs
	if !params.HasSANOverride && sans.Count() == 0 {
		sans = SANSet{
			DNSNames:       csr.DNSNames,
			IPAddresses:    csr.IPAddresses,
			EmailAddresses: csr.EmailAddresses,
			URIs:           csr.URIs,
		}
	}

	return signPublicKey(subj, csr.PublicKey, profile, sans, ttl, params.CRLDistributionPoints, params.OCSPServers, now, issuerCert, issuerKey, issuerChainPEM)
}

func signPublicKey(
	subj pkix.Name,
	pub crypto.PublicKey,
	profile Profile,
	sans SANSet,
	ttl time.Duration,
	crlOverrides []string,
	ocspOverrides []string,
	now time.Time,
	issuerCert *x509.Certificate,
	issuerKey crypto.Signer,
	issuerChainPEM []byte,
) (*CertResult, error) {
	notAfter := now.Add(ttl)
	if notAfter.After(issuerCert.NotAfter) {
		return nil, fmt.Errorf("requested validity (%s) exceeds issuing CA expiration (%s)", notAfter.Format(time.RFC3339), issuerCert.NotAfter.Format(time.RFC3339))
	}

	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(pub)
	if err != nil {
		return nil, err
	}

	crlURLs := compactStrings(crlOverrides)
	if len(crlURLs) == 0 {
		crlURLs = issuerCert.CRLDistributionPoints
	}
	ocspURLs := compactStrings(ocspOverrides)
	if len(ocspURLs) == 0 {
		ocspURLs = issuerCert.OCSPServer
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj,
		NotBefore:             now.Add(-clockSkewGrace),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        issuerCert.SubjectKeyId,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
	}

	if err := ApplyProfile(tmpl, profile, pub, sans); err != nil {
		return nil, err
	}

	var chainCerts []*x509.Certificate
	if len(issuerChainPEM) > 0 {
		parsedChain, err := ParseCertChainPEM(issuerChainPEM)
		if err != nil {
			return nil, err
		}
		chainCerts = parsedChain
	}
	if len(chainCerts) == 0 {
		chainCerts = []*x509.Certificate{issuerCert}
	}
	if err := ValidateNameConstraints(sans, chainCerts); err != nil {
		return nil, err
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, pub, issuerKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse signed certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	chain := issuerChainPEM
	if len(chain) == 0 {
		chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCert.Raw})
	}
	fullChain := joinPEM(certPEM, chain)

	return &CertResult{
		Certificate: cert,
		CertPEM:     certPEM,
		FullChain:   fullChain,
		Serial:      FormatSerial(cert.SerialNumber),
		Fingerprint: FingerprintSHA256(cert),
	}, nil
}

// ValidateNameConstraints checks requested SANs against Permitted and Excluded
// Name Constraints on every CA certificate in chainCerts before signing.
func ValidateNameConstraints(sans SANSet, chainCerts []*x509.Certificate) error {
	for _, caCert := range chainCerts {
		if caCert == nil {
			continue
		}
		for _, dns := range sans.DNSNames {
			if err := checkDomainAgainstConstraints(dns, caCert.PermittedDNSDomains, caCert.ExcludedDNSDomains, "DNS SAN", caCert.Subject.CommonName); err != nil {
				return err
			}
		}
		for _, ip := range sans.IPAddresses {
			if len(caCert.PermittedIPRanges) > 0 && !ipInAnyNet(ip, caCert.PermittedIPRanges) {
				return fmt.Errorf("IP SAN %s violates permitted IP constraints on CA %q", ip.String(), caCert.Subject.CommonName)
			}
			if ipInAnyNet(ip, caCert.ExcludedIPRanges) {
				return fmt.Errorf("IP SAN %s violates excluded IP constraints on CA %q", ip.String(), caCert.Subject.CommonName)
			}
		}
		for _, email := range sans.EmailAddresses {
			if err := checkEmailAgainstConstraints(email, caCert.PermittedEmailAddresses, caCert.ExcludedEmailAddresses, caCert.Subject.CommonName); err != nil {
				return err
			}
		}
		for _, u := range sans.URIs {
			host := uriHost(u)
			if err := checkDomainAgainstConstraints(host, caCert.PermittedURIDomains, caCert.ExcludedURIDomains, "URI SAN", caCert.Subject.CommonName); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkDomainAgainstConstraints(host string, permitted, excluded []string, kind, caCN string) error {
	if len(permitted) > 0 {
		ok := false
		for _, p := range permitted {
			if matchDomainConstraint(host, p) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%s %q is not permitted by Name Constraints on CA %q", kind, host, caCN)
		}
	}
	for _, ex := range excluded {
		if matchExcludedDomainConstraint(host, ex) {
			return fmt.Errorf("%s %q is excluded by Name Constraints on CA %q", kind, host, caCN)
		}
	}
	return nil
}

func checkEmailAgainstConstraints(email string, permitted, excluded []string, caCN string) error {
	matchEmail := func(addr, constraint string) bool {
		if strings.Contains(constraint, "@") {
			return strings.EqualFold(strings.TrimSpace(addr), strings.TrimSpace(constraint))
		}
		at := strings.LastIndex(addr, "@")
		if at < 0 {
			return false
		}
		return matchDomainConstraint(addr[at+1:], constraint)
	}
	if len(permitted) > 0 {
		ok := false
		for _, p := range permitted {
			if matchEmail(email, p) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("email SAN %q is not permitted by Name Constraints on CA %q", email, caCN)
		}
	}
	for _, ex := range excluded {
		if matchEmail(email, ex) {
			return fmt.Errorf("email SAN %q is excluded by Name Constraints on CA %q", email, caCN)
		}
	}
	return nil
}

func matchDomainConstraint(domain, constraint string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(constraint)), ".")
	if c == "" {
		return true
	}
	if strings.HasPrefix(c, ".") {
		return strings.HasSuffix(d, c)
	}
	host := strings.TrimPrefix(d, "*.")
	return d == c || host == c || strings.HasSuffix(d, "."+c)
}

func matchExcludedDomainConstraint(domain, constraint string) bool {
	if matchDomainConstraint(domain, constraint) {
		return true
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(constraint)), ".")
	if !strings.HasPrefix(d, "*.") || c == "" || strings.HasPrefix(c, ".") {
		return false
	}
	base := strings.TrimPrefix(d, "*.")
	if base == "" {
		return false
	}
	prefix, ok := strings.CutSuffix(c, "."+base)
	return ok && prefix != "" && !strings.Contains(prefix, ".")
}

func ipInAnyNet(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func uriHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Hostname()
}

func buildSubject(cn, org, ou, country string) pkix.Name {
	name := pkix.Name{
		CommonName: strings.TrimSpace(cn),
	}
	if v := strings.TrimSpace(org); v != "" {
		name.Organization = []string{v}
	}
	if v := strings.TrimSpace(ou); v != "" {
		name.OrganizationalUnit = []string{v}
	}
	if v := strings.TrimSpace(country); v != "" {
		name.Country = []string{v}
	}
	return name
}

func parseCIDRs(cidrs []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range cidrs {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		out = append(out, ipNet)
	}
	return out, nil
}

func compactStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func joinPEM(parts ...[]byte) []byte {
	var b strings.Builder
	for _, p := range parts {
		trimmed := strings.TrimSpace(string(p))
		if trimmed == "" {
			continue
		}
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
