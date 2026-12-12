package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// RevocationReason represents an RFC 5280 CRL reason code.
type RevocationReason string

const (
	ReasonUnspecified          RevocationReason = "unspecified"
	ReasonKeyCompromise        RevocationReason = "key-compromise"
	ReasonCACompromise         RevocationReason = "ca-compromise"
	ReasonAffiliationChanged   RevocationReason = "affiliation-changed"
	ReasonSuperseded           RevocationReason = "superseded"
	ReasonCessationOfOperation RevocationReason = "cessation"
	ReasonCertificateHold      RevocationReason = "certificate-hold"
	ReasonPrivilegeWithdrawn   RevocationReason = "privilege-withdrawn"
	ReasonAACompromise         RevocationReason = "aa-compromise"
)

// ParseRevocationReason validates a revocation reason string and returns its RFC 5280 code.
func ParseRevocationReason(raw string) (RevocationReason, int, error) {
	r := RevocationReason(strings.ToLower(strings.TrimSpace(raw)))
	if r == "" {
		r = ReasonUnspecified
	}
	switch r {
	case ReasonUnspecified:
		return r, 0, nil
	case ReasonKeyCompromise:
		return r, 1, nil
	case ReasonCACompromise:
		return r, 2, nil
	case ReasonAffiliationChanged:
		return r, 3, nil
	case ReasonSuperseded:
		return r, 4, nil
	case ReasonCessationOfOperation:
		return r, 5, nil
	case ReasonCertificateHold:
		return r, 6, nil
	case ReasonPrivilegeWithdrawn:
		return r, 9, nil
	case ReasonAACompromise:
		return r, 10, nil
	default:
		return "", 0, fmt.Errorf("unsupported revocation reason %q", raw)
	}
}

// CreateCRL builds and signs an X.509 v2 Certificate Revocation List.
func CreateCRL(
	issuerCert *x509.Certificate,
	issuerKey crypto.Signer,
	crlNumber *big.Int,
	entries []x509.RevocationListEntry,
	ttl time.Duration,
	now time.Time,
) (pemBytes []byte, derBytes []byte, err error) {
	if issuerCert == nil || issuerKey == nil {
		return nil, nil, fmt.Errorf("issuing CA certificate and key are required")
	}
	if !issuerCert.IsCA {
		return nil, nil, fmt.Errorf("issuing certificate %q is not a CA", issuerCert.Subject.CommonName)
	}
	if crlNumber == nil || crlNumber.Sign() <= 0 {
		crlNumber = big.NewInt(1)
	}
	if ttl <= 0 {
		ttl = 7 * day
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tmpl := &x509.RevocationList{
		Number:                    crlNumber,
		ThisUpdate:                now.Add(-clockSkewGrace),
		NextUpdate:                now.Add(ttl),
		RevokedCertificateEntries: entries,
	}

	derBytes, err = x509.CreateRevocationList(rand.Reader, tmpl, issuerCert, issuerKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create CRL: %w", err)
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: derBytes,
	})
	return pemBytes, derBytes, nil
}

// ParseCRLPEM parses a PEM- or DER-encoded X.509 CRL.
func ParseCRLPEM(data []byte) (*x509.RevocationList, error) {
	crls, err := ParseCRLsPEM(data)
	if err != nil {
		return nil, err
	}
	return crls[0], nil
}

// ParseCRLsPEM parses one or more PEM-encoded (or a single DER-encoded) X.509 CRLs.
func ParseCRLsPEM(data []byte) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("unexpected PEM block type %q (expected X509 CRL)", block.Type)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CRL: %w", err)
		}
		crls = append(crls, crl)
		rest = next
	}
	if len(crls) > 0 {
		return crls, nil
	}
	crl, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}
	return []*x509.RevocationList{crl}, nil
}

// VerifyCert verifies a leaf certificate against the provided CA chain and optional CRL and DNS name.
func VerifyCert(leafPEM, chainPEM, crlPEM []byte, dnsName string, now time.Time) ([][]*x509.Certificate, error) {
	var crlPEMs [][]byte
	if len(crlPEM) > 0 {
		crlPEMs = [][]byte{crlPEM}
	}
	return VerifyCertWithCRLs(leafPEM, chainPEM, crlPEMs, dnsName, now)
}

// VerifyCertWithCRLs verifies a leaf certificate against the provided CA chain, zero or more CRLs
// (each matching a CA certificate in the verified chain, including parent/root CRLs), and DNS name.
func VerifyCertWithCRLs(leafPEM, chainPEM []byte, crlPEMs [][]byte, dnsName string, now time.Time) ([][]*x509.Certificate, error) {
	leaf, err := ParseCertPEM(leafPEM)
	if err != nil {
		return nil, err
	}
	chainCerts, err := ParseCertChainPEM(chainPEM)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, c := range chainCerts {
		if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			roots.AddCert(c)
		} else {
			intermediates.AddCert(c)
		}
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       strings.TrimSpace(dnsName),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate verification failed: %w", err)
	}

	var crls []*x509.RevocationList
	for _, raw := range crlPEMs {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		parsed, err := ParseCRLsPEM(raw)
		if err != nil {
			return nil, err
		}
		crls = append(crls, parsed...)
	}
	if len(crls) == 0 {
		return chains, nil
	}

	var validChains [][]*x509.Certificate
	var firstErr error
	for _, chain := range chains {
		if err := verifyChainAgainstCRLs(chain, crls, now); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		validChains = append(validChains, chain)
	}
	if len(validChains) > 0 {
		return validChains, nil
	}
	return nil, firstErr
}

func verifyChainAgainstCRLs(chain []*x509.Certificate, crls []*x509.RevocationList, now time.Time) error {
	for _, crl := range crls {
		issuerIdx := -1
		if len(chain) == 1 {
			if crl.CheckSignatureFrom(chain[0]) == nil {
				issuerIdx = 0
			}
		} else {
			for j := 1; j < len(chain); j++ {
				if crl.CheckSignatureFrom(chain[j]) == nil {
					issuerIdx = j
					break
				}
			}
		}
		if issuerIdx == -1 {
			return fmt.Errorf("CRL signature check failed against any CA in verified chain")
		}
		if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
			return fmt.Errorf("CRL expired at %s (verification time %s)", crl.NextUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}

		// Check only the certificate directly issued by this CRL's signer (chain[issuerIdx-1]).
		// Checking lower certificates against an ancestor CRL would collide if two issuers reuse serial numbers.
		subjectIdx := max(issuerIdx-1, 0)
		subject := chain[subjectIdx]
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(subject.SerialNumber) == 0 {
				if subjectIdx == 0 {
					return fmt.Errorf("certificate serial %s was revoked at %s (reason code %d)", FormatSerial(subject.SerialNumber), entry.RevocationTime.UTC().Format(time.RFC3339), entry.ReasonCode)
				}
				return fmt.Errorf("intermediate CA %q (serial %s) was revoked at %s (reason code %d)", subject.Subject.CommonName, FormatSerial(subject.SerialNumber), entry.RevocationTime.UTC().Format(time.RFC3339), entry.ReasonCode)
			}
		}
	}
	return nil
}
