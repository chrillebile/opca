package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const p12PassAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// GeneratePKCS12Passphrase returns a cryptographically random passphrase formatted
// in 4 groups of 6 unambiguous alphanumeric characters separated by hyphens.
func GeneratePKCS12Passphrase() (string, error) {
	const groups = 4
	const groupLen = 6

	alphabetLen := big.NewInt(int64(len(p12PassAlphabet)))
	parts := make([]string, groups)
	for g := range parts {
		buf := make([]byte, groupLen)
		for i := range buf {
			n, err := rand.Int(rand.Reader, alphabetLen)
			if err != nil {
				return "", fmt.Errorf("generate PKCS#12 passphrase: %w", err)
			}
			buf[i] = p12PassAlphabet[n.Int64()]
		}
		parts[g] = string(buf)
	}
	return strings.Join(parts, "-"), nil
}

// EncodePKCS12 bundles a certificate, its private key, and optional CA chain into an
// AES-256 encrypted PKCS#12 (.p12 / .pfx) archive.
func EncodePKCS12(certPEM, keyPEM, chainPEM []byte, password string) ([]byte, error) {
	leaf, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}

	var caCerts []*x509.Certificate
	if len(bytes.TrimSpace(chainPEM)) > 0 {
		parsedChain, err := ParseCertChainPEM(chainPEM)
		if err != nil {
			return nil, err
		}
		for _, c := range parsedChain {
			if bytes.Equal(c.Raw, leaf.Raw) {
				continue
			}
			caCerts = append(caCerts, c)
		}
	}

	pfx, err := pkcs12.Modern.Encode(key, leaf, caCerts, password)
	if err != nil {
		return nil, fmt.Errorf("encode PKCS#12 bundle: %w", err)
	}
	return pfx, nil
}
