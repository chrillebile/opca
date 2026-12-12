package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// KeyType identifies a supported asymmetric key algorithm for X.509 CAs and certificates.
type KeyType string

const (
	KeyTypeECDSAP256 KeyType = "ecdsa-p256"
	KeyTypeECDSAP384 KeyType = "ecdsa-p384"
	KeyTypeEd25519   KeyType = "ed25519"
	KeyTypeRSA2048   KeyType = "rsa-2048"
	KeyTypeRSA4096   KeyType = "rsa-4096"
)

// ValidKeyTypes returns all supported X.509 key types.
func ValidKeyTypes() []KeyType {
	return []KeyType{
		KeyTypeECDSAP256,
		KeyTypeECDSAP384,
		KeyTypeEd25519,
		KeyTypeRSA2048,
		KeyTypeRSA4096,
	}
}

// ParseKeyType validates and normalizes a key type string.
func ParseKeyType(raw string) (KeyType, error) {
	kt := KeyType(strings.ToLower(strings.TrimSpace(raw)))
	switch kt {
	case KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeEd25519, KeyTypeRSA2048, KeyTypeRSA4096:
		return kt, nil
	default:
		return "", fmt.Errorf("unsupported key type %q (supported: ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096)", raw)
	}
}

// GenerateKey generates a fresh private key for the requested KeyType.
func GenerateKey(kt KeyType) (crypto.Signer, error) {
	switch kt {
	case KeyTypeECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyTypeECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyTypeEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case KeyTypeRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyTypeRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported key type %q", kt)
	}
}

// WeakKeyError indicates that an externally supplied public key is weak or uses a
// non-standard algorithm/curve and requires explicit approval before signing.
type WeakKeyError struct {
	Warning string
}

func (e *WeakKeyError) Error() string {
	return fmt.Sprintf("weak public key requires approval: %s", e.Warning)
}

// CheckPublicKeyStrength checks whether pub meets recommended cryptographic strength
// (RSA >= 2048 bits, ECDSA P-256/P-384/P-521, or Ed25519). Returns an empty string if strong,
// or a human-readable warning message if weak or non-standard.
func CheckPublicKeyStrength(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := 0
		if k != nil && k.N != nil {
			bits = k.N.BitLen()
		}
		if bits < 2048 {
			return fmt.Sprintf("weak RSA public key (%d bits; minimum recommended is 2048 bits)", bits)
		}
		return ""
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "invalid or nil ECDSA curve"
		}
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return ""
		default:
			name := "unknown"
			if params := k.Curve.Params(); params != nil && params.Name != "" {
				name = params.Name
			}
			return fmt.Sprintf("weak or non-standard ECDSA curve %q (recommended: P-256, P-384, or P-521)", name)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Sprintf("invalid Ed25519 public key length (%d bytes)", len(k))
		}
		return ""
	default:
		return fmt.Sprintf("unrecognized or non-standard public key algorithm %T", pub)
	}
}

// CheckCSRPublicKeyStrength parses a PEM-encoded PKCS#10 CSR and checks its public key strength.
// Returns an empty warning if strong, a warning string if weak/non-standard, or an error if the CSR cannot be parsed.
func CheckCSRPublicKeyStrength(csrPEM []byte) (string, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return "", fmt.Errorf("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse CSR: %w", err)
	}
	return CheckPublicKeyStrength(csr.PublicKey), nil
}

// KeyTypeOf infers the KeyType of a public or private key.
func KeyTypeOf(pub crypto.PublicKey) KeyType {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return KeyTypeECDSAP256
		case elliptic.P384():
			return KeyTypeECDSAP384
		}
	case ed25519.PublicKey:
		return KeyTypeEd25519
	case *rsa.PublicKey:
		switch k.N.BitLen() {
		case 2048:
			return KeyTypeRSA2048
		case 4096:
			return KeyTypeRSA4096
		}
		return KeyType(fmt.Sprintf("rsa-%d", k.N.BitLen()))
	}
	return ""
}

// MarshalPrivateKeyPEM encodes a private key in PKCS#8 PEM format.
func MarshalPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// ParsePrivateKeyPEM decodes a PKCS#8, SEC1 EC, or PKCS#1 RSA private key from PEM.
func ParsePrivateKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}

	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("private key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported or malformed private key PEM")
}
