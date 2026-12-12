package sshca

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
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyType identifies a supported SSH key algorithm.
type KeyType string

const (
	KeyTypeEd25519   KeyType = "ed25519"
	KeyTypeECDSAP256 KeyType = "ecdsa-p256"
	KeyTypeECDSAP384 KeyType = "ecdsa-p384"
	KeyTypeRSA4096   KeyType = "rsa-4096"
)

// ValidKeyTypes returns all supported SSH key types.
func ValidKeyTypes() []KeyType {
	return []KeyType{
		KeyTypeEd25519,
		KeyTypeECDSAP256,
		KeyTypeECDSAP384,
		KeyTypeRSA4096,
	}
}

// ParseKeyType validates and normalizes an SSH key type string.
func ParseKeyType(raw string) (KeyType, error) {
	kt := KeyType(strings.ToLower(strings.TrimSpace(raw)))
	switch kt {
	case KeyTypeEd25519, KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeRSA4096:
		return kt, nil
	default:
		return "", fmt.Errorf("unsupported SSH key type %q (supported: ed25519, ecdsa-p256, ecdsa-p384, rsa-4096)", raw)
	}
}

// GeneratedKey contains a newly generated OpenSSH keypair.
type GeneratedKey struct {
	Signer        ssh.Signer
	PrivateKeyPEM []byte
	PublicKey     ssh.PublicKey
	AuthorizedKey string
	Fingerprint   string
	KeyType       KeyType
}

// GenerateKey generates a new SSH keypair and encodes the private key in OpenSSH PEM format.
func GenerateKey(kt KeyType, comment string) (*GeneratedKey, error) {
	if kt == "" {
		kt = KeyTypeEd25519
	}

	var priv crypto.PrivateKey
	var err error
	switch kt {
	case KeyTypeEd25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case KeyTypeECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyTypeECDSAP384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyTypeRSA4096:
		priv, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported SSH key type %q", kt)
	}
	if err != nil {
		return nil, fmt.Errorf("generate SSH key (%s): %w", kt, err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create SSH signer: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, strings.TrimSpace(comment))
	if err != nil {
		return nil, fmt.Errorf("marshal OpenSSH private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(block)

	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if c := strings.TrimSpace(comment); c != "" {
		authLine = authLine + " " + c
	}

	return &GeneratedKey{
		Signer:        signer,
		PrivateKeyPEM: privPEM,
		PublicKey:     signer.PublicKey(),
		AuthorizedKey: authLine + "\n",
		Fingerprint:   ssh.FingerprintSHA256(signer.PublicKey()),
		KeyType:       kt,
	}, nil
}

// ParsePrivateKeyPEM parses an OpenSSH/PEM private key into an ssh.Signer.
func ParsePrivateKeyPEM(pemBytes []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	return signer, nil
}

// ParsePublicKey parses an authorized_keys-formatted SSH public key line.
func ParsePublicKey(data []byte) (ssh.PublicKey, string, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, "", fmt.Errorf("parse SSH public key: %w", err)
	}
	return pub, comment, nil
}

// FingerprintSHA256 returns the OpenSSH SHA256 fingerprint for a public key.
func FingerprintSHA256(pub ssh.PublicKey) string {
	if pub == nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// SupportsNative1PasswordSSHItem reports whether kt is supported by 1Password's native SSH Key item category.
func SupportsNative1PasswordSSHItem(kt KeyType) bool {
	return kt == KeyTypeEd25519 || kt == KeyTypeRSA4096
}

func normalizeRawPrivateKey(pemBytes []byte) (crypto.PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse SSH private key: %w", err)
	}
	if p, ok := raw.(*ed25519.PrivateKey); ok && p != nil {
		return *p, nil
	}
	return raw, nil
}

// ToPKCS8PrivateKeyPEM converts an OpenSSH or PEM private key to PKCS#8 PEM format ("PRIVATE KEY").
func ToPKCS8PrivateKeyPEM(pemBytes []byte) ([]byte, error) {
	raw, err := normalizeRawPrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// ToOpenSSHPrivateKeyPEM converts a PKCS#8 or OpenSSH private key PEM to OpenSSH PEM format ("OPENSSH PRIVATE KEY").
func ToOpenSSHPrivateKeyPEM(pemBytes []byte, comment string) ([]byte, error) {
	if block, _ := pem.Decode(pemBytes); block != nil && block.Type == "OPENSSH PRIVATE KEY" {
		return slices.Clone(pemBytes), nil
	}
	raw, err := normalizeRawPrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(raw, strings.TrimSpace(comment))
	if err != nil {
		return nil, fmt.Errorf("marshal OpenSSH private key: %w", err)
	}
	return pem.EncodeToMemory(block), nil
}
