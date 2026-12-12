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

// WeakKeyError indicates that an externally supplied SSH public key is weak or uses
// a non-standard/deprecated algorithm and requires explicit approval before signing.
type WeakKeyError struct {
	Warning string
}

func (e *WeakKeyError) Error() string {
	return fmt.Sprintf("weak SSH public key requires approval: %s", e.Warning)
}

// CheckPublicKeyStrength checks whether an SSH public key uses a strong algorithm and key size
// (Ed25519, ECDSA P-256/P-384/P-521, or RSA >= 2048 bits). Returns an empty string if strong,
// or a human-readable warning if weak or non-standard.
func CheckPublicKeyStrength(pub ssh.PublicKey) string {
	if pub == nil {
		return ""
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return ""
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
		return ""
	case ssh.KeyAlgoRSA:
		cpk, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return "unable to inspect RSA SSH public key size"
		}
		rsaPub, ok := cpk.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rsaPub == nil || rsaPub.N == nil {
			return "unable to inspect RSA SSH public key size"
		}
		if rsaPub.N.BitLen() < 2048 {
			return fmt.Sprintf("weak RSA SSH public key (%d bits; minimum recommended is 2048 bits)", rsaPub.N.BitLen())
		}
		return ""
	case ssh.KeyAlgoDSA:
		return "deprecated and weak DSA (ssh-dss) SSH public key"
	default:
		return fmt.Sprintf("unrecognized or non-standard SSH public key algorithm %q", pub.Type())
	}
}

// CheckPublicKeyBytesStrength parses an authorized_keys-formatted SSH public key and checks its strength.
func CheckPublicKeyBytesStrength(data []byte) (string, error) {
	pub, _, err := ParsePublicKey(data)
	if err != nil {
		return "", err
	}
	return CheckPublicKeyStrength(pub), nil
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
