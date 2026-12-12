package sshca

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Role indicates whether an SSH CA or certificate is for user authentication or host verification.
type Role string

const (
	RoleUser Role = "user"
	RoleHost Role = "host"
)

// ParseRole validates an SSH CA/cert role ("user" or "host").
func ParseRole(raw string) (Role, error) {
	r := Role(strings.ToLower(strings.TrimSpace(raw)))
	switch r {
	case RoleUser, RoleHost:
		return r, nil
	default:
		return "", fmt.Errorf("unsupported SSH role %q (supported: user, host)", raw)
	}
}

// DefaultUserExtensions returns the standard OpenSSH user certificate extensions.
func DefaultUserExtensions() map[string]string {
	return map[string]string{
		"permit-X11-forwarding":   "",
		"permit-agent-forwarding": "",
		"permit-port-forwarding":  "",
		"permit-pty":              "",
		"permit-user-rc":          "",
	}
}

// RandomSerial generates a non-zero random uint64 certificate serial number.
func RandomSerial() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("generate SSH serial: %w", err)
		}
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v, nil
		}
	}
}

// SignParams configures SSH certificate signing.
type SignParams struct {
	PublicKey           ssh.PublicKey
	Role                Role
	KeyID               string
	Principals          []string
	TTL                 time.Duration
	Extensions          []string
	NoDefaultExtensions bool
	ForceCommand        string
	SourceAddress       []string
	AllowWeakKey        bool
	Now                 time.Time
}

// SignedCert contains a signed OpenSSH certificate and formatted metadata.
type SignedCert struct {
	Certificate    *ssh.Certificate
	CertAuthorized string
	Serial         uint64
	SerialString   string
	Fingerprint    string
	ValidAfter     time.Time
	ValidBefore    time.Time
}

// SignPublicKey signs an SSH public key using the specified SSH CA signer and role.
func SignPublicKey(params SignParams, caSigner ssh.Signer, caRole Role) (*SignedCert, error) {
	if caSigner == nil {
		return nil, fmt.Errorf("SSH CA signer is required")
	}
	if params.PublicKey == nil {
		return nil, fmt.Errorf("SSH public key is required")
	}
	if _, isCert := params.PublicKey.(*ssh.Certificate); isCert {
		return nil, fmt.Errorf("input key is already an SSH certificate; provide the raw public key")
	}
	if warn := CheckPublicKeyStrength(params.PublicKey); warn != "" && !params.AllowWeakKey {
		return nil, &WeakKeyError{Warning: warn}
	}

	role := params.Role
	if role == "" {
		role = caRole
	}
	if role != caRole {
		return nil, fmt.Errorf("CA role %q cannot sign %q certificates", caRole, role)
	}

	keyID := strings.TrimSpace(params.KeyID)
	if keyID == "" {
		return nil, fmt.Errorf("key ID is required")
	}

	var principals []string
	for _, p := range params.Principals {
		if t := strings.TrimSpace(p); t != "" {
			principals = append(principals, t)
		}
	}
	if len(principals) == 0 {
		return nil, fmt.Errorf("at least one principal is required")
	}

	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := params.TTL
	if ttl <= 0 {
		if role == RoleUser {
			ttl = 8 * time.Hour
		} else {
			ttl = 90 * 24 * time.Hour
		}
	}

	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}

	var certType uint32
	if role == RoleUser {
		certType = ssh.UserCert
	} else {
		certType = ssh.HostCert
	}

	extensions := map[string]string{}
	if role == RoleUser && !params.NoDefaultExtensions {
		maps.Copy(extensions, DefaultUserExtensions())
	}
	for _, ext := range params.Extensions {
		e := strings.TrimSpace(ext)
		if e == "" {
			continue
		}
		if k, v, ok := strings.Cut(e, "="); ok {
			extensions[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else {
			extensions[e] = ""
		}
	}

	critOpts := map[string]string{}
	if fc := strings.TrimSpace(params.ForceCommand); fc != "" {
		critOpts["force-command"] = fc
	}
	var srcAddrs []string
	for _, s := range params.SourceAddress {
		if t := strings.TrimSpace(s); t != "" {
			if _, _, err := net.ParseCIDR(t); err != nil {
				return nil, fmt.Errorf("invalid source-address CIDR %q: %w", t, err)
			}
			srcAddrs = append(srcAddrs, t)
		}
	}
	if len(srcAddrs) > 0 {
		critOpts["source-address"] = strings.Join(srcAddrs, ",")
	}

	validAfter := now.Add(-1 * time.Minute)
	validBefore := now.Add(ttl)

	cert := &ssh.Certificate{
		Key:             params.PublicKey,
		Serial:          serial,
		CertType:        certType,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: critOpts,
			Extensions:      extensions,
		},
	}

	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, fmt.Errorf("sign SSH certificate: %w", err)
	}

	authLine := string(ssh.MarshalAuthorizedKey(cert))
	return &SignedCert{
		Certificate:    cert,
		CertAuthorized: authLine,
		Serial:         serial,
		SerialString:   strconv.FormatUint(serial, 10),
		Fingerprint:    ssh.FingerprintSHA256(cert),
		ValidAfter:     time.Unix(int64(cert.ValidAfter), 0).UTC(),
		ValidBefore:    time.Unix(int64(cert.ValidBefore), 0).UTC(),
	}, nil
}

// FormatSSHDConfig returns ready-to-use OpenSSH server configuration snippets for a user or host CA.
func FormatSSHDConfig(caName string, role Role, caPubKey string) string {
	cleanPub := strings.TrimSpace(caPubKey)
	safeName := sanitizeSSHCAFileName(caName)
	if role == RoleUser {
		return fmt.Sprintf(`# Trust SSH User CA %q on target servers:
# 1. Save CA public key to /etc/ssh/ca_%s.pub (0644)
printf '%%s\n' %s | sudo tee /etc/ssh/ca_%s.pub >/dev/null

# 2. Add to /etc/ssh/sshd_config:
TrustedUserCAKeys /etc/ssh/ca_%s.pub
# Optional KRL enforcement:
# RevokedKeys /etc/ssh/revoked_%s.krl
`, caName, safeName, shellSingleQuote(cleanPub), safeName, safeName, safeName)
	}
	return fmt.Sprintf(`# Present SSH Host Certificate on server:
# 1. Save signed host certificate alongside host key and add to /etc/ssh/sshd_config:
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub

# 2. Trust SSH Host CA %q on client machines (~/.ssh/known_hosts or /etc/ssh/ssh_known_hosts):
@cert-authority * %s
`, caName, cleanPub)
}

func shellSingleQuote(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeSSHCAFileName(name string) string {
	out := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, strings.TrimSpace(name))
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", "_")
	}
	out = strings.Trim(out, "._")
	if out == "" {
		return "ca"
	}
	return out
}

// FormatKnownHosts returns a @cert-authority known_hosts line for an SSH Host CA.
func FormatKnownHosts(pattern, caPubKey string) string {
	p := strings.TrimSpace(pattern)
	if p == "" {
		p = "*"
	}
	return fmt.Sprintf("@cert-authority %s %s\n", p, strings.TrimSpace(caPubKey))
}

// FormatSSHClientConfig returns an ~/.ssh/config snippet pairing a key and signed certificate.
func FormatSSHClientConfig(hostPattern, pubPath, certPath string) string {
	host := strings.TrimSpace(hostPattern)
	if host == "" {
		host = "*"
	}
	return fmt.Sprintf("Host %s\n  IdentityFile %s\n  CertificateFile %s\n  IdentitiesOnly yes\n", host, pubPath, certPath)
}
