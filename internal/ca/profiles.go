package ca

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Profile defines certificate usage templates for X.509 leaf certificates.
type Profile string

const (
	ProfileServer      Profile = "server"
	ProfileClient      Profile = "client"
	ProfileMTLS        Profile = "mtls"
	ProfileCodeSigning Profile = "code-signing"
)

// ParseProfile validates and normalizes a leaf certificate profile.
func ParseProfile(raw string) (Profile, error) {
	p := Profile(strings.ToLower(strings.TrimSpace(raw)))
	switch p {
	case ProfileServer, ProfileClient, ProfileMTLS, ProfileCodeSigning:
		return p, nil
	default:
		return "", fmt.Errorf("unsupported profile %q (supported: server, client, mtls, code-signing)", raw)
	}
}

// SANSet holds parsed Subject Alternative Names grouped by type.
type SANSet struct {
	DNSNames       []string
	IPAddresses    []net.IP
	EmailAddresses []string
	URIs           []*url.URL
}

// Count returns the total number of SAN entries.
func (s SANSet) Count() int {
	return len(s.DNSNames) + len(s.IPAddresses) + len(s.EmailAddresses) + len(s.URIs)
}

// Strings returns formatted SAN strings (e.g., "dns:api.internal").
func (s SANSet) Strings() []string {
	var out []string
	for _, d := range s.DNSNames {
		out = append(out, "dns:"+d)
	}
	for _, ip := range s.IPAddresses {
		out = append(out, "ip:"+ip.String())
	}
	for _, e := range s.EmailAddresses {
		out = append(out, "email:"+e)
	}
	for _, u := range s.URIs {
		out = append(out, "uri:"+u.String())
	}
	return out
}

// ParseSANs parses SAN strings supporting explicit prefixes ("dns:", "ip:", "email:", "uri:")
// or automatic detection when the prefix is omitted.
func ParseSANs(raw []string) (SANSet, error) {
	var set SANSet
	for _, item := range raw {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}

		lower := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lower, "dns:"):
			host := strings.TrimSpace(v[4:])
			if host == "" || strings.ContainsAny(host, " \t\n") {
				return SANSet{}, fmt.Errorf("invalid DNS SAN %q", item)
			}
			set.DNSNames = append(set.DNSNames, host)
		case strings.HasPrefix(lower, "ip:"):
			ipStr := strings.TrimSpace(v[3:])
			ip := net.ParseIP(ipStr)
			if ip == nil {
				return SANSet{}, fmt.Errorf("invalid IP SAN %q", item)
			}
			set.IPAddresses = append(set.IPAddresses, ip)
		case strings.HasPrefix(lower, "email:"):
			email := strings.TrimSpace(v[6:])
			if !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\n") {
				return SANSet{}, fmt.Errorf("invalid email SAN %q", item)
			}
			set.EmailAddresses = append(set.EmailAddresses, email)
		case strings.HasPrefix(lower, "uri:"):
			uriStr := strings.TrimSpace(v[4:])
			u, err := url.Parse(uriStr)
			if err != nil || u.Scheme == "" {
				return SANSet{}, fmt.Errorf("invalid URI SAN %q", item)
			}
			set.URIs = append(set.URIs, u)
		default:
			if ip := net.ParseIP(v); ip != nil {
				set.IPAddresses = append(set.IPAddresses, ip)
			} else if strings.Contains(v, "://") {
				u, err := url.Parse(v)
				if err != nil || u.Scheme == "" {
					return SANSet{}, fmt.Errorf("invalid URI SAN %q", item)
				}
				set.URIs = append(set.URIs, u)
			} else if strings.Contains(v, "@") {
				if strings.ContainsAny(v, " \t\n") {
					return SANSet{}, fmt.Errorf("invalid email SAN %q", item)
				}
				set.EmailAddresses = append(set.EmailAddresses, v)
			} else {
				if strings.ContainsAny(v, " \t\n") {
					return SANSet{}, fmt.Errorf("invalid DNS SAN %q", item)
				}
				set.DNSNames = append(set.DNSNames, v)
			}
		}
	}
	return set, nil
}

// ApplyProfile configures X.509 key usages, extended key usages, and SANs on tmpl.
func ApplyProfile(tmpl *x509.Certificate, profile Profile, pub crypto.PublicKey, sans SANSet) error {
	_, isRSA := pub.(*rsa.PublicKey)

	tmpl.DNSNames = sans.DNSNames
	tmpl.IPAddresses = sans.IPAddresses
	tmpl.EmailAddresses = sans.EmailAddresses
	tmpl.URIs = sans.URIs

	switch profile {
	case ProfileServer:
		if len(sans.DNSNames)+len(sans.IPAddresses)+len(sans.URIs) == 0 {
			return fmt.Errorf("server profile requires at least one SAN (DNS, IP, or URI); CN-only TLS certs are rejected")
		}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if isRSA {
			tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case ProfileClient:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case ProfileMTLS:
		if len(sans.DNSNames)+len(sans.IPAddresses)+len(sans.URIs) == 0 {
			return fmt.Errorf("mtls profile requires at least one SAN (DNS, IP, or URI)")
		}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if isRSA {
			tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	case ProfileCodeSigning:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	default:
		return fmt.Errorf("unsupported profile %q", profile)
	}

	return nil
}
