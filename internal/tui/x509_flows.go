package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"charm.land/huh/v2"
	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
)

func (a *app) x509Menu(ctx context.Context) (bool, error) {
	for {
		var action string
		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("X.509 / TLS Certificate Authority").
					Options(
						huh.NewOption("Issue Certificate (generate key + cert)", "issue"),
						huh.NewOption("Sign CSR (.csr PEM file)", "sign"),
						huh.NewOption("List / Inspect Certificates", "list"),
						huh.NewOption("Renew Certificate", "renew"),
						huh.NewOption("Revoke Certificate", "revoke"),
						huh.NewOption("Initialize Root CA", "init-root"),
						huh.NewOption("Create Intermediate CA", "init-inter"),
						huh.NewOption("Revoke Intermediate CA", "revoke-ca"),
						huh.NewOption("Export CA Certificate / Chain", "export-ca"),
						huh.NewOption("Generate & Export CRL", "crl"),
						huh.NewOption("Verify Certificate", "verify"),
						huh.NewOption("← Back to Main Menu", "back"),
					).
					Value(&action),
			),
		))
		if err != nil {
			return true, err
		}
		if aborted || action == "back" {
			return true, nil
		}

		var cont bool
		switch action {
		case "init-root":
			cont, err = a.flowX509InitRoot(ctx)
		case "init-inter":
			cont, err = a.flowX509InitIntermediate(ctx)
		case "issue":
			cont, err = a.flowX509Issue(ctx)
		case "sign":
			cont, err = a.flowX509SignCSR(ctx)
		case "list":
			cont, err = a.flowX509ListInspect(ctx)
		case "renew":
			cont, err = a.flowX509Renew(ctx)
		case "revoke":
			cont, err = a.flowX509Revoke(ctx)
		case "revoke-ca":
			cont, err = a.flowX509RevokeCA(ctx)
		case "export-ca":
			cont, err = a.flowX509ExportCA(ctx)
		case "crl":
			cont, err = a.flowX509CRL(ctx)
		case "verify":
			cont, err = a.flowX509Verify(ctx)
		}
		if err != nil {
			if !a.showError(ctx, err) {
				return false, nil
			}
			continue
		}
		if !cont {
			return false, nil
		}
	}
}

func (a *app) flowX509InitRoot(ctx context.Context) (bool, error) {
	var (
		name    string
		cn      string
		org     string
		keyType = string(ca.KeyTypeECDSAP384)
		ttlStr  = "10y"
		crlURL  string
	)

	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Root CA Name").
				Placeholder("homelab-root").
				Validate(validateNonEmpty("CA name")).
				Value(&name),
			huh.NewInput().
				Title("Common Name").
				Placeholder("Homelab Root CA").
				Value(&cn),
			huh.NewInput().
				Title("Organization (optional)").
				Placeholder("Homelab").
				Value(&org),
			huh.NewSelect[string]().
				Title("Key Algorithm").
				Options(
					huh.NewOption("ECDSA P-384 (Recommended)", string(ca.KeyTypeECDSAP384)),
					huh.NewOption("ECDSA P-256", string(ca.KeyTypeECDSAP256)),
					huh.NewOption("Ed25519", string(ca.KeyTypeEd25519)),
					huh.NewOption("RSA 4096", string(ca.KeyTypeRSA4096)),
				).
				Value(&keyType),
			huh.NewInput().
				Title("Validity TTL").
				Description("Examples: 10y, 5y, 1825d").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("CRL Distribution URL (optional)").
				Placeholder("http://pki.internal/root.crl").
				Value(&crlURL),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	if strings.TrimSpace(cn) == "" {
		cn = name
	}
	ttl, _ := ca.ParseTTL(ttlStr)
	kt, _ := ca.ParseKeyType(keyType)
	var crlURLs []string
	if strings.TrimSpace(crlURL) != "" {
		crlURLs = []string{strings.TrimSpace(crlURL)}
	}
	maxPath := 1
	res, err := a.svc.InitRootCA(ctx, service.InitRootRequest{
		Name:                  name,
		Vault:                 a.rootVault(),
		CommonName:            cn,
		Organization:          org,
		KeyType:               kt,
		TTL:                   ttl,
		MaxPathLen:            &maxPath,
		CRLDistributionPoints: crlURLs,
	})
	if err != nil {
		return true, err
	}
	return a.showSuccess(ctx, fmt.Sprintf("Created X.509 Root CA %q", res.Record.Name), []string{
		"Vault:    " + res.Record.VaultName,
		"Serial:   " + res.Record.Serial,
		"Expires:  " + res.Record.NotAfter.Format(time.RFC3339),
		"Key Ref:  " + res.KeyRef,
	}), nil
}

func (a *app) flowX509InitIntermediate(ctx context.Context) (bool, error) {
	issuerRec, ok, err := a.pickX509CA(ctx, a.rootVault(), "Select Issuing Root CA")
	if err != nil || !ok {
		return true, err
	}

	var (
		name         string
		cn           string
		org          string
		keyType      = string(ca.KeyTypeECDSAP256)
		ttlStr       = "3y"
		permittedDNS string
		crlURL       string
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Intermediate CA Name").
				Placeholder("homelab-inter").
				Validate(validateNonEmpty("Intermediate CA name")).
				Value(&name),
			huh.NewInput().
				Title("Common Name").
				Placeholder("Homelab Intermediate CA").
				Value(&cn),
			huh.NewInput().
				Title("Organization (optional)").
				Value(&org),
			huh.NewSelect[string]().
				Title("Key Algorithm").
				Options(
					huh.NewOption("ECDSA P-256 (Recommended)", string(ca.KeyTypeECDSAP256)),
					huh.NewOption("ECDSA P-384", string(ca.KeyTypeECDSAP384)),
					huh.NewOption("Ed25519", string(ca.KeyTypeEd25519)),
					huh.NewOption("RSA 4096", string(ca.KeyTypeRSA4096)),
				).
				Value(&keyType),
			huh.NewInput().
				Title("Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("Permitted DNS Name Constraints (optional, comma-separated)").
				Placeholder(".internal,.home.arpa").
				Value(&permittedDNS),
			huh.NewInput().
				Title("CRL Distribution URL (optional)").
				Placeholder("http://pki.internal/crl.pem").
				Value(&crlURL),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	if strings.TrimSpace(cn) == "" {
		cn = name
	}
	ttl, _ := ca.ParseTTL(ttlStr)
	kt, _ := ca.ParseKeyType(keyType)
	var crlURLs []string
	if strings.TrimSpace(crlURL) != "" {
		crlURLs = []string{strings.TrimSpace(crlURL)}
	}
	maxPath := 0
	res, err := a.svc.InitIntermediateCA(ctx, service.InitIntermediateRequest{
		Name:                  name,
		Vault:                 a.caVault(),
		IssuerName:            issuerRec.Name,
		IssuerVault:           a.rootVault(),
		CommonName:            cn,
		Organization:          org,
		KeyType:               kt,
		TTL:                   ttl,
		MaxPathLen:            &maxPath,
		PermittedDNSDomains:   parseCommaList(permittedDNS),
		CRLDistributionPoints: crlURLs,
	})
	if err != nil {
		return true, err
	}
	return a.showSuccess(ctx, fmt.Sprintf("Created X.509 Intermediate CA %q", res.Record.Name), []string{
		"Issuer:   " + res.Record.IssuerName,
		"Vault:    " + res.Record.VaultName,
		"Serial:   " + res.Record.Serial,
		"Expires:  " + res.Record.NotAfter.Format(time.RFC3339),
		"Key Ref:  " + res.KeyRef,
	}), nil
}

func (a *app) flowX509Issue(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickX509CA(ctx, a.caVault(), "Select Issuing CA")
	if err != nil || !ok {
		return true, err
	}
	allowRootLeaf, ok, err := a.confirmRootLeafIfNeeded(ctx, caRec)
	if err != nil || !ok {
		return true, err
	}

	var (
		cn       string
		profile  = string(ca.ProfileServer)
		sansRaw  string
		keyType  = string(ca.KeyTypeECDSAP256)
		ttlStr   = "90d"
		outDir   string
		storeP12 bool
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Common Name").
				Placeholder("api.internal").
				Validate(validateNonEmpty("Common Name")).
				Value(&cn),
			huh.NewSelect[string]().
				Title("Certificate Profile").
				Options(
					huh.NewOption("TLS Server (server)", string(ca.ProfileServer)),
					huh.NewOption("Client Auth (client)", string(ca.ProfileClient)),
					huh.NewOption("Mutual TLS (mtls)", string(ca.ProfileMTLS)),
					huh.NewOption("Code Signing (code-signing)", string(ca.ProfileCodeSigning)),
				).
				Value(&profile),
			huh.NewInput().
				Title("Subject Alternative Names (comma-separated)").
				Description("Prefixes optional: dns:api.internal, ip:10.0.0.5").
				Placeholder("dns:api.internal,ip:10.0.0.5").
				Validate(func(s string) error {
					return validateSANsForProfile(s, ca.Profile(profile))
				}).
				Value(&sansRaw),
			huh.NewSelect[string]().
				Title("Key Algorithm").
				Options(
					huh.NewOption("ECDSA P-256 (Recommended)", string(ca.KeyTypeECDSAP256)),
					huh.NewOption("ECDSA P-384", string(ca.KeyTypeECDSAP384)),
					huh.NewOption("Ed25519", string(ca.KeyTypeEd25519)),
					huh.NewOption("RSA 2048", string(ca.KeyTypeRSA2048)),
					huh.NewOption("RSA 4096", string(ca.KeyTypeRSA4096)),
				).
				Value(&keyType),
			huh.NewInput().
				Title("Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("Export Directory (optional, leaves empty to store in 1Password only)").
				Placeholder("./certs").
				Value(&outDir),
			huh.NewConfirm().
				Title("Store AES-256 PKCS#12 (.p12) bundle + passphrase in 1Password?").
				Value(&storeP12),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	destVault, aborted, err := a.pickOptionalDestVault(ctx, a.caVault())
	if err != nil || aborted {
		return true, err
	}

	prof, _ := ca.ParseProfile(profile)
	kt, _ := ca.ParseKeyType(keyType)
	ttl, _ := ca.ParseTTL(ttlStr)
	sans, err := ca.ParseSANs(parseCommaList(sansRaw))
	if err != nil {
		return true, err
	}

	res, err := a.svc.IssueX509Cert(ctx, service.IssueCertRequest{
		Vault:         a.caVault(),
		DestVault:     destVault,
		AllowRootLeaf: allowRootLeaf,
		CAName:        caRec.Name,
		CommonName:    cn,
		KeyType:       kt,
		Profile:       prof,
		SANs:          sans,
		TTL:           ttl,
		StorePKCS12:   storeP12,
	})
	if err != nil {
		return true, err
	}
	defer clear(res.KeyPEM)
	defer clear(res.PKCS12)

	lines := []string{
		"Vault:     " + res.Record.VaultName,
		"Serial:    " + res.Record.Serial,
		"Expires:   " + res.Record.NotAfter.Format(time.RFC3339),
		"Cert Ref:  " + res.CertRef,
		"Key Ref:   " + res.KeyRef,
	}
	if res.PKCS12PassRef != "" {
		lines = append(lines, "P12 Ref:   "+res.PKCS12PassRef)
	}
	if strings.TrimSpace(outDir) != "" {
		base := fsutil.SafeFileBase(cn)
		certPath := filepath.Join(outDir, base+".crt.pem")
		keyPath := filepath.Join(outDir, base+".key.pem")
		chainPath := filepath.Join(outDir, base+".fullchain.pem")
		if err := fsutil.WriteFileAtomic(certPath, res.CertPEM, 0o644, false); err != nil {
			return true, err
		}
		if err := fsutil.WriteFileAtomic(keyPath, res.KeyPEM, 0o600, false); err != nil {
			return true, err
		}
		if err := fsutil.WriteFileAtomic(chainPath, res.FullChainPEM, 0o644, false); err != nil {
			return true, err
		}
		lines = append(lines, "Files:     "+certPath+", "+keyPath+" (0600), "+chainPath)
	}
	return a.showSuccess(ctx, fmt.Sprintf("Issued X.509 Certificate %q", res.Record.CommonName), lines), nil
}

func (a *app) flowX509SignCSR(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickX509CA(ctx, a.caVault(), "Select Issuing CA")
	if err != nil || !ok {
		return true, err
	}
	allowRootLeaf, ok, err := a.confirmRootLeafIfNeeded(ctx, caRec)
	if err != nil || !ok {
		return true, err
	}

	var (
		csrPath string
		profile = string(ca.ProfileServer)
		sansRaw string
		ttlStr  = "90d"
		outPath string
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("CSR File Path (.csr)").
				Validate(validateExistingFile).
				Value(&csrPath),
			huh.NewSelect[string]().
				Title("Certificate Profile").
				Options(
					huh.NewOption("TLS Server (server)", string(ca.ProfileServer)),
					huh.NewOption("Client Auth (client)", string(ca.ProfileClient)),
					huh.NewOption("Mutual TLS (mtls)", string(ca.ProfileMTLS)),
					huh.NewOption("Code Signing (code-signing)", string(ca.ProfileCodeSigning)),
				).
				Value(&profile),
			huh.NewInput().
				Title("Override SANs (optional, leave empty to keep CSR SANs)").
				Value(&sansRaw),
			huh.NewInput().
				Title("Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("Output Certificate Path (optional)").
				Placeholder("./server.crt.pem").
				Value(&outPath),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	csrBytes, err := os.ReadFile(csrPath)
	if err != nil {
		return true, err
	}
	weakWarn, err := ca.CheckCSRPublicKeyStrength(csrBytes)
	if err != nil {
		return true, err
	}
	allowWeakKey, ok, err := a.confirmWeakKeyIfNeeded(ctx, weakWarn)
	if err != nil || !ok {
		return true, err
	}
	prof, _ := ca.ParseProfile(profile)
	ttl, _ := ca.ParseTTL(ttlStr)
	hasOverride := strings.TrimSpace(sansRaw) != ""
	var sans ca.SANSet
	if hasOverride {
		sans, err = ca.ParseSANs(parseCommaList(sansRaw))
		if err != nil {
			return true, err
		}
	}

	res, err := a.svc.SignCSR(ctx, service.SignCSRRequest{
		Vault:          a.caVault(),
		AllowRootLeaf:  allowRootLeaf,
		AllowWeakKey:   allowWeakKey,
		CAName:         caRec.Name,
		CSRPEM:         csrBytes,
		Profile:        prof,
		SANs:           sans,
		HasSANOverride: hasOverride,
		TTL:            ttl,
	})
	if err != nil {
		return true, err
	}

	lines := []string{
		"Common Name: " + res.Record.CommonName,
		"Serial:      " + res.Record.Serial,
		"Expires:     " + res.Record.NotAfter.Format(time.RFC3339),
		"Cert Ref:    " + res.CertRef,
	}
	if strings.TrimSpace(outPath) != "" {
		if err := fsutil.WriteFileAtomic(outPath, res.FullChainPEM, 0o644, false); err != nil {
			return true, err
		}
		lines = append(lines, "Wrote Chain: "+outPath)
	}
	return a.showSuccess(ctx, "Signed CSR Successfully", lines), nil
}

func (a *app) flowX509ListInspect(ctx context.Context) (bool, error) {
	serial, ok, err := a.pickX509Cert(ctx, a.caVault(), "Select Certificate to Inspect", "")
	if err != nil || !ok {
		return true, err
	}
	rec, err := a.svc.GetX509Cert(ctx, a.caVault(), serial)
	if err != nil {
		return true, err
	}
	defer clear(rec.PrivateKeyPEM)

	lines := []string{
		"Serial:      " + rec.Serial,
		"Profile:     " + rec.Profile,
		"Issuer CA:   " + rec.CAName,
		"SANs:        " + strings.Join(rec.SANs, ", "),
		"Status:      " + string(rec.Status),
		"Expires:     " + rec.NotAfter.Format(time.RFC3339),
		"Cert Ref:    " + store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"),
	}
	if len(rec.PrivateKeyPEM) > 0 {
		lines = append(lines, "Key Ref:     "+store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"))
	}
	if rec.PKCS12Passphrase != "" {
		lines = append(lines, "P12 Pass:    "+store.SecretRef(rec.VaultName, rec.ItemTitle, "p12_passphrase"))
	}
	if !a.showSuccess(ctx, "Certificate: "+rec.CommonName, lines) {
		return false, nil
	}

	var exportNow bool
	var outDir = "./certs"
	var includeKey bool
	var exportP12 bool
	var p12Pass string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().Title("Export this certificate to disk?").Value(&exportNow),
		),
	))
	if err != nil || aborted || !exportNow {
		return true, err
	}
	exportFields := []huh.Field{
		huh.NewInput().Title("Output Directory").Value(&outDir),
	}
	if len(rec.PrivateKeyPEM) > 0 {
		exportFields = append(exportFields,
			huh.NewConfirm().Title("Include private key (0600)?").Value(&includeKey),
			huh.NewConfirm().Title("Also export AES-256 encrypted PKCS#12 (.p12) bundle?").Value(&exportP12),
		)
	}
	aborted, err = a.runForm(ctx, a.newForm(
		huh.NewGroup(exportFields...),
	))
	if err != nil || aborted {
		return true, err
	}
	if exportP12 && len(rec.PrivateKeyPEM) > 0 {
		p12Title := "PKCS#12 Passphrase (leave empty for unencrypted)"
		if rec.PKCS12Passphrase != "" {
			p12Title = "PKCS#12 Passphrase (leave empty to reuse saved 1Password passphrase)"
		}
		aborted, err = a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewInput().
					Title(p12Title).
					EchoMode(huh.EchoModePassword).
					Value(&p12Pass),
			),
		))
		if err != nil || aborted {
			return true, err
		}
		if p12Pass == "" && rec.PKCS12Passphrase != "" {
			p12Pass = rec.PKCS12Passphrase
		}
	}
	base := fsutil.SafeFileBase(rec.CommonName)
	if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base+".crt.pem"), rec.CertPEM, 0o644, false); err != nil {
		return true, err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base+".fullchain.pem"), rec.FullChainPEM, 0o644, false); err != nil {
		return true, err
	}
	written := []string{"Written to " + outDir}
	if includeKey && len(rec.PrivateKeyPEM) > 0 {
		if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base+".key.pem"), rec.PrivateKeyPEM, 0o600, false); err != nil {
			return true, err
		}
		written = append(written, "Private key written with 0600 permissions")
	}
	if exportP12 && len(rec.PrivateKeyPEM) > 0 {
		pfx, pErr := ca.EncodePKCS12(rec.CertPEM, rec.PrivateKeyPEM, rec.FullChainPEM, p12Pass)
		if pErr != nil {
			return true, pErr
		}
		defer clear(pfx)
		p12Path := filepath.Join(outDir, base+".p12")
		if err := fsutil.WriteFileAtomic(p12Path, pfx, 0o600, false); err != nil {
			return true, err
		}
		written = append(written, "PKCS#12 written with 0600 permissions: "+p12Path)
	}
	return a.showSuccess(ctx, "Exported Certificate", written), nil
}

func (a *app) flowX509Renew(ctx context.Context) (bool, error) {
	serial, ok, err := a.pickX509Cert(ctx, a.caVault(), "Select Certificate to Renew", "active")
	if err != nil || !ok {
		return true, err
	}
	var (
		ttlStr    = "90d"
		revokeOld = true
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("New Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewConfirm().
				Title("Revoke previous certificate as 'superseded'?").
				Value(&revokeOld),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	ttl, _ := ca.ParseTTL(ttlStr)
	res, err := a.svc.RenewX509Cert(ctx, service.RenewCertRequest{
		Vault:     a.caVault(),
		Query:     serial,
		TTL:       ttl,
		RevokeOld: revokeOld,
	})
	if err != nil {
		return true, err
	}
	defer clear(res.KeyPEM)
	return a.showSuccess(ctx, fmt.Sprintf("Renewed Certificate %q", res.Record.CommonName), []string{
		"New Serial: " + res.Record.Serial,
		"Expires:    " + res.Record.NotAfter.Format(time.RFC3339),
		"Cert Ref:   " + res.CertRef,
	}), nil
}

func (a *app) flowX509Revoke(ctx context.Context) (bool, error) {
	serial, ok, err := a.pickX509Cert(ctx, a.caVault(), "Select Certificate to Revoke", "active")
	if err != nil || !ok {
		return true, err
	}
	reason := string(ca.ReasonKeyCompromise)
	updateCRL := true
	confirm := false
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Revocation Reason").
				Options(
					huh.NewOption("Key Compromise", string(ca.ReasonKeyCompromise)),
					huh.NewOption("Superseded", string(ca.ReasonSuperseded)),
					huh.NewOption("Cessation of Operation", string(ca.ReasonCessationOfOperation)),
					huh.NewOption("Affiliation Changed", string(ca.ReasonAffiliationChanged)),
					huh.NewOption("Unspecified", string(ca.ReasonUnspecified)),
				).
				Value(&reason),
			huh.NewConfirm().
				Title("Rebuild issuing CA CRL immediately?").
				Value(&updateCRL),
			huh.NewConfirm().
				Title("Confirm revocation? This cannot be undone.").
				Value(&confirm),
		),
	))
	if err != nil || aborted || !confirm {
		return true, err
	}
	r, _, _ := ca.ParseRevocationReason(reason)
	res, err := a.svc.RevokeX509Cert(ctx, service.RevokeCertRequest{
		Vault:     a.caVault(),
		Query:     serial,
		Reason:    r,
		UpdateCRL: updateCRL,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		"Serial: " + res.Record.Serial,
		"Reason: " + res.Record.RevocationReason,
	}
	if res.CRL != nil {
		lines = append(lines, fmt.Sprintf("CRL:    Rebuilt #%d (%d revoked cert(s))", res.CRL.CRLNumber, res.CRL.RevokedCount))
	} else {
		lines = append(lines, "Next:   Run 'Generate & Export CRL' to publish this revocation.")
	}
	if res.DestWarning != "" {
		lines = append(lines, "Warn:   "+res.DestWarning)
	}
	return a.showSuccess(ctx, fmt.Sprintf("Revoked %q", res.Record.CommonName), lines), nil
}

func (a *app) flowX509RevokeCA(ctx context.Context) (bool, error) {
	cas, err := a.svc.ListX509CAs(ctx, a.caVault())
	if err != nil {
		return true, err
	}
	opts := make([]huh.Option[string], 0, len(cas))
	for _, c := range cas {
		if !strings.EqualFold(c.Role, "intermediate") || c.Status == store.StatusRevoked {
			continue
		}
		label := fmt.Sprintf("%s (issuer %s, expires %s)", c.Name, valueOrUnset(c.IssuerName), c.NotAfter.Format("2006-01-02"))
		opts = append(opts, huh.NewOption(label, c.Name))
	}
	if len(opts) == 0 {
		return true, fmt.Errorf("no active Intermediate CAs found in vault %q", valueOrUnset(a.caVault()))
	}

	var (
		selected  string
		reason    = string(ca.ReasonCACompromise)
		updateCRL = true
		confirm   = false
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Select Intermediate CA to Revoke").
				Options(opts...).
				Value(&selected),
			huh.NewSelect[string]().
				Title("Revocation Reason").
				Options(
					huh.NewOption("CA Compromise", string(ca.ReasonCACompromise)),
					huh.NewOption("Key Compromise", string(ca.ReasonKeyCompromise)),
					huh.NewOption("Superseded", string(ca.ReasonSuperseded)),
					huh.NewOption("Cessation of Operation", string(ca.ReasonCessationOfOperation)),
					huh.NewOption("Affiliation Changed", string(ca.ReasonAffiliationChanged)),
					huh.NewOption("Unspecified", string(ca.ReasonUnspecified)),
				).
				Value(&reason),
			huh.NewConfirm().
				Title("Rebuild issuing Root CA CRL immediately?").
				Value(&updateCRL),
			huh.NewConfirm().
				Title("Confirm Intermediate CA revocation? This cannot be undone.").
				Value(&confirm),
		),
	))
	if err != nil || aborted || !confirm {
		return true, err
	}

	r, _, _ := ca.ParseRevocationReason(reason)
	res, err := a.svc.RevokeX509CA(ctx, service.RevokeCARequest{
		Vault:     a.caVault(),
		RootVault: a.rootVault(),
		CAName:    selected,
		Reason:    r,
		UpdateCRL: updateCRL,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		"Serial: " + res.Record.Serial,
		"Reason: " + res.Record.RevocationReason,
	}
	if res.CRL != nil {
		lines = append(lines, fmt.Sprintf("CRL:    Rebuilt #%d for %q (%d revoked entries)", res.CRL.CRLNumber, res.CRL.CAName, res.CRL.RevokedCount))
	} else if res.Record.IssuerName != "" {
		lines = append(lines, fmt.Sprintf("Next:   Run 'Generate & Export CRL' for issuer CA %q.", res.Record.IssuerName))
	}
	return a.showSuccess(ctx, fmt.Sprintf("Revoked Intermediate CA %q", res.Record.Name), lines), nil
}

func (a *app) flowX509ExportCA(ctx context.Context) (bool, error) {
	picked, ok, err := a.pickX509CAAllVaults(ctx, "Select CA to Export")
	if err != nil || !ok {
		return true, err
	}
	caVault := picked.VaultName
	if caVault == "" {
		caVault = a.caVault()
	}
	var (
		fullChain = true
		outPath   = fsutil.SafeFileBase(picked.Name) + ".pem"
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().Title("Include full certificate chain?").Value(&fullChain),
			huh.NewInput().Title("Output Path").Validate(validateNonEmpty("Output path")).Value(&outPath),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	rec, err := a.svc.GetX509CA(ctx, caVault, picked.Name)
	if err != nil {
		return true, err
	}
	data := rec.CertPEM
	if fullChain && len(rec.ChainPEM) > 0 {
		data = rec.ChainPEM
	}
	if err := fsutil.WriteFileAtomic(outPath, data, 0o644, false); err != nil {
		return true, err
	}
	return a.showSuccess(ctx, "Exported CA Certificate", []string{"File: " + outPath}), nil
}

func (a *app) flowX509CRL(ctx context.Context) (bool, error) {
	picked, ok, err := a.pickX509CAAllVaults(ctx, "Select CA for CRL")
	if err != nil || !ok {
		return true, err
	}
	caVault := picked.VaultName
	if caVault == "" {
		caVault = a.caVault()
	}
	var (
		ttlStr  = "7d"
		outPath = fsutil.SafeFileBase(picked.Name) + ".crl.pem"
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().Title("CRL Validity TTL").Validate(validateTTLInput).Value(&ttlStr),
			huh.NewInput().Title("Output File (optional)").Value(&outPath),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	ttl, _ := ca.ParseTTL(ttlStr)
	rec, err := a.svc.GenerateCRL(ctx, service.GenerateCRLRequest{
		Vault:     caVault,
		CAName:    picked.Name,
		TTL:       ttl,
		SubVaults: []string{a.caVault()},
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		fmt.Sprintf("CRL Number:   #%d", rec.CRLNumber),
		fmt.Sprintf("Revoked Certs: %d", rec.RevokedCount),
		"Next Update:  " + rec.NextUpdate.Format(time.RFC3339),
	}
	if strings.TrimSpace(outPath) != "" {
		if err := fsutil.WriteFileAtomic(outPath, rec.CRLPEM, 0o644, true); err != nil {
			return true, err
		}
		lines = append(lines, "Wrote CRL:    "+outPath)
	}
	return a.showSuccess(ctx, "Generated CRL for "+picked.Name, lines), nil
}

func (a *app) flowX509Verify(ctx context.Context) (bool, error) {
	picked, ok, err := a.pickX509CAAllVaults(ctx, "Select Issuing CA")
	if err != nil || !ok {
		return true, err
	}
	caVault := picked.VaultName
	if caVault == "" {
		caVault = a.caVault()
	}
	var (
		certPath string
		dnsName  string
		checkCRL bool
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().Title("Certificate PEM Path").Validate(validateExistingFile).Value(&certPath),
			huh.NewInput().Title("Expected DNS Name (optional)").Value(&dnsName),
			huh.NewConfirm().Title("Check against stored CRL?").Value(&checkCRL),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return true, err
	}
	res, err := a.svc.VerifyX509Cert(ctx, service.VerifyCertRequest{
		Vault:     caVault,
		RootVault: a.rootVault(),
		CAName:    picked.Name,
		CertPEM:   pemBytes,
		DNSName:   dnsName,
		CheckCRL:  checkCRL,
	})
	if err != nil {
		return true, err
	}
	return a.showSuccess(ctx, "Certificate Validated", []string{
		"Common Name: " + res.CommonName,
		"Serial:      " + res.Serial,
		fmt.Sprintf("Chain Depth: %d", res.ChainDepth),
		fmt.Sprintf("CRL Checked: %t", res.CheckedCRL),
	}), nil
}

func listX509CAsForVaults(ctx context.Context, svc *service.Service, vaults ...string) ([]*store.X509CARecord, error) {
	var cas []*store.X509CARecord
	seenVaults := make(map[string]struct{}, len(vaults))
	seenCAs := make(map[string]struct{})
	for _, rawVault := range vaults {
		v := strings.TrimSpace(rawVault)
		if v == "" && len(seenVaults) > 0 {
			continue
		}
		vKey := strings.ToLower(v)
		if _, dup := seenVaults[vKey]; dup {
			continue
		}
		seenVaults[vKey] = struct{}{}

		list, err := svc.ListX509CAs(ctx, v)
		if err != nil {
			return nil, err
		}
		for _, c := range list {
			key := c.VaultID + ":" + c.ItemID + ":" + c.Name
			if _, exists := seenCAs[key]; !exists {
				seenCAs[key] = struct{}{}
				cas = append(cas, c)
			}
		}
	}
	return cas, nil
}

func (a *app) pickX509CAAllVaults(ctx context.Context, title string) (*store.X509CARecord, bool, error) {
	cas, err := listX509CAsForVaults(ctx, a.svc, a.caVault(), a.rootVault())
	if err != nil {
		return nil, false, err
	}
	if len(cas) == 0 {
		return nil, false, fmt.Errorf("no X.509 CAs found in configured vaults — initialize one first")
	}
	byKey := make(map[string]*store.X509CARecord, len(cas))
	opts := make([]huh.Option[string], 0, len(cas))
	for _, c := range cas {
		key := c.VaultName + "\x00" + c.Name
		byKey[key] = c
		label := fmt.Sprintf("%s (%s, vault %s, expires %s)", c.Name, c.Role, c.VaultName, c.NotAfter.Format("2006-01-02"))
		opts = append(opts, huh.NewOption(label, key))
	}
	var selected string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().Title(title).Options(opts...).Value(&selected),
		),
	))
	if err != nil || aborted {
		return nil, false, err
	}
	return byKey[selected], true, nil
}

func (a *app) confirmRootLeafIfNeeded(ctx context.Context, caRec *store.X509CARecord) (bool, bool, error) {
	if !strings.EqualFold(caRec.Role, "root") {
		return false, true, nil
	}
	proceed := false
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("CA %q is a Root CA. Sign a leaf certificate directly from it?", caRec.Name)).
				Description("Intermediate CAs are recommended for leaf issuance.").
				Value(&proceed),
		),
	))
	if err != nil || aborted || !proceed {
		return false, false, err
	}
	return true, true, nil
}

func (a *app) confirmWeakKeyIfNeeded(ctx context.Context, warning string) (bool, bool, error) {
	if warning == "" {
		return false, true, nil
	}
	proceed := false
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("Weak public key detected. Approve and sign anyway?").
				Description(warning).
				Value(&proceed),
		),
	))
	if err != nil || aborted || !proceed {
		return false, false, err
	}
	return true, true, nil
}

func (a *app) pickX509CA(ctx context.Context, vault, title string) (*store.X509CARecord, bool, error) {
	cas, err := a.svc.ListX509CAs(ctx, vault)
	if err != nil {
		return nil, false, err
	}
	if len(cas) == 0 {
		return nil, false, fmt.Errorf("no X.509 CAs found in vault %q — initialize one first", valueOrUnset(vault))
	}
	byName := make(map[string]*store.X509CARecord, len(cas))
	opts := make([]huh.Option[string], 0, len(cas))
	for _, c := range cas {
		byName[c.Name] = c
		statusTag := ""
		if c.Status == store.StatusRevoked {
			statusTag = " [REVOKED]"
		}
		label := fmt.Sprintf("%s (%s%s, expires %s)", c.Name, c.Role, statusTag, c.NotAfter.Format("2006-01-02"))
		opts = append(opts, huh.NewOption(label, c.Name))
	}
	var selected string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().Title(title).Options(opts...).Value(&selected),
		),
	))
	if err != nil || aborted {
		return nil, false, err
	}
	return byName[selected], true, nil
}

func (a *app) pickX509Cert(ctx context.Context, vault, title, statusFilter string) (string, bool, error) {
	certs, err := a.svc.ListX509Certs(ctx, vault, store.X509CertFilter{Status: statusFilter})
	if err != nil {
		return "", false, err
	}
	if len(certs) == 0 {
		return "", false, fmt.Errorf("no matching X.509 certificates found in vault %q", valueOrUnset(vault))
	}
	opts := make([]huh.Option[string], 0, len(certs))
	for _, c := range certs {
		opts = append(opts, huh.NewOption(formatX509CertOption(c), c.Serial))
	}
	var selected string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().Title(title).Options(opts...).Value(&selected),
		),
	))
	if err != nil || aborted {
		return "", false, err
	}
	return selected, true, nil
}

func (a *app) pickOptionalDestVault(ctx context.Context, defaultVault string) (string, bool, error) {
	vaults, err := a.svc.Store.ListVaults(ctx)
	if err != nil || len(vaults) <= 1 {
		return "", false, nil
	}
	opts := []huh.Option[string]{
		huh.NewOption(fmt.Sprintf("Same as CA vault (%s)", valueOrUnset(defaultVault)), ""),
	}
	for _, v := range vaults {
		if strings.EqualFold(v.Title, defaultVault) || v.ID == defaultVault {
			continue
		}
		opts = append(opts, huh.NewOption(fmt.Sprintf("Destination vault: %s", v.Title), v.Title))
	}
	var selected string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Destination Vault for Issued Key & Certificate").
				Options(opts...).
				Value(&selected),
		),
	))
	return selected, aborted, err
}

func formatX509CertOption(c *store.X509CertRecord) string {
	short := c.Serial
	if len(short) > 8 {
		short = short[:8]
	}
	return fmt.Sprintf("%s [%s] (%s, %s, exp %s)", c.CommonName, short, c.Profile, c.Status, c.NotAfter.Format("2006-01-02"))
}
