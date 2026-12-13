package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"charm.land/huh/v2"
	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
)

func (a *app) sshMenu(ctx context.Context) (bool, error) {
	for {
		var action string
		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("OpenSSH Certificate Authority").
					Options(
						huh.NewOption("Sign Existing SSH Public Key (~/.ssh/*.pub)", "sign"),
						huh.NewOption("Issue New SSH Keypair + Certificate", "issue"),
						huh.NewOption("List / Inspect SSH Certificates", "list"),
						huh.NewOption("Revoke SSH Certificate", "revoke"),
						huh.NewOption("Initialize SSH User or Host CA", "init-ca"),
						huh.NewOption("Show sshd_config / known_hosts Snippet", "snippet"),
						huh.NewOption("Generate & Export SSH KRL", "krl"),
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
		case "init-ca":
			cont, err = a.flowSSHInitCA(ctx)
		case "sign":
			cont, err = a.flowSSHSign(ctx)
		case "issue":
			cont, err = a.flowSSHIssue(ctx)
		case "list":
			cont, err = a.flowSSHListInspect(ctx)
		case "revoke":
			cont, err = a.flowSSHRevoke(ctx)
		case "snippet":
			cont, err = a.flowSSHSnippet(ctx)
		case "krl":
			cont, err = a.flowSSHKRL(ctx)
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

func (a *app) flowSSHInitCA(ctx context.Context) (bool, error) {
	var (
		name    string
		roleStr = string(sshca.RoleUser)
		keyType = string(sshca.KeyTypeEd25519)
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("SSH CA Name").
				Placeholder("eng-user-ca").
				Validate(validateNonEmpty("SSH CA name")).
				Value(&name),
			huh.NewSelect[string]().
				Title("CA Role").
				Options(
					huh.NewOption("User CA (signs user login keys)", string(sshca.RoleUser)),
					huh.NewOption("Host CA (signs server host keys)", string(sshca.RoleHost)),
				).
				Value(&roleStr),
			huh.NewSelect[string]().
				Title("Key Algorithm").
				Options(
					huh.NewOption("Ed25519 (Recommended)", string(sshca.KeyTypeEd25519)),
					huh.NewOption("ECDSA P-256", string(sshca.KeyTypeECDSAP256)),
					huh.NewOption("ECDSA P-384", string(sshca.KeyTypeECDSAP384)),
					huh.NewOption("RSA 4096", string(sshca.KeyTypeRSA4096)),
				).
				Value(&keyType),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	role, _ := sshca.ParseRole(roleStr)
	kt, _ := sshca.ParseKeyType(keyType)
	res, err := a.svc.InitSSHCA(ctx, service.InitSSHCARequest{
		Name:    name,
		Vault:   a.sshVault(),
		Role:    role,
		KeyType: kt,
	})
	if err != nil {
		return true, err
	}
	return a.showSuccess(ctx, fmt.Sprintf("Created OpenSSH %s CA %q", res.Record.Role, res.Record.Name), []string{
		"Vault:       " + res.Record.VaultName,
		"Fingerprint: " + res.Record.FingerprintSHA256,
		"Key Ref:     " + res.KeyRef,
		"Public Key:  " + strings.TrimSpace(res.Record.PublicKey),
	}), nil
}

func (a *app) flowSSHSign(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickSSHCA(ctx, a.sshVault(), "Select SSH CA")
	if err != nil || !ok {
		return true, err
	}

	home, _ := os.UserHomeDir()
	discovered := discoverSSHPubKeys(home)

	var pubPath string
	if len(discovered) > 0 {
		opts := make([]huh.Option[string], 0, len(discovered)+1)
		for _, p := range discovered {
			opts = append(opts, huh.NewOption(p, p))
		}
		opts = append(opts, huh.NewOption("Enter custom public key path...", "__custom__"))

		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("Select SSH Public Key to Sign").
					Options(opts...).
					Value(&pubPath),
			),
		))
		if err != nil || aborted {
			return true, err
		}
	} else {
		pubPath = "__custom__"
	}

	if pubPath == "__custom__" {
		var custom string
		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewInput().
					Title("SSH Public Key Path (.pub)").
					Validate(validateExistingFile).
					Value(&custom),
			),
		))
		if err != nil || aborted {
			return true, err
		}
		pubPath = custom
	}

	defaultTTL := "8h"
	if caRec.Role == string(sshca.RoleHost) {
		defaultTTL = "90d"
	}
	var (
		principalsRaw string
		keyID         string
		ttlStr        = defaultTTL
		forceCmd      string
		sourceCIDRs   string
		hostsRaw      string
		outPath       = defaultSSHCertOutPath(pubPath)
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Valid Principals (comma-separated)").
				Placeholder("alice,deploy").
				Validate(validateNonEmpty("Principals")).
				Value(&principalsRaw),
			huh.NewInput().
				Title("Key ID (optional, defaults to key comment or first principal)").
				Placeholder("alice@corp").
				Value(&keyID),
			huh.NewInput().
				Title("Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("Force Command (optional critical option)").
				Value(&forceCmd),
			huh.NewInput().
				Title("Source Address CIDRs (optional, comma-separated)").
				Value(&sourceCIDRs),
			huh.NewInput().
				Title("SSH Hosts / Bookmarks (optional, comma-separated, e.g. user@host)").
				Value(&hostsRaw),
			huh.NewInput().
				Title("Output Certificate Path").
				Value(&outPath),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return true, err
	}
	weakWarn, err := sshca.CheckPublicKeyBytesStrength(pubBytes)
	if err != nil {
		return true, err
	}
	allowWeakKey, ok, err := a.confirmWeakKeyIfNeeded(ctx, weakWarn)
	if err != nil || !ok {
		return true, err
	}
	ttl, _ := ca.ParseTTL(ttlStr)

	res, err := a.svc.SignSSHKey(ctx, service.SignSSHRequest{
		Vault:          a.sshVault(),
		CAName:         caRec.Name,
		PublicKeyBytes: pubBytes,
		KeyID:          keyID,
		Principals:     parseCommaList(principalsRaw),
		TTL:            ttl,
		ForceCommand:   forceCmd,
		SourceAddress:  parseCommaList(sourceCIDRs),
		Hosts:          parseCommaList(hostsRaw),
		AllowWeakKey:   allowWeakKey,
	})
	if err != nil {
		return true, err
	}

	lines := []string{
		"Serial:      " + res.Record.Serial,
		"Principals:  " + strings.Join(res.Record.Principals, ", "),
		"Valid Until: " + res.Record.ValidBefore.Format(time.RFC3339),
		"Cert Ref:    " + res.CertRef,
	}
	if strings.TrimSpace(outPath) != "" {
		if err := fsutil.WriteFileAtomic(outPath, []byte(res.CertAuthorized), 0o644, true); err != nil {
			return true, err
		}
		lines = append(lines, "Wrote Cert:  "+outPath)
	}
	return a.showSuccess(ctx, "Signed SSH Certificate", lines), nil
}

func (a *app) flowSSHIssue(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickSSHCA(ctx, a.sshVault(), "Select SSH CA")
	if err != nil || !ok {
		return true, err
	}
	defaultTTL := "8h"
	if caRec.Role == string(sshca.RoleHost) {
		defaultTTL = "90d"
	}
	var (
		principalsRaw string
		keyID         string
		keyType       = string(sshca.KeyTypeEd25519)
		ttlStr        = defaultTTL
		hostsRaw      string
		outDir        string
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Valid Principals (comma-separated)").
				Validate(validateNonEmpty("Principals")).
				Value(&principalsRaw),
			huh.NewInput().
				Title("Key ID").
				Validate(validateNonEmpty("Key ID")).
				Value(&keyID),
			huh.NewSelect[string]().
				Title("Key Algorithm").
				Options(
					huh.NewOption("Ed25519 (Recommended)", string(sshca.KeyTypeEd25519)),
					huh.NewOption("ECDSA P-256", string(sshca.KeyTypeECDSAP256)),
					huh.NewOption("RSA 4096", string(sshca.KeyTypeRSA4096)),
				).
				Value(&keyType),
			huh.NewInput().
				Title("Validity TTL").
				Validate(validateTTLInput).
				Value(&ttlStr),
			huh.NewInput().
				Title("SSH Hosts / Bookmarks (optional, comma-separated, e.g. user@host)").
				Value(&hostsRaw),
			huh.NewInput().
				Title("Export Directory (optional)").
				Value(&outDir),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	kt, _ := sshca.ParseKeyType(keyType)
	var nativeSSHItem bool
	if caRec.Role == string(sshca.RoleUser) && sshca.SupportsNative1PasswordSSHItem(kt) {
		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Store as native 1Password SSH Key item (compatible with 1Password SSH Agent)?").
					Description("Leave No to store as a Secure Note with a concealed private_key field.").
					Value(&nativeSSHItem),
			),
		))
		if err != nil || aborted {
			return true, err
		}
	}

	destVault, aborted, err := a.pickOptionalDestVault(ctx, a.sshVault())
	if err != nil || aborted {
		return true, err
	}

	ttl, _ := ca.ParseTTL(ttlStr)
	res, err := a.svc.IssueSSHCert(ctx, service.IssueSSHRequest{
		Vault:         a.sshVault(),
		DestVault:     destVault,
		CAName:        caRec.Name,
		KeyType:       kt,
		KeyID:         keyID,
		Principals:    parseCommaList(principalsRaw),
		TTL:           ttl,
		Hosts:         parseCommaList(hostsRaw),
		NativeSSHItem: nativeSSHItem,
	})
	if err != nil {
		return true, err
	}
	defer clear(res.PrivateKeyPEM)

	lines := []string{
		"Vault:       " + res.Record.VaultName,
		"Serial:      " + res.Record.Serial,
		"Valid Until: " + res.Record.ValidBefore.Format(time.RFC3339),
	}
	if res.Record.NativeSSHItem {
		lines = append(lines, "Item Type:   1Password SSH Key (SSH Agent compatible)")
	}
	lines = append(lines,
		"Key Ref:     "+res.KeyRef,
		"Cert Ref:    "+res.CertRef,
	)
	if strings.TrimSpace(outDir) != "" {
		base := "id_" + fsutil.SafeFileBase(keyID)
		if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base), res.PrivateKeyPEM, 0o600, false); err != nil {
			return true, err
		}
		if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base+".pub"), []byte(res.PublicKey), 0o644, false); err != nil {
			return true, err
		}
		if err := fsutil.WriteFileAtomic(filepath.Join(outDir, base+"-cert.pub"), []byte(res.CertAuthorized), 0o644, false); err != nil {
			return true, err
		}
		lines = append(lines, "Exported To: "+outDir)
	}
	if res.Record.NativeSSHItem {
		base := "id_" + fsutil.SafeFileBase(res.Record.KeyID)
		pubHint := filepath.Join("~/.ssh", base+".pub")
		certHint := filepath.Join("~/.ssh", base+"-cert.pub")
		if strings.TrimSpace(outDir) != "" {
			pubHint = filepath.Join(outDir, base+".pub")
			certHint = filepath.Join(outDir, base+"-cert.pub")
		}
		lines = append(lines, "", "# Pair with 1Password SSH Agent in ~/.ssh/config:")
		lines = append(lines, strings.Split(strings.TrimSpace(sshca.FormatSSHClientConfig("*", pubHint, certHint)), "\n")...)
	}
	return a.showSuccess(ctx, "Issued SSH Keypair + Certificate", lines), nil
}

func (a *app) flowSSHListInspect(ctx context.Context) (bool, error) {
	serial, ok, err := a.pickSSHCert(ctx, a.sshVault(), "Select SSH Certificate", "")
	if err != nil || !ok {
		return true, err
	}
	rec, err := a.svc.GetSSHCert(ctx, a.sshVault(), serial)
	if err != nil {
		return true, err
	}
	defer clear(rec.PrivateKeyPEM)

	lines := []string{
		"Serial:      " + rec.Serial,
		"Role:        " + rec.Role,
		"Principals:  " + strings.Join(rec.Principals, ", "),
		"CA:          " + rec.CAName,
		"Status:      " + string(rec.Status),
		"Valid Until: " + rec.ValidBefore.Format(time.RFC3339),
	}
	if len(rec.Hosts) > 0 {
		lines = append(lines, "Hosts:       "+strings.Join(rec.Hosts, ", "))
	}
	lines = append(lines, "Cert Ref:    "+store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"))
	return a.showSuccess(ctx, "SSH Certificate: "+rec.KeyID, lines), nil
}

func (a *app) flowSSHRevoke(ctx context.Context) (bool, error) {
	serial, ok, err := a.pickSSHCert(ctx, a.sshVault(), "Select SSH Certificate to Revoke", "active")
	if err != nil || !ok {
		return true, err
	}
	var (
		reason    = "revoked"
		updateKRL = true
		confirm   bool
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().Title("Revocation Reason").Value(&reason),
			huh.NewConfirm().Title("Rebuild SSH KRL immediately?").Value(&updateKRL),
			huh.NewConfirm().Title("Confirm SSH certificate revocation?").Value(&confirm),
		),
	))
	if err != nil || aborted || !confirm {
		return true, err
	}
	res, err := a.svc.RevokeSSHCert(ctx, service.RevokeSSHRequest{
		Vault:     a.sshVault(),
		Query:     serial,
		Reason:    reason,
		UpdateKRL: updateKRL,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		"Serial: " + res.Record.Serial,
	}
	if res.KRL != nil {
		lines = append(lines, fmt.Sprintf("KRL:    Rebuilt v%d (%d revoked cert(s))", res.KRL.Version, res.KRL.RevokedCount))
	} else {
		lines = append(lines, "Next:   Run 'Generate & Export SSH KRL' to update your KRL file.")
	}
	if res.DestWarning != "" {
		lines = append(lines, "Warn:   "+res.DestWarning)
	}
	return a.showSuccess(ctx, fmt.Sprintf("Revoked SSH Certificate %q", res.Record.KeyID), lines), nil
}

func (a *app) flowSSHSnippet(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickSSHCA(ctx, a.sshVault(), "Select SSH CA")
	if err != nil || !ok {
		return true, err
	}
	role, _ := sshca.ParseRole(caRec.Role)
	snippet := sshca.FormatSSHDConfig(caRec.Name, role, caRec.PublicKey)
	return a.showSuccess(ctx, fmt.Sprintf("OpenSSH Config for %s (%s CA)", caRec.Name, caRec.Role), strings.Split(strings.TrimSpace(snippet), "\n")), nil
}

func (a *app) flowSSHKRL(ctx context.Context) (bool, error) {
	caRec, ok, err := a.pickSSHCA(ctx, a.sshVault(), "Select SSH CA for KRL")
	if err != nil || !ok {
		return true, err
	}
	var (
		comment string
		outPath = caRec.Name + ".krl"
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().Title("KRL Comment (optional)").Value(&comment),
			huh.NewInput().Title("Output File (optional)").Value(&outPath),
		),
	))
	if err != nil || aborted {
		return true, err
	}
	rec, err := a.svc.GenerateKRL(ctx, service.GenerateKRLRequest{
		Vault:   a.sshVault(),
		CAName:  caRec.Name,
		Comment: comment,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		fmt.Sprintf("KRL Version:   v%d", rec.Version),
		fmt.Sprintf("Revoked Certs: %d", rec.RevokedCount),
	}
	if strings.TrimSpace(outPath) != "" {
		if err := fsutil.WriteFileAtomic(outPath, rec.KRLBytes, 0o644, true); err != nil {
			return true, err
		}
		lines = append(lines, "Wrote KRL:     "+outPath)
	}
	return a.showSuccess(ctx, "Generated SSH KRL for "+caRec.Name, lines), nil
}

func (a *app) pickSSHCA(ctx context.Context, vault, title string) (*store.SSHCARecord, bool, error) {
	cas, err := a.svc.ListSSHCAs(ctx, vault)
	if err != nil {
		return nil, false, err
	}
	if len(cas) == 0 {
		return nil, false, fmt.Errorf("no SSH CAs found in vault %q — initialize one first", valueOrUnset(vault))
	}
	byName := make(map[string]*store.SSHCARecord, len(cas))
	opts := make([]huh.Option[string], 0, len(cas))
	for _, c := range cas {
		byName[c.Name] = c
		opts = append(opts, huh.NewOption(fmt.Sprintf("%s (%s, %s)", c.Name, c.Role, c.KeyType), c.Name))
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

func (a *app) pickSSHCert(ctx context.Context, vault, title, statusFilter string) (string, bool, error) {
	certs, err := a.svc.ListSSHCerts(ctx, vault, store.SSHCertFilter{Status: statusFilter})
	if err != nil {
		return "", false, err
	}
	if len(certs) == 0 {
		return "", false, fmt.Errorf("no matching SSH certificates found in vault %q", valueOrUnset(vault))
	}
	opts := make([]huh.Option[string], 0, len(certs))
	for _, c := range certs {
		label := fmt.Sprintf("%s [%s] (%s, %s, exp %s)", c.KeyID, c.Serial, c.Role, c.Status, c.ValidBefore.Format("2006-01-02"))
		opts = append(opts, huh.NewOption(label, c.Serial))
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

func discoverSSHPubKeys(homeDir string) []string {
	if strings.TrimSpace(homeDir) == "" {
		return nil
	}
	sshDir := filepath.Join(homeDir, ".ssh")
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".pub") && !strings.HasSuffix(name, "-cert.pub") {
			out = append(out, filepath.Join(sshDir, name))
		}
	}
	slices.Sort(out)
	return out
}

func defaultSSHCertOutPath(pubPath string) string {
	trimmed := strings.TrimSpace(pubPath)
	if trimmed == "" {
		return ""
	}
	if strings.HasSuffix(trimmed, ".pub") {
		return strings.TrimSuffix(trimmed, ".pub") + "-cert.pub"
	}
	return trimmed + "-cert.pub"
}
