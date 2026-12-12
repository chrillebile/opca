//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/1password/onepassword-sdk-go"
	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/internal/store/onepassword"
)

func TestOnePasswordLiveRoundTrip(t *testing.T) {
	token := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN")
	vault := os.Getenv("OPCA_TEST_VAULT")
	if token == "" || vault == "" {
		t.Skip("set OP_SERVICE_ACCOUNT_TOKEN and OPCA_TEST_VAULT to run live 1Password integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	client, err := onepassword.NewClient(ctx, onepassword.ClientConfig{
		AuthMode:            onepassword.AuthModeServiceAccount,
		ServiceAccountToken: token,
		Version:             "integration-test",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	st := onepassword.NewStore(client)
	svc := service.New(st)

	type itemRef struct{ vaultID, itemID string }
	var createdItems []itemRef
	seenItems := make(map[string]struct{})
	track := func(vaultID, itemID string) {
		if vaultID == "" || itemID == "" {
			return
		}
		k := vaultID + ":" + itemID
		if _, exists := seenItems[k]; exists {
			return
		}
		seenItems[k] = struct{}{}
		createdItems = append(createdItems, itemRef{vaultID: vaultID, itemID: itemID})
	}
	t.Cleanup(func() {
		cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancelCleanup()
		for _, it := range createdItems {
			_ = client.Items().Delete(cleanupCtx, it.vaultID, it.itemID)
		}
	})

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rootName := "opca-it-root-" + suffix
	interName := "opca-it-inter-" + suffix
	inter2Name := "opca-it-inter2-" + suffix
	sshName := "opca-it-ssh-" + suffix

	// 1. X.509 Root + Intermediate + Cert + Revoke (--update-crl) + CRL + Verify
	rootRes, err := svc.InitRootCA(ctx, service.InitRootRequest{
		Name:       rootName,
		Vault:      vault,
		CommonName: "OPCA Integration Root " + suffix,
		TTL:        2 * 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("InitRootCA: %v", err)
	}
	track(rootRes.Record.VaultID, rootRes.Record.ItemID)

	interRes, err := svc.InitIntermediateCA(ctx, service.InitIntermediateRequest{
		Name:       interName,
		Vault:      vault,
		IssuerName: rootName,
		CommonName: "OPCA Integration Intermediate " + suffix,
		TTL:        365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("InitIntermediateCA: %v", err)
	}
	track(interRes.Record.VaultID, interRes.Record.ItemID)

	sans, _ := ca.ParseSANs([]string{"dns:it-" + suffix + ".internal"})
	leafRes, err := svc.IssueX509Cert(ctx, service.IssueCertRequest{
		Vault:      vault,
		CAName:     interName,
		CommonName: "it-" + suffix + ".internal",
		Profile:    ca.ProfileServer,
		SANs:       sans,
		TTL:        30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueX509Cert: %v", err)
	}
	track(leafRes.Record.VaultID, leafRes.Record.ItemID)

	revLeaf, err := svc.RevokeX509Cert(ctx, service.RevokeCertRequest{
		Vault:     vault,
		Query:     leafRes.Record.Serial,
		Reason:    ca.ReasonKeyCompromise,
		UpdateCRL: true,
	})
	if err != nil {
		t.Fatalf("RevokeX509Cert: %v", err)
	}
	if revLeaf.CRL == nil || revLeaf.CRL.RevokedCount != 1 {
		t.Fatalf("expected UpdateCRL to rebuild CRL with 1 entry, got %+v", revLeaf.CRL)
	}
	track(revLeaf.CRL.VaultID, revLeaf.CRL.ItemID)

	if _, err := svc.VerifyX509Cert(ctx, service.VerifyCertRequest{
		Vault:    vault,
		CAName:   interName,
		CertPEM:  leafRes.CertPEM,
		DNSName:  "it-" + suffix + ".internal",
		CheckCRL: true,
	}); err == nil {
		t.Fatal("expected revoked cert to fail CRL check in live 1Password vault")
	}

	fetchedCRL, err := svc.GetCRL(ctx, vault, interName)
	if err != nil || fetchedCRL.RevokedCount != 1 {
		t.Fatalf("GetCRL: got=%+v err=%v", fetchedCRL, err)
	}

	// 2. Intermediate CA revocation + Root CRL rebuild
	inter2Res, err := svc.InitIntermediateCA(ctx, service.InitIntermediateRequest{
		Name:       inter2Name,
		Vault:      vault,
		IssuerName: rootName,
		CommonName: "OPCA Integration Intermediate 2 " + suffix,
		TTL:        365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("InitIntermediateCA #2: %v", err)
	}
	track(inter2Res.Record.VaultID, inter2Res.Record.ItemID)

	revCARes, err := svc.RevokeX509CA(ctx, service.RevokeCARequest{
		Vault:     vault,
		RootVault: vault,
		CAName:    inter2Name,
		Reason:    ca.ReasonCACompromise,
		UpdateCRL: true,
	})
	if err != nil {
		t.Fatalf("RevokeX509CA: %v", err)
	}
	if revCARes.Record.Status != store.StatusRevoked {
		t.Fatalf("expected revoked status on intermediate CA, got %q", revCARes.Record.Status)
	}
	if revCARes.CRL == nil || revCARes.CRL.RevokedCount < 1 {
		t.Fatalf("expected Root CRL rebuild on intermediate CA revocation, got %+v", revCARes.CRL)
	}
	track(revCARes.CRL.VaultID, revCARes.CRL.ItemID)

	parsedRootCRL, err := ca.ParseCRLPEM(revCARes.CRL.CRLPEM)
	if err != nil {
		t.Fatalf("ParseCRLPEM(root): %v", err)
	}
	inter2Serial, err := ca.ParseSerial(inter2Res.Record.Serial)
	if err != nil {
		t.Fatal(err)
	}
	foundInterInCRL := false
	for _, e := range parsedRootCRL.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(inter2Serial) == 0 {
			foundInterInCRL = true
			break
		}
	}
	if !foundInterInCRL {
		t.Fatalf("expected revoked intermediate serial %s in Root CRL", inter2Res.Record.Serial)
	}

	// 3. Optional cross-vault stable destination upsert + renewal inheritance
	if destVault := strings.TrimSpace(os.Getenv("OPCA_TEST_DEST_VAULT")); destVault != "" {
		splitCN := "split-" + suffix + ".internal"
		splitSANs, _ := ca.ParseSANs([]string{"dns:" + splitCN})
		splitRes, err := svc.IssueX509Cert(ctx, service.IssueCertRequest{
			Vault:      vault,
			DestVault:  destVault,
			CAName:     interName,
			CommonName: splitCN,
			Profile:    ca.ProfileServer,
			SANs:       splitSANs,
			TTL:        24 * time.Hour,
		})
		if err != nil {
			t.Fatalf("IssueX509Cert(DestVault): %v", err)
		}
		track(splitRes.Record.VaultID, splitRes.Record.ItemID)
		if splitLedger, lErr := svc.GetX509Cert(ctx, vault, splitRes.Record.Serial); lErr == nil {
			track(splitLedger.VaultID, splitLedger.ItemID)
		}
		if wantTitle := store.StableX509DestTitle(splitCN); splitRes.Record.ItemTitle != wantTitle {
			t.Fatalf("expected stable dest title %q, got %q", wantTitle, splitRes.Record.ItemTitle)
		}

		renewRes, err := svc.RenewX509Cert(ctx, service.RenewCertRequest{
			Vault:     vault,
			Query:     splitRes.Record.Serial,
			TTL:       48 * time.Hour,
			RevokeOld: true,
		})
		if err != nil {
			t.Fatalf("RenewX509Cert(DestVault): %v", err)
		}
		track(renewRes.Record.VaultID, renewRes.Record.ItemID)
		if renewLedger, lErr := svc.GetX509Cert(ctx, vault, renewRes.Record.Serial); lErr == nil {
			track(renewLedger.VaultID, renewLedger.ItemID)
		}
		if renewRes.Record.ItemID != splitRes.Record.ItemID {
			t.Fatalf("expected renewal to upsert same destination item ID %q, got %q", splitRes.Record.ItemID, renewRes.Record.ItemID)
		}
	}

	// 4. OpenSSH User CA + Sign + Revoke (--update-krl) + KRL + NativeSSHItem + ResolveSecret + ArchiveItem
	sshCA, err := svc.InitSSHCA(ctx, service.InitSSHCARequest{
		Name:  sshName,
		Vault: vault,
		Role:  sshca.RoleUser,
	})
	if err != nil {
		t.Fatalf("InitSSHCA: %v", err)
	}
	track(sshCA.Record.VaultID, sshCA.Record.ItemID)

	resolvedCAPub, err := svc.ResolveSecret(ctx, sshCA.PubRef)
	if err != nil {
		t.Fatalf("ResolveSecret(sshCA.PubRef): %v", err)
	}
	if strings.TrimSpace(resolvedCAPub) == "" {
		t.Fatal("expected non-empty resolved SSH CA public key via op://")
	}

	userKey, err := sshca.GenerateKey(sshca.KeyTypeEd25519, "it@opca")
	if err != nil {
		t.Fatal(err)
	}
	sshCert, err := svc.SignSSHKey(ctx, service.SignSSHRequest{
		Vault:          vault,
		CAName:         sshName,
		PublicKeyBytes: []byte(userKey.AuthorizedKey),
		KeyID:          "it-" + suffix,
		Principals:     []string{"deploy"},
		TTL:            time.Hour,
	})
	if err != nil {
		t.Fatalf("SignSSHKey: %v", err)
	}
	track(sshCert.Record.VaultID, sshCert.Record.ItemID)

	revSSH, err := svc.RevokeSSHCert(ctx, service.RevokeSSHRequest{
		Vault:     vault,
		Query:     sshCert.Record.Serial,
		UpdateKRL: true,
	})
	if err != nil {
		t.Fatalf("RevokeSSHCert: %v", err)
	}
	if revSSH.KRL == nil || revSSH.KRL.RevokedCount != 1 {
		t.Fatalf("expected UpdateKRL to rebuild KRL with 1 revoked entry, got %+v", revSSH.KRL)
	}
	track(revSSH.KRL.VaultID, revSSH.KRL.ItemID)

	fetchedKRL, err := svc.GetKRL(ctx, vault, sshName)
	if err != nil || len(fetchedKRL.KRLBytes) == 0 || fetchedKRL.RevokedCount != 1 {
		t.Fatalf("GetKRL: got=%+v err=%v", fetchedKRL, err)
	}

	nativeSSH, err := svc.IssueSSHCert(ctx, service.IssueSSHRequest{
		Vault:         vault,
		CAName:        sshName,
		KeyType:       sshca.KeyTypeEd25519,
		KeyID:         "native-" + suffix,
		Principals:    []string{"alice"},
		TTL:           time.Hour,
		NativeSSHItem: true,
	})
	if err != nil {
		t.Fatalf("IssueSSHCert(NativeSSHItem): %v", err)
	}
	track(nativeSSH.Record.VaultID, nativeSSH.Record.ItemID)
	if !nativeSSH.Record.NativeSSHItem {
		t.Fatal("expected NativeSSHItem=true on issued SSH key item")
	}
	resolvedCert, err := svc.ResolveSecret(ctx, nativeSSH.CertRef)
	if err != nil || !strings.Contains(resolvedCert, "ssh-ed25519-cert-v01@openssh.com") {
		t.Fatalf("ResolveSecret(nativeSSH.CertRef): got=%q err=%v", resolvedCert, err)
	}

	if err := st.ArchiveItem(ctx, vault, nativeSSH.Record.ItemID); err != nil {
		t.Fatalf("ArchiveItem: %v", err)
	}
	if _, err := svc.GetSSHCert(ctx, vault, nativeSSH.Record.Serial); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected archived SSH cert lookup to return ErrNotFound, got %v", err)
	}

	// Confirm item deletion API reference compiles cleanly
	var _ = sdk.ItemStateActive
}
