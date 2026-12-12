package onepassword

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/1password/onepassword-sdk-go"
)

func TestParseAuthMode(t *testing.T) {
	cases := []struct {
		raw     string
		want    AuthMode
		wantErr bool
	}{
		{"", AuthModeAuto, false},
		{"  ", AuthModeAuto, false},
		{"auto", AuthModeAuto, false},
		{" AUTO ", AuthModeAuto, false},
		{"desktop", AuthModeDesktop, false},
		{"Desktop", AuthModeDesktop, false},
		{"service-account", AuthModeServiceAccount, false},
		{"SERVICE-ACCOUNT", AuthModeServiceAccount, false},
		{"invalid", "", true},
	}
	for _, tc := range cases {
		got, err := ParseAuthMode(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseAuthMode(%q) err=%v wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseAuthMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestNewClientValidation(t *testing.T) {
	ctx := context.Background()
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "")

	tests := []struct {
		name string
		cfg  ClientConfig
	}{
		{
			name: "service-account without token",
			cfg:  ClientConfig{AuthMode: AuthModeServiceAccount},
		},
		{
			name: "desktop without account name",
			cfg:  ClientConfig{AuthMode: AuthModeDesktop},
		},
		{
			name: "auto without token or desktop account",
			cfg:  ClientConfig{AuthMode: AuthModeAuto},
		},
		{
			name: "unsupported auth mode",
			cfg:  ClientConfig{AuthMode: AuthMode("bogus")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClient(ctx, tc.cfg); err == nil {
				t.Fatalf("expected NewClient(%+v) error, got nil", tc.cfg)
			}
		})
	}
}

func TestUniqueAttachmentFieldIDAndSelectAttachment(t *testing.T) {
	existing := []sdk.ItemFile{
		{FieldID: "crl_pem_v1", Attributes: sdk.FileAttributes{Name: "crl.pem"}},
		{FieldID: "crl_pem_v2", Attributes: sdk.FileAttributes{Name: "crl.pem"}},
	}

	id3 := uniqueAttachmentFieldID(existing, "crl_pem", 3)
	if id3 != "crl_pem_v3" {
		t.Fatalf("uniqueAttachmentFieldID(v3) = %q, want crl_pem_v3", id3)
	}

	id2 := uniqueAttachmentFieldID(existing, "crl_pem", 2)
	if !strings.HasPrefix(id2, "crl_pem_v2_") {
		t.Fatalf("expected unique suffix on colliding version, got %q", id2)
	}

	got, ok := selectAttachment(existing, "crl_pem_v1")
	if !ok || got.FieldID != "crl_pem_v1" {
		t.Fatalf("selectAttachment(v1) = %+v ok=%v", got, ok)
	}

	// Missing preferred ID falls back to the newest (last) attachment.
	fallback, ok := selectAttachment(existing, "crl_pem_v99")
	if !ok || fallback.FieldID != "crl_pem_v2" {
		t.Fatalf("expected last attachment fallback, got %+v ok=%v", fallback, ok)
	}

	if _, ok := selectAttachment(nil, "crl_pem_v1"); ok {
		t.Fatal("expected selectAttachment(nil) = false")
	}
}
