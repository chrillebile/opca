package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "key.pem")

	if err := WriteFileAtomic(target, []byte("secret-1"), 0o600, false); err != nil {
		t.Fatalf("WriteFileAtomic initial write failed: %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}

	// Refuse overwrite without force
	if err := WriteFileAtomic(target, []byte("secret-2"), 0o600, false); err == nil {
		t.Fatal("expected overwrite refusal when force=false")
	}

	// Overwrite with force
	if err := WriteFileAtomic(target, []byte("secret-2"), 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic force overwrite failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret-2" {
		t.Fatalf("unexpected content %q", string(got))
	}
}

func TestSafeFileBase(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"api.internal", "api.internal"},
		{"*.internal", "wildcard.internal"},
		{"alice@corp", "alice@corp"},
		{"ci-bot", "ci-bot"},
		{"team/alice", "team_alice"},
		{`a\b`, "a_b"},
		{"../../.ssh/authorized_keys", "ssh_authorized_keys"},
		{"..", "cert"},
		{"...", "cert"},
		{"alice smith", "alice_smith"},
		{"   ", "cert"},
	}
	for _, tc := range cases {
		if got := SafeFileBase(tc.in); got != tc.want {
			t.Errorf("SafeFileBase(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
