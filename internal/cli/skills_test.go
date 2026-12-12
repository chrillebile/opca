package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/skills"
)

func runOfflineCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	var errOut bytes.Buffer
	cmd := NewRootCmd(Deps{
		Version: "test",
		In:      strings.NewReader(""),
		Out:     &out,
		Err:     &errOut,
		IsTTY:   func() bool { return false },
		StoreFactory: func(context.Context, *config.Config, GlobalFlags) (store.Store, error) {
			return nil, errors.New("unexpected 1Password StoreFactory call in offline command")
		},
	})
	cmd.SetArgs(append([]string{"--non-interactive"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestSkillsListShowAndInstall(t *testing.T) {
	// 1. skills list (text + JSON) includes both opca and opca-home-assistant-mtls
	listOut, err := runOfflineCLI(t, "skills", "list")
	if err != nil {
		t.Fatalf("skills list: %v", err)
	}
	for _, want := range []string{"opca", "opca-home-assistant-mtls", "SKILL.md", "references/x509.md", "references/ssh.md"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("expected %q in skills list output:\n%s", want, listOut)
		}
	}

	listJSONOut, err := runOfflineCLI(t, "--json", "skills", "list")
	if err != nil {
		t.Fatalf("skills list --json: %v", err)
	}
	var parsedList skillsListOutput
	if err := json.Unmarshal([]byte(listJSONOut), &parsedList); err != nil {
		t.Fatalf("unmarshal skills list --json: %v\n%s", err, listJSONOut)
	}
	if len(parsedList.Skills) != 2 || parsedList.Skills[0].Name != "opca" || parsedList.Skills[1].Name != "opca-home-assistant-mtls" {
		t.Fatalf("unexpected JSON skills list: %+v", parsedList)
	}

	// 2. skills show (default opca + --skill opca-home-assistant-mtls + reference + guards)
	showOut, err := runOfflineCLI(t, "skills", "show")
	if err != nil {
		t.Fatalf("skills show: %v", err)
	}
	if !strings.Contains(showOut, "name: opca") {
		t.Fatalf("expected skill frontmatter in skills show, got:\n%s", showOut)
	}

	showHAOut, err := runOfflineCLI(t, "skills", "show", "--skill", "opca-home-assistant-mtls")
	if err != nil {
		t.Fatalf("skills show --skill opca-home-assistant-mtls: %v", err)
	}
	if !strings.Contains(showHAOut, "name: opca-home-assistant-mtls") || !strings.Contains(showHAOut, "Wear OS") {
		t.Fatalf("unexpected opca-home-assistant-mtls show output:\n%s", showHAOut)
	}

	showRefOut, err := runOfflineCLI(t, "skills", "show", "--file", "references/x509.md")
	if err != nil {
		t.Fatalf("skills show --file references/x509.md: %v", err)
	}
	if !strings.Contains(showRefOut, "--store-p12") {
		t.Fatalf("expected --store-p12 in x509 reference, got:\n%s", showRefOut)
	}

	if _, err := runOfflineCLI(t, "skills", "show", "--skill", "nope"); err == nil {
		t.Fatal("expected unknown --skill in skills show to fail")
	}
	if _, err := runOfflineCLI(t, "skills", "show", "--file", "../embed.go"); err == nil {
		t.Fatal("expected path traversal in skills show to fail")
	}

	// 3. skills install --dir installs both skills matching skills.FS + enforces --force
	customDir := filepath.Join(t.TempDir(), "custom-skills")
	installOut, err := runOfflineCLI(t, "skills", "install", "--dir", customDir)
	if err != nil {
		t.Fatalf("skills install --dir: %v", err)
	}
	if !strings.Contains(installOut, filepath.Join(customDir, "opca")) || !strings.Contains(installOut, filepath.Join(customDir, "opca-home-assistant-mtls")) {
		t.Fatalf("unexpected install output:\n%s", installOut)
	}

	for _, embeddedPath := range []string{
		"opca/SKILL.md",
		"opca/references/x509.md",
		"opca/references/ssh.md",
		"opca-home-assistant-mtls/SKILL.md",
	} {
		want, rErr := fs.ReadFile(skills.FS, embeddedPath)
		if rErr != nil {
			t.Fatal(rErr)
		}
		got, oErr := os.ReadFile(filepath.Join(customDir, filepath.FromSlash(embeddedPath)))
		if oErr != nil {
			t.Fatalf("read installed %s: %v", embeddedPath, oErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("installed %s differs from embedded FS", embeddedPath)
		}
	}

	if _, err := runOfflineCLI(t, "skills", "install", "--dir", customDir); err == nil {
		t.Fatal("expected second skills install without --force to fail")
	}
	if _, err := runOfflineCLI(t, "skills", "install", "--dir", customDir, "--force"); err != nil {
		t.Fatalf("expected skills install --force to succeed: %v", err)
	}

	// 4. skills install --skill opca-home-assistant-mtls installs only that skill
	haOnlyDir := filepath.Join(t.TempDir(), "ha-only")
	if _, err := runOfflineCLI(t, "skills", "install", "--dir", haOnlyDir, "--skill", "opca-home-assistant-mtls"); err != nil {
		t.Fatalf("skills install --skill opca-home-assistant-mtls: %v", err)
	}
	if _, err := os.Stat(filepath.Join(haOnlyDir, "opca-home-assistant-mtls", "SKILL.md")); err != nil {
		t.Fatalf("expected opca-home-assistant-mtls installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(haOnlyDir, "opca")); !os.IsNotExist(err) {
		t.Fatalf("expected opca not to be installed when --skill opca-home-assistant-mtls is set, got err=%v", err)
	}

	// 5. skills install --agent claude --scope user
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	if _, err := runOfflineCLI(t, "skills", "install", "--agent", "claude", "--scope", "user"); err != nil {
		t.Fatalf("skills install --agent claude --scope user: %v", err)
	}
	for _, skill := range []string{"opca", "opca-home-assistant-mtls"} {
		if _, err := os.Stat(filepath.Join(fakeHome, ".claude", "skills", skill, "SKILL.md")); err != nil {
			t.Fatalf("expected %s installed under ~/.claude/skills: %v", skill, err)
		}
	}

	// 6. skills install --agent all --scope user --json (4 agents x 2 skills = 8 directories)
	allOut, err := runOfflineCLI(t, "--json", "skills", "install", "--agent", "all", "--scope", "user", "--force")
	if err != nil {
		t.Fatalf("skills install --agent all: %v", err)
	}
	var parsedInstall skillsInstallOutput
	if err := json.Unmarshal([]byte(allOut), &parsedInstall); err != nil {
		t.Fatalf("unmarshal skills install --json: %v\n%s", err, allOut)
	}
	if len(parsedInstall.Directories) != 8 {
		t.Fatalf("expected 8 installed directories for --agent all (4 agents x 2 skills), got %+v", parsedInstall.Directories)
	}
	for _, agent := range skillAgentOrder {
		for _, skill := range []string{"opca", "opca-home-assistant-mtls"} {
			p := filepath.Join(fakeHome, skillAgentSubdirs[agent], skill, "SKILL.md")
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("expected skill at %s: %v", p, err)
			}
		}
	}

	// 7. skills install --agent agents --scope project
	projDir := t.TempDir()
	t.Chdir(projDir)
	if _, err := runOfflineCLI(t, "skills", "install", "--agent", "agents", "--scope", "project"); err != nil {
		t.Fatalf("skills install --scope project: %v", err)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".agents", "skills", "opca", "SKILL.md")); err != nil {
		t.Fatalf("expected opca skill installed under ./.agents/skills: %v", err)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".agents", "skills", "opca-home-assistant-mtls", "SKILL.md")); err != nil {
		t.Fatalf("expected opca-home-assistant-mtls skill installed under ./.agents/skills: %v", err)
	}

	// 8. Validation errors
	for _, badArgs := range [][]string{
		{"skills", "install", "--skill", "does-not-exist"},
		{"skills", "install", "--agent", "unknown"},
		{"skills", "install", "--scope", "global"},
		{"skills", "install", "--dir", customDir, "--agent", "claude"},
		{"skills", "install", "--dir", customDir, "--scope", "project"},
	} {
		if _, err := runOfflineCLI(t, badArgs...); err == nil {
			t.Fatalf("expected validation error for args %v", badArgs)
		}
	}
}
