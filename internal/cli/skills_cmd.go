package cli

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/skills"
	"github.com/spf13/cobra"
)

const defaultShowSkill = "opca"

var skillAgentOrder = []string{"agents", "claude", "codex", "gemini"}

var skillAgentSubdirs = map[string]string{
	"agents": filepath.Join(".agents", "skills"),
	"claude": filepath.Join(".claude", "skills"),
	"codex":  filepath.Join(".codex", "skills"),
	"gemini": filepath.Join(".gemini", "skills"),
}

func newSkillsCmd(rt *appRuntime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skills",
		Short: "Inspect and install the embedded opca AI agent skills",
	}

	cmd.AddCommand(
		newSkillsListCmd(rt),
		newSkillsShowCmd(rt),
		newSkillsInstallCmd(rt),
	)
	return cmd
}

type skillEntryOutput struct {
	Name  string   `json:"name"`
	Files []string `json:"files"`
}

type skillsListOutput struct {
	Skills  []skillEntryOutput `json:"skills"`
	Targets map[string]string  `json:"targets"`
}

func newSkillsListCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the embedded opca skills and supported install targets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			names, err := listEmbeddedSkillNames()
			if err != nil {
				return err
			}
			entries := make([]skillEntryOutput, 0, len(names))
			for _, name := range names {
				files, fErr := listEmbeddedSkillFiles(name)
				if fErr != nil {
					return fErr
				}
				entries = append(entries, skillEntryOutput{Name: name, Files: files})
			}
			targets := make(map[string]string, len(skillAgentOrder))
			for _, a := range skillAgentOrder {
				targets[a] = filepath.Join(skillAgentSubdirs[a], "<skill>")
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, skillsListOutput{
					Skills:  entries,
					Targets: targets,
				})
			}

			_, _ = fmt.Fprintln(rt.deps.Out, "Embedded skills:")
			for _, e := range entries {
				_, _ = fmt.Fprintf(rt.deps.Out, "  %s\n", e.Name)
				for _, f := range e.Files {
					_, _ = fmt.Fprintf(rt.deps.Out, "    - %s\n", f)
				}
			}
			_, _ = fmt.Fprintln(rt.deps.Out, "Targets (user: ~/<path>, project: ./<path>):")
			for _, a := range skillAgentOrder {
				_, _ = fmt.Fprintf(rt.deps.Out, "  - %-7s %s\n", a+":", targets[a])
			}
			return nil
		},
	}
}

func newSkillsShowCmd(rt *appRuntime) *cobra.Command {
	var (
		skillName string
		filePath  string
	)

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Print a file from an embedded opca skill",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			selected, err := resolveExactSkillName(skillName)
			if err != nil {
				return err
			}
			rel, err := sanitizeSkillRelPath(filePath)
			if err != nil {
				return err
			}
			data, err := fs.ReadFile(skills.FS, path.Join(selected, rel))
			if err != nil {
				return fmt.Errorf("read embedded skill %q file %q: %w", selected, rel, err)
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, struct {
					Skill   string `json:"skill"`
					File    string `json:"file"`
					Content string `json:"content"`
				}{
					Skill:   selected,
					File:    rel,
					Content: string(data),
				})
			}
			_, err = rt.deps.Out.Write(data)
			return err
		},
	}

	cmd.Flags().StringVar(&skillName, "skill", defaultShowSkill, "Embedded skill name to inspect")
	cmd.Flags().StringVar(&filePath, "file", "SKILL.md", "Relative file path inside the embedded skill")
	return cmd
}

type skillsInstallOutput struct {
	Skills      []string `json:"skills"`
	Directories []string `json:"directories"`
	Files       []string `json:"files"`
}

func newSkillsInstallCmd(rt *appRuntime) *cobra.Command {
	var (
		skillSelector string
		agent         string
		scope         string
		dir           string
		force         bool
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install embedded opca AI agent skills locally",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			selectedSkills, err := resolveSelectedSkills(skillSelector)
			if err != nil {
				return err
			}
			baseDirs, err := resolveSkillInstallDirs(
				agent,
				scope,
				dir,
				cmd.Flags().Changed("agent"),
				cmd.Flags().Changed("scope"),
			)
			if err != nil {
				return err
			}

			installedDirs := make([]string, 0, len(baseDirs)*len(selectedSkills))
			writtenFiles := make([]string, 0, len(baseDirs)*len(selectedSkills)*2)
			for _, baseDir := range baseDirs {
				for _, skillName := range selectedSkills {
					relFiles, fErr := listEmbeddedSkillFiles(skillName)
					if fErr != nil {
						return fErr
					}
					skillDir := filepath.Join(baseDir, skillName)
					installedDirs = append(installedDirs, skillDir)
					for _, rel := range relFiles {
						data, rErr := fs.ReadFile(skills.FS, path.Join(skillName, rel))
						if rErr != nil {
							return fmt.Errorf("read embedded skill %q file %q: %w", skillName, rel, rErr)
						}
						dst := filepath.Join(skillDir, filepath.FromSlash(rel))
						if mkErr := os.MkdirAll(filepath.Dir(dst), 0o755); mkErr != nil {
							return fmt.Errorf("create skill directory %q: %w", filepath.Dir(dst), mkErr)
						}
						if wErr := fsutil.WriteFileAtomic(dst, data, 0o644, force); wErr != nil {
							return wErr
						}
						writtenFiles = append(writtenFiles, dst)
					}
					if !rt.flags.JSON {
						_, _ = fmt.Fprintf(rt.deps.Out, "Installed %s skill to %s (%d files)\n", skillName, skillDir, len(relFiles))
					}
				}
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, skillsInstallOutput{
					Skills:      selectedSkills,
					Directories: installedDirs,
					Files:       writtenFiles,
				})
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&skillSelector, "skill", "all", "Skill to install: all, or a specific embedded skill name")
	cmd.Flags().StringVar(&agent, "agent", "agents", "Target agent directory: agents, claude, codex, gemini, all")
	cmd.Flags().StringVar(&scope, "scope", "user", "Install scope: user (~) or project (current working directory)")
	cmd.Flags().StringVar(&dir, "dir", "", "Custom base directory to install <dir>/<skill> into (cannot combine with --agent or --scope)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing skill files")
	return cmd
}

func resolveSkillInstallDirs(agent, scope, dir string, agentChanged, scopeChanged bool) ([]string, error) {
	if strings.TrimSpace(dir) != "" {
		if agentChanged || scopeChanged {
			return nil, fmt.Errorf("--dir cannot be combined with --agent or --scope")
		}
		return []string{filepath.Clean(dir)}, nil
	}

	var rootDir string
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "user":
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		rootDir = home
	case "project":
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve working directory: %w", err)
		}
		rootDir = wd
	default:
		return nil, fmt.Errorf("unsupported --scope %q (expected user or project)", scope)
	}

	normAgent := strings.ToLower(strings.TrimSpace(agent))
	if normAgent == "all" {
		dirs := make([]string, 0, len(skillAgentOrder))
		for _, a := range skillAgentOrder {
			dirs = append(dirs, filepath.Join(rootDir, skillAgentSubdirs[a]))
		}
		return dirs, nil
	}
	subdir, ok := skillAgentSubdirs[normAgent]
	if !ok {
		return nil, fmt.Errorf("unsupported --agent %q (expected %s, or all)", agent, strings.Join(skillAgentOrder, ", "))
	}
	return []string{filepath.Join(rootDir, subdir)}, nil
}

func listEmbeddedSkillNames() ([]string, error) {
	entries, err := fs.ReadDir(skills.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded skills: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func resolveSelectedSkills(selector string) ([]string, error) {
	names, err := listEmbeddedSkillNames()
	if err != nil {
		return nil, err
	}
	norm := strings.ToLower(strings.TrimSpace(selector))
	if norm == "" || norm == "all" {
		return names, nil
	}
	for _, n := range names {
		if strings.EqualFold(n, norm) {
			return []string{n}, nil
		}
	}
	return nil, fmt.Errorf("unknown --skill %q (available: %s, or all)", selector, strings.Join(names, ", "))
}

func resolveExactSkillName(raw string) (string, error) {
	names, err := listEmbeddedSkillNames()
	if err != nil {
		return "", err
	}
	norm := strings.TrimSpace(raw)
	for _, n := range names {
		if strings.EqualFold(n, norm) {
			return n, nil
		}
	}
	return "", fmt.Errorf("unknown --skill %q (available: %s)", raw, strings.Join(names, ", "))
}

func listEmbeddedSkillFiles(skillName string) ([]string, error) {
	var files []string
	err := fs.WalkDir(skills.FS, skillName, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel := strings.TrimPrefix(p, skillName+"/")
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk embedded skill %q: %w", skillName, err)
	}
	slices.Sort(files)
	return files, nil
}

func sanitizeSkillRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("--file cannot be empty")
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("invalid skill file path %q: must be relative", raw)
	}
	slashPath := strings.ReplaceAll(trimmed, "\\", "/")
	clean := path.Clean(slashPath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("invalid skill file path %q: escapes skill directory", raw)
	}
	return clean, nil
}
