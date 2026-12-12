package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SafeFileBase converts an untrusted display label (such as a Common Name or SSH Key ID)
// into a single safe filename component free of path separators or traversal segments.
func SafeFileBase(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "*", "wildcard")
	out := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == '@' {
			return r
		}
		return '_'
	}, s)
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", "_")
	}
	out = strings.Trim(out, "._")
	if out == "" {
		return "cert"
	}
	return out
}

// WriteFileAtomic writes data to path atomically via a temporary file in the same directory.
// If force is false and path already exists, an error is returned without modifying the file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode, force bool) error {
	if path == "" {
		return fmt.Errorf("output file path cannot be empty")
	}

	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("file %q already exists (pass --force to overwrite)", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat %q: %w", path, err)
		}
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".opca-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod %o on temp file: %w", perm, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp file to %q: %w", path, err)
	}
	return nil
}
