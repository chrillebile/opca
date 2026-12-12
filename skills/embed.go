package skills

import "embed"

// FS holds the embedded Agent Skills distributed with opca.
//
//go:embed opca opca-home-assistant-mtls
var FS embed.FS
