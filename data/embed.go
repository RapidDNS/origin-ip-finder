// Package data contains the versioned, independently editable provider database.
package data

import _ "embed"

// DefaultJSON is the official-source snapshot shipped with the application.
// Callers must not mutate it. Copy it before editing or exporting.
//
//go:embed providers.json
var DefaultJSON []byte
