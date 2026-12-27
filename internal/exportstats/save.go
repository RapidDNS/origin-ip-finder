package exportstats

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Save writes the HTML, text, JSON and CSV reports to a new directory.
// It leaves existing output untouched and publishes all four files together.
func (r Report) Save(dest string) error {
	if dest == "" {
		return errors.New("a new report directory is required")
	}
	docs, err := documents(overview(r))
	if err != nil {
		return err
	}
	return save(dest, docs)
}

func save(dest string, docs []document) error {
	dest = filepath.Clean(dest)
	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("output path %q already exists, choose a new directory", dest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dest)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".export-stats-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if published {
			return
		}
		for _, doc := range docs {
			_ = os.Remove(filepath.Join(tmp, doc.name))
		}
		_ = os.Remove(tmp)
	}()
	for _, doc := range docs {
		if err := os.WriteFile(filepath.Join(tmp, doc.name), doc.data, 0600); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	published = true
	return nil
}
