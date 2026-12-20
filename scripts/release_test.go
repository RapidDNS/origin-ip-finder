package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Read both published archive formats back with independent readers. This catches
// incomplete compression streams, lost executable bits, and platform path leaks.
func TestReleaseArchives(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "binary")
	data := filepath.Join(root, "providers.json")
	if err := os.WriteFile(binary, []byte("executable-content"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(data, []byte(`{"providers":[]}`), 0644); err != nil {
		t.Fatal(err)
	}
	assets := []asset{{name: "origin-ip-finder", path: binary, mode: 0755}, {name: "data/providers.json", path: data, mode: 0644}}
	stamp := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, extension := range []string{".zip", ".tar.gz"} {
		t.Run(extension, func(t *testing.T) {
			first := filepath.Join(root, "first"+extension)
			second := filepath.Join(root, "second"+extension)
			for _, path := range []string{first, second} {
				if err := writeArchive(path, "release", assets, stamp); err != nil {
					t.Fatal(err)
				}
			}
			one, err := os.ReadFile(first)
			if err != nil {
				t.Fatal(err)
			}
			two, err := os.ReadFile(second)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(one, two) {
				t.Fatal("same inputs produced different archive bytes")
			}
			contents := make(map[string]string)
			modes := make(map[string]int64)
			if extension == ".zip" {
				reader, err := zip.OpenReader(first)
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				for _, file := range reader.File {
					stream, err := file.Open()
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(stream)
					stream.Close()
					if err != nil {
						t.Fatal(err)
					}
					contents[file.Name] = string(body)
					modes[file.Name] = int64(file.Mode().Perm())
				}
			} else {
				compressed, err := gzip.NewReader(bytes.NewReader(one))
				if err != nil {
					t.Fatal(err)
				}
				defer compressed.Close()
				reader := tar.NewReader(compressed)
				for {
					header, err := reader.Next()
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(reader)
					if err != nil {
						t.Fatal(err)
					}
					contents[header.Name], modes[header.Name] = string(body), header.Mode
				}
				if _, err := io.Copy(io.Discard, compressed); err != nil {
					t.Fatal(err)
				}
			}
			if len(contents) != 2 || contents["release/origin-ip-finder"] != "executable-content" || contents["release/data/providers.json"] != `{"providers":[]}` {
				t.Fatalf("wrong archive contents: %#v", contents)
			}
			if modes["release/origin-ip-finder"] != 0755 || modes["release/data/providers.json"] != 0644 {
				t.Fatalf("wrong archive permissions: %#v", modes)
			}
		})
	}
}
