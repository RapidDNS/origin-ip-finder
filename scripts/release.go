// Command release builds portable archives from the repository root.
// Example: go run ./scripts/release.go -version v0.1.0 -out dist
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const allTargets = "linux/amd64,linux/arm64,windows/amd64,windows/arm64,darwin/amd64,darwin/arm64"

type asset struct {
	name string
	path string
	mode int64
}

func main() {
	version := flag.String("version", "dev", "version embedded in binaries and archive names")
	commit := flag.String("commit", "unknown", "Git commit embedded in binaries")
	date := flag.String("date", time.Now().UTC().Format(time.RFC3339), "build timestamp (RFC3339)")
	out := flag.String("out", "dist", "output directory (must be empty or absent)")
	goCommand := flag.String("go", "go", "Go executable name or absolute path")
	entry := flag.String("package", "./cmd/origin-ip-finder", "main package to compile")
	targets := flag.String("targets", allTargets, "comma-separated OS/architecture targets")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "release: unexpected positional arguments")
		os.Exit(1)
	}
	if err := release(*version, *commit, *date, *out, *goCommand, *entry, *targets); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func release(version, commit, date, out, goCommand, entry, targets string) error {
	metadata := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`)
	if !metadata.MatchString(version) || !metadata.MatchString(commit) {
		return errors.New("version and commit may contain only letters, numbers, dot, underscore, plus, and hyphen")
	}
	stamp, err := time.Parse(time.RFC3339, date)
	if err != nil {
		return fmt.Errorf("invalid build date: %w", err)
	}
	stamp = stamp.UTC().Truncate(time.Second)
	targetList, err := parseTargets(targets)
	if err != nil {
		return err
	}
	files := []asset{
		{name: "README.md", path: "README.md", mode: 0644},
		{name: "README_zh.md", path: "README_zh.md", mode: 0644},
		{name: "LICENSE", path: "LICENSE", mode: 0644},
		{name: "data/providers.json", path: filepath.Join("data", "providers.json"), mode: 0644},
		{name: "docs/networks.md", path: filepath.Join("docs", "networks.md"), mode: 0644},
		{name: "docs/api.md", path: filepath.Join("docs", "api.md"), mode: 0644},
		{name: "docs/output.md", path: filepath.Join("docs", "output.md"), mode: 0644},
		{name: "docs/detection.md", path: filepath.Join("docs", "detection.md"), mode: 0644},
		{name: "docs/detection_zh.md", path: filepath.Join("docs", "detection_zh.md"), mode: 0644},
		{name: "docs/releasing.md", path: filepath.Join("docs", "releasing.md"), mode: 0644},
		{name: "docs/assets/origin-ip-finder.png", path: filepath.Join("docs", "assets", "origin-ip-finder.png"), mode: 0644},
	}
	for _, file := range files {
		info, err := os.Stat(file.path)
		if err != nil {
			return fmt.Errorf("required release file %s: %w", file.path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("required release file %s is not a regular file", file.path)
		}
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("output directory %s is not empty; choose a new directory", out)
	}
	stage, err := os.MkdirTemp(out, ".build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	ldflags := "-s -w -X main.version=" + version + " -X main.commit=" + commit + " -X main.buildDate=" + stamp.Format(time.RFC3339)
	var archives []string
	for _, target := range targetList {
		parts := strings.Split(target, "/")
		goos, goarch := parts[0], parts[1]
		base := "origin-ip-finder_" + version + "_" + goos + "_" + goarch
		binaryName := "origin-ip-finder"
		ext := ".tar.gz"
		if goos == "windows" {
			binaryName += ".exe"
			ext = ".zip"
		}
		binaryPath := filepath.Join(stage, base, binaryName)
		if err := os.MkdirAll(filepath.Dir(binaryPath), 0755); err != nil {
			return err
		}
		cmd := exec.Command(goCommand, "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", binaryPath, entry)
		cmd.Env = buildEnv(goos, goarch)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		fmt.Println("Building", target)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build %s: %w", target, err)
		}
		archivePath := filepath.Join(out, base+ext)
		archiveFiles := append([]asset{{name: binaryName, path: binaryPath, mode: 0755}}, files...)
		if err := writeArchive(archivePath, base, archiveFiles, stamp); err != nil {
			return fmt.Errorf("archive %s: %w", target, err)
		}
		archives = append(archives, archivePath)
	}
	// Also publish the data as a standalone asset, with exactly the packaged bytes.
	data, err := os.ReadFile(filepath.Join("data", "providers.json"))
	if err != nil {
		return err
	}
	dataPath := filepath.Join(out, "providers.json")
	if err := os.WriteFile(dataPath, data, 0644); err != nil {
		return err
	}
	archives = append(archives, dataPath)
	sort.Strings(archives)
	var sums strings.Builder
	for _, path := range archives {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, file)
		closeErr := file.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", h.Sum(nil), filepath.Base(path))
	}
	if err := os.WriteFile(filepath.Join(out, "sha256sums.txt"), []byte(sums.String()), 0644); err != nil {
		return err
	}
	fmt.Println("Release assets:", out)
	return nil
}

func parseTargets(value string) ([]string, error) {
	allowed := make(map[string]bool)
	for _, target := range strings.Split(allTargets, ",") {
		allowed[target] = true
	}
	var targets []string
	seen := make(map[string]bool)
	for _, target := range strings.Split(value, ",") {
		target = strings.TrimSpace(target)
		if !allowed[target] {
			return nil, fmt.Errorf("unsupported target %q (choose from %s)", target, allTargets)
		}
		if seen[target] {
			return nil, fmt.Errorf("duplicate target %q", target)
		}
		seen[target] = true
		targets = append(targets, target)
	}
	return targets, nil
}

func buildEnv(goos, goarch string) []string {
	var env []string
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		switch strings.ToUpper(name) {
		case "GOOS", "GOARCH", "CGO_ENABLED", "GOAMD64", "GOARM64":
			continue
		}
		env = append(env, item)
	}
	return append(env, "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOAMD64=v1", "GOARM64=v8.0")
}

func writeArchive(path, base string, files []asset, stamp time.Time) (err error) {
	output, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, output.Close()) }()
	if strings.HasSuffix(path, ".zip") {
		writer := zip.NewWriter(output)
		defer func() { err = errors.Join(err, writer.Close()) }()
		for _, file := range files {
			header := &zip.FileHeader{Name: base + "/" + file.name, Method: zip.Deflate, Modified: stamp}
			header.SetMode(os.FileMode(file.mode))
			entry, err := writer.CreateHeader(header)
			if err != nil {
				return err
			}
			if err := copyFile(entry, file.path); err != nil {
				return err
			}
		}
		return nil
	}
	compressed := gzip.NewWriter(output)
	defer func() { err = errors.Join(err, compressed.Close()) }()
	writer := tar.NewWriter(compressed)
	defer func() { err = errors.Join(err, writer.Close()) }()
	for _, file := range files {
		info, err := os.Stat(file.path)
		if err != nil {
			return err
		}
		header := &tar.Header{Name: base + "/" + file.name, Mode: file.mode, Size: info.Size(), ModTime: stamp, Typeflag: tar.TypeReg}
		if err := writer.WriteHeader(header); err != nil {
			return err
		}
		if err := copyFile(writer, file.path); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(writer io.Writer, path string) error {
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(writer, input)
	return errors.Join(copyErr, input.Close())
}
