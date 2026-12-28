package exportstats

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	maxTotalBytes = 1 << 30
	maxRowBytes   = 8 << 20
)

type columns struct {
	width, owner, kind, value, date int
}

func header(fields []string) (columns, error) {
	col := columns{len(fields), -1, -1, -1, -1}
	for i, item := range fields {
		var idx *int
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "domain", "subdomain", "hostname":
			idx = &col.owner
		case "type", "record type":
			idx = &col.kind
		case "address", "value":
			idx = &col.value
		case "date", "observed at", "observed_at":
			idx = &col.date
		default:
			continue
		}
		if *idx != -1 {
			return col, errors.New("ambiguous CSV header: duplicate field or alias")
		}
		*idx = i
	}
	if col.owner < 0 || col.kind < 0 || col.value < 0 {
		return col, errors.New("expected CSV header Domain,Address,Type,Date or Subdomain/Hostname,Type,Value,Observed at (date column optional)")
	}
	return col, nil
}

func (c *counter) readTable(input io.Reader) error {
	buf := bufio.NewReader(input)
	pre, _ := buf.Peek(3)
	if bytes.Equal(pre, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = buf.Discard(3)
	}
	// Bound the space a malformed quoted record can occupy. Include a small
	// lookahead allowance for the CSV reader's own buffering.
	limited := &io.LimitedReader{R: buf, N: maxRowBytes + 8192}
	rd := csv.NewReader(limited)
	rd.FieldsPerRecord = -1
	rd.ReuseRecord = true
	var col columns
	for n := 1; ; n++ {
		start := rd.InputOffset()
		row, err := rd.Read()
		consumed := rd.InputOffset() - start
		if consumed > maxRowBytes || limited.N == 0 {
			return fmt.Errorf("CSV record %d exceeds the 8 MiB limit", n)
		}
		limited.N += consumed
		if err == io.EOF {
			if n == 1 {
				return errors.New("empty CSV: no header")
			}
			return nil
		}
		if err != nil {
			var problem *csv.ParseError
			if errors.As(err, &problem) {
				return fmt.Errorf("invalid CSV at line %d, column %d: %v", problem.Line, problem.Column, problem.Err)
			}
			return fmt.Errorf("reading CSV record %d: %w", n, err)
		}
		for _, field := range row {
			if !utf8.ValidString(field) {
				return fmt.Errorf("non-UTF-8 data at CSV record %d", n)
			}
		}
		if n == 1 {
			col, err = header(row)
			if err != nil {
				return err
			}
			c.report.CSVTables++
			continue
		}
		c.report.Rows++
		if len(row) != col.width {
			c.report.Excluded.WrongWidth++
			continue
		}
		day := ""
		if col.date >= 0 {
			day = row[col.date]
		}
		c.add(row[col.owner], row[col.kind], row[col.value], day)
	}
}

func (c *counter) readFile(path string, remaining *int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected a regular CSV or ZIP file")
	}
	c.report.InputFiles++
	if !strings.EqualFold(filepath.Ext(path), ".zip") {
		if info.Size() > *remaining {
			return errors.New("combined CSV data exceeds 1 GiB")
		}
		// A concurrently extended input must not silently produce a partial report.
		lr := &io.LimitedReader{R: f, N: *remaining + 1}
		if err := c.readTable(lr); err != nil {
			return err
		}
		if lr.N == 0 {
			return errors.New("combined CSV data exceeds 1 GiB")
		}
		*remaining = lr.N - 1
		return nil
	}
	archive, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fmt.Errorf("open ZIP: %w", err)
	}
	members := 0
	for _, entry := range archive.File {
		if !entry.Mode().IsRegular() || !strings.EqualFold(filepath.Ext(entry.Name), ".csv") || strings.HasPrefix(entry.Name, "__MACOSX/") {
			continue
		}
		members++
		if entry.UncompressedSize64 > uint64(*remaining) {
			return errors.New("combined CSV data exceeds 1 GiB")
		}
		// Stream members without extracting them or using their names as paths.
		stream, err := entry.Open()
		if err != nil {
			return fmt.Errorf("open CSV member %d: %w", members, err)
		}
		readErr := c.readTable(stream)
		closeErr := stream.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return fmt.Errorf("CSV member %d: %w", members, err)
		}
		*remaining -= int64(entry.UncompressedSize64)
	}
	if members == 0 {
		return errors.New("ZIP contains no CSV tables")
	}
	return nil
}

func readAll(paths []string, root string, onRecord func(name, kind, value, day string)) (Report, error) {
	if len(paths) == 0 {
		return Report{}, errors.New("expected at least one local CSV or ZIP file")
	}
	c, err := newCounter(root)
	if err != nil {
		return Report{}, err
	}
	c.onRecord = onRecord
	remaining := int64(maxTotalBytes)
	for i, path := range paths {
		if err := c.readFile(path, &remaining); err != nil {
			return Report{}, fmt.Errorf("input %d: %w", i+1, err)
		}
	}
	return c.finish(), nil
}

// Analyze counts records across one or more local CSV files and ZIP archives.
// An empty root applies no domain filter. A nonempty root limits the scope to that
// name and its descendants. A read error discards the entire batch.
func Analyze(paths []string, root string) (Report, error) {
	return readAll(paths, root, nil)
}
