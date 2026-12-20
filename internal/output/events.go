package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RapidDNS/origin-ip-finder/internal/evidence"
	"github.com/RapidDNS/origin-ip-finder/internal/probe"
	"github.com/RapidDNS/origin-ip-finder/internal/scan"
)

// Recorder serializes concurrent events to the console and a JSONL journal.
type Recorder struct {
	mu      sync.Mutex
	console io.Writer
	file    *os.File
	color   bool
	err     error
	Path    string
}

func ColorEnabled(mode string, w io.Writer) bool {
	if mode == "never" || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if mode == "always" {
		if f, ok := w.(*os.File); ok {
			enableANSI(f)
		}
		return true
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if f, ok := w.(*os.File); ok {
		info, err := f.Stat()
		return err == nil && info.Mode()&os.ModeCharDevice != 0 && enableANSI(f)
	}
	return false
}

// OpenRecorder refuses to overwrite existing explicit log files. An empty path
// creates a timestamped journal under logs/. "none" disables the file.
func OpenRecorder(path string, console io.Writer, color bool) (*Recorder, error) {
	r := &Recorder{console: console, color: color}
	if path == "none" {
		return r, nil
	}
	var err error
	if path == "" {
		if err = os.MkdirAll("logs", 0700); err != nil {
			return nil, err
		}
		r.file, err = os.CreateTemp("logs", "scan-"+time.Now().UTC().Format("20060102T150405Z")+"-*.jsonl")
	} else {
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		r.file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
	if err != nil {
		return nil, err
	}
	r.Path = r.file.Name()
	return r, nil
}

func (r *Recorder) remember(err error) {
	if r.err == nil && err != nil {
		r.err = err
	}
}
func (r *Recorder) line(code, text string) {
	text = probe.SafeText(text, 16384)
	if r.color && code != "" {
		text = "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	_, err := fmt.Fprintln(r.console, text)
	r.remember(err)
}

func (r *Recorder) Observe(e scan.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if r.file != nil {
		r.remember(json.NewEncoder(r.file).Encode(e))
	}
	code := "36"
	if e.Kind == "warning" {
		code = "33"
	}
	if e.Kind == "error" {
		code = "31"
	}
	r.line(code, fmt.Sprintf("[%s] %s %s %s", strings.ToUpper(e.Kind), e.Hostname, e.IP, e.Message))
	if e.Response != nil {
		r.response(*e.Response)
	}
	if e.Proxy != nil {
		r.assessment(*e.Proxy)
	}
	if e.Check != nil {
		c := e.Check
		r.response(c.Response)
		r.assessment(c.Proxy)
		if cmp := c.Comparison; cmp != nil {
			r.line("", fmt.Sprintf("  compare: %s vs current %s sample %d (status=%d bytes=%d sha256=%s)", cmp.BodyResult, cmp.Reference.Scheme, cmp.Reference.Sample, cmp.BaselineStatus, cmp.BaselineBytes, cmp.BaselineSHA256))
			if !cmp.HeadersAvailable {
				r.line("33", "  header differences: unavailable (no HTTP response on one side)")
			}
			for _, d := range cmp.HeaderDifferences {
				a, b := d.Baseline, d.Candidate
				if !d.BaselinePresent {
					a = "<absent>"
				}
				if !d.CandidatePresent {
					b = "<absent>"
				}
				note := ""
				if d.Volatile {
					note = " [volatile metadata]"
				}
				r.line("", fmt.Sprintf("  header diff: %s: current=%q historical=%q%s", d.Name, a, b, note))
			}
		}
		for _, ref := range c.Matches {
			r.line("32", fmt.Sprintf("  EXACT MATCH: current %s sample %d", ref.Scheme, ref.Sample))
		}
	}
	if e.Candidate != nil {
		c := e.Candidate
		resultColor := "33"
		if c.OriginCandidate {
			resultColor = "32"
		}
		if c.Classification == "matched_known_proxy" {
			resultColor = "36"
		}
		r.line(resultColor, "  RESULT: "+c.Classification+" | "+c.Conclusion)
		for _, n := range c.Networks {
			r.line("", fmt.Sprintf("  network: %s %s (%s/%s), verified %s; %s", n.Provider, n.CIDR, n.Category, n.Scope, n.VerifiedAt, n.SourceURL))
		}
		for _, warning := range c.Warnings {
			r.line("33", "  warning: "+warning)
		}
	}
}

func (r *Recorder) assessment(a evidence.Assessment) {
	code := "33"
	if a.Confidence == "high" {
		code = "36"
	}
	r.line(code, "  proxy: "+a.State+" ("+a.Confidence+") | "+a.Conclusion)
	for _, s := range a.Signals {
		r.line("", "  evidence: "+s.Provider+" / "+s.Hop+" / "+s.Observation+" ["+s.Strength+"]; "+s.SourceURL)
	}
}

func (r *Recorder) response(p probe.Response) {
	code := ""
	if p.Error != "" {
		code = "31"
	}
	r.line(code, fmt.Sprintf("  %s status=%d remote=%s bytes=%d tls_verified=%t duration=%dms sha256=%s", strings.ToUpper(p.Scheme), p.Status, p.RemoteIP, p.Bytes, p.TLSVerified, p.DurationMS, p.SHA256))
	if p.Error != "" {
		r.line("31", "  error: "+p.ErrorKind+": "+p.Error)
	}
	r.headers("  header: ", p.Headers)
	for i, hop := range p.Redirects {
		r.line("", fmt.Sprintf("  redirect %d: status=%d remote=%s url=%s", i+1, hop.Status, hop.RemoteIP, hop.URL))
		r.headers("    header: ", hop.Headers)
	}
}

func (r *Recorder) headers(prefix string, h map[string]string) {
	var names []string
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		r.line("", prefix+k+": "+h[k])
	}
}

func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file != nil {
		r.remember(r.file.Sync())
		r.remember(r.file.Close())
		r.file = nil
	}
	return r.err
}
