package probe

import (
	"net/http"
	"strings"
	"unicode"
)

// SelectedHeaders records diagnostic fields only. Cookies, authorization,
// arbitrary application headers and response bodies are never collected here.
func SelectedHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range []string{
		"Server", "Via", "Age", "Cache-Control", "Content-Type", "Content-Encoding", "ETag", "Last-Modified",
		"X-Cache", "X-Cache-Hits", "X-Served-By", "X-Timer",
		"Cf-Ray", "Cf-Cache-Status", "Cf-Mitigated", "X-Amz-Cf-Id", "X-Amz-Cf-Pop", "X-Azure-Ref",
		"X-Swift-Savetime", "X-Swift-Cachetime", "Ali-Swift-Global-Savetime", "Eagleid",
		"X-Nws-Log-Uuid", "X-Cache-Lookup", "X-Hcs-Proxy-Type", "X-Bdcdn-Cache-Status",
	} {
		if v := h.Values(name); len(v) > 0 {
			out[http.CanonicalHeaderKey(name)] = SafeText(strings.Join(v, ", "), 512)
		}
	}
	return out
}

// SafeText prevents remote values from injecting terminal escape sequences,
// extra log lines or bidirectional formatting. The limit counts Unicode runes.
func SafeText(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n >= limit {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
