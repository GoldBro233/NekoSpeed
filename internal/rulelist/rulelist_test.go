package rulelist

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const sample = `# NAME: Netflix
payload:
  - DOMAIN,netflix.com.edgesuite.net
  - DOMAIN-SUFFIX,netflix.com
  - DOMAIN-SUFFIX,.nflxvideo.net
  - DOMAIN-KEYWORD,netflixdnstest
  - IP-CIDR,23.246.0.0/18,no-resolve
  - PROCESS-NAME,com.netflix.mediaclient
`

func TestParseAndMatch(t *testing.T) {
	l, err := Parse("Netflix", []byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"netflix.com.edgesuite.net", "netflix.com", "nflxvideo.net"}; !slices.Equal(l.Hosts(), want) {
		t.Fatalf("Hosts() = %v, want %v", l.Hosts(), want)
	}
	cases := map[string]bool{
		"netflix.com":                 true,
		"WWW.Netflix.com.":            true,
		"ipv4-c001.nflxvideo.net":     true,
		"notnetflix.com":              false, // 后缀必须按标签边界匹配
		"netflix.com.edgesuite.net":   true,
		"a.netflix.com.edgesuite.net": false, // DOMAIN 只匹配完整域名
		"netflixdnstest9.com":         true,
		"23.246.0.1":                  false,
	}
	for host, want := range cases {
		if got := l.Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseRejectsEmpty(t *testing.T) {
	if _, err := Parse("X", []byte("payload: []\n")); err == nil {
		t.Fatal("empty payload accepted")
	}
	if _, err := Parse("X", []byte("<html>404</html>")); err == nil {
		t.Fatal("non-YAML accepted")
	}
}

func TestLoaderFallsBackAcrossSourcesAndCaches(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	fetch := func(_ context.Context, url string) ([]byte, error) {
		calls = append(calls, url)
		if url == sourceURL(0, "Netflix") {
			return nil, errors.New("blocked")
		}
		return []byte(sample), nil
	}
	l, err := NewLoader(fetch, dir).Load(context.Background(), "Netflix")
	if err != nil || len(l.Suffixes) != 2 {
		t.Fatalf("Load = %v, %v", l, err)
	}
	if !slices.Equal(calls, []string{sourceURL(0, "Netflix"), sourceURL(1, "Netflix")}) {
		t.Fatalf("fetch order = %v", calls)
	}
	// 新缓存直接命中，不再下载。
	calls = nil
	if _, err := NewLoader(fetch, dir).Load(context.Background(), "Netflix"); err != nil || len(calls) != 0 {
		t.Fatalf("fresh cache not used: err=%v calls=%v", err, calls)
	}
}

func TestLoaderUsesStaleCacheWhenOffline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Netflix.yaml")
	if err := os.WriteFile(path, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * cacheTTL)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	offline := func(context.Context, string) ([]byte, error) { return nil, errors.New("offline") }
	l, err := NewLoader(offline, dir).Load(context.Background(), "Netflix")
	if err != nil || !l.Match("netflix.com") {
		t.Fatalf("stale cache not used: %v, %v", l, err)
	}
	if _, err := NewLoader(offline, t.TempDir()).Load(context.Background(), "Netflix"); err == nil {
		t.Fatal("expected error without cache")
	}
}

func sourceURL(i int, name string) string {
	return fmt.Sprintf(sources[i], name)
}
