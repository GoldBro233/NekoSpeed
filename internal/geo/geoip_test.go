package geo

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"nekospeed/internal/model"
)

// ipAPIServer 模拟 ip-api：前 failFirst 次请求返回 fail，其后返回成功。
func ipAPIServer(t *testing.T, failFirst int32) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) <= failFirst {
			_, _ = w.Write([]byte(`{"status":"fail"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","countryCode":"TW","query":"61.228.85.9","as":"AS3462 Data Communication Business Group"}`))
	}))
	t.Cleanup(srv.Close)
	oldURL, oldDelay := ipAPIBaseURL, lookupRetryDelay
	ipAPIBaseURL, lookupRetryDelay = srv.URL, 0
	t.Cleanup(func() { ipAPIBaseURL, lookupRetryDelay = oldURL, oldDelay })
	return &calls
}

func TestLookupRetriesTransientFailure(t *testing.T) {
	calls := ipAPIServer(t, 1)
	r, _ := NewResolver("")
	g := r.Lookup(context.Background(), "61.228.85.9", nil)
	if g.Country != "TW" || g.ASN != "AS3462" {
		t.Fatalf("got %+v, want TW/AS3462 after retry", g)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("ip-api calls = %d, want 2", n)
	}
}

// 一次查询（含重试）全部失败后，不得把降级结果缓存，否则同 IP 的后续节点
// 与出口结果都会拿到空归属。
func TestLookupDoesNotCacheFailure(t *testing.T) {
	ipAPIServer(t, 2)
	r, _ := NewResolver("")
	if g := r.Lookup(context.Background(), "61.228.85.9", nil); g.Country != "" {
		t.Fatalf("first lookup should fail, got %+v", g)
	}
	if g := r.Lookup(context.Background(), "61.228.85.9", nil); g.Country != "TW" {
		t.Fatalf("second lookup = %+v, want TW (failure must not be cached)", g)
	}
}

var directDialer = model.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
})

// geoServers 模拟 trace 与 ip-api；ip-api 记录被查询的路径。
func geoServers(t *testing.T, traceUp bool) *[]string {
	t.Helper()
	var paths []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		ip := strings.TrimPrefix(r.URL.Path, "/json/")
		if ip == "" {
			ip = "198.51.100.7" // 请求端自身（经代理查询时的落地）
		}
		_, _ = w.Write([]byte(`{"status":"success","countryCode":"HK","query":"` + ip + `","as":"AS4760 HKT"}`))
	}))
	t.Cleanup(api.Close)
	trace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fl=1\nh=www.cloudflare.com\nip=203.0.113.9\nloc=HK\n"))
	}))
	traceURL := trace.URL
	if !traceUp {
		trace.Close()
	} else {
		t.Cleanup(trace.Close)
	}
	oldAPI, oldTrace := ipAPIBaseURL, cfTraceURL
	ipAPIBaseURL, cfTraceURL = api.URL, traceURL
	t.Cleanup(func() { ipAPIBaseURL, cfTraceURL = oldAPI, oldTrace })
	return &paths
}

func TestResolveNodeOutboundViaTrace(t *testing.T) {
	paths := geoServers(t, true)
	r, _ := NewResolver("")
	_, out := r.ResolveNode(context.Background(), model.Node{}, directDialer)
	if out == nil || out.IP != "203.0.113.9" || out.Country != "HK" || out.ASN != "AS4760" {
		t.Fatalf("outbound = %+v, want trace IP with ip-api details", out)
	}
	if len(*paths) != 1 || (*paths)[0] != "/json/203.0.113.9" {
		t.Fatalf("ip-api paths = %v, want a lookup of the trace IP", *paths)
	}
}

func TestResolveNodeOutboundFallsBackWithoutTrace(t *testing.T) {
	geoServers(t, false)
	r, _ := NewResolver("")
	_, out := r.ResolveNode(context.Background(), model.Node{}, directDialer)
	if out == nil || out.IP != "198.51.100.7" || out.Country != "HK" {
		t.Fatalf("outbound = %+v, want ip-api self lookup", out)
	}
}

func TestPutCacheReplacesBareEntry(t *testing.T) {
	r, _ := NewResolver("")
	bare := model.GeoInfo{IP: "61.228.85.9", Stack: "4"}
	full := model.GeoInfo{IP: "61.228.85.9", Stack: "4", Country: "TW"}
	r.putCache(bare)
	if g := r.putCache(full); g.Country != "TW" {
		t.Fatalf("putCache kept bare entry: %+v", g)
	}
	if g := r.putCache(bare); g.Country != "TW" {
		t.Fatalf("putCache downgraded complete entry: %+v", g)
	}
}
