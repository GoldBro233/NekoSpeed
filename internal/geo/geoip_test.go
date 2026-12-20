package geo

import (
	"context"
	"net/http"
	"net/http/httptest"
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
