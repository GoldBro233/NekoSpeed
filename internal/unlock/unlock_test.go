package unlock

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nekospeed/internal/model"
)

// directDialer 直连拨号，配合 httptest 服务器替换各平台端点。
var directDialer = model.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
})

// override 在测试期间替换包级端点变量。
func override(t *testing.T, p *string, v string) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// closedURL 返回一个已关闭服务器的地址，请求必然出现网络错误。
func closedURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	return u
}

func traceHandler(loc string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fl=1\nip=203.0.113.9\nloc=" + loc + "\n"))
	}
}

func challengeHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cf-Mitigated", "challenge")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("<title>Just a moment...</title>"))
}

func TestCheckAbema(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"日本 IP 解锁", `{"isoCountryCode":"JP","timeZone":"Asia/Tokyo"}`, model.StatusUnlock, "JP"},
		{"美国 IP 不解锁", `{"isoCountryCode":"US","timeZone":"America/Los_Angeles"}`, model.StatusFailed, "US"},
		{"缺少地区码", `{}`, model.StatusFailed, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			override(t, &abemaAPIURL, srv.URL)
			got := checkAbema(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q, want %q/%q", got.Status, got.Region, tc.wantStatus, tc.wantRegion)
			}
		})
	}
}

func TestCheckDazn(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"允许且国家码转大写", `{"Region":{"isAllowed":true,"GeolocatedCountry":"us","Country":"us"}}`, model.StatusUnlock, "US"},
		{"不允许仍保留地区", `{"Region":{"isAllowed":false,"GeolocatedCountry":"hk"}}`, model.StatusFailed, "HK"},
		{"缺少 isAllowed", `{"Region":{"GeolocatedCountry":"jp"}}`, model.StatusFailed, "JP"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			override(t, &daznStartupURL, srv.URL)
			got := checkDazn(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q, want %q/%q", got.Status, got.Region, tc.wantStatus, tc.wantRegion)
			}
		})
	}
}

func TestCheckClaude(t *testing.T) {
	tests := []struct {
		name       string
		web, api   http.HandlerFunc
		apiDown    bool
		webDown    bool
		wantStatus model.UnlockStatus
	}{
		{
			name: "CF 验证页 + API 401 视为可用",
			web:  challengeHandler,
			api: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantStatus: model.StatusUnlock,
		},
		{
			name: "跳转 app-unavailable-in-region 即地区限制",
			web: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/app-unavailable-in-region", http.StatusTemporaryRedirect)
					return
				}
				_, _ = w.Write([]byte("ok"))
			},
			api: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantStatus: model.StatusFailed,
		},
		{
			name: "API 403 非验证页即地区限制",
			web:  challengeHandler,
			api: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}`))
			},
			wantStatus: model.StatusFailed,
		},
		{
			name:       "网页与 API 都无法连接",
			webDown:    true,
			apiDown:    true,
			wantStatus: model.StatusReqFailed,
		},
		{
			name:       "CF 验证页 + API 无法连接时无法判断",
			web:        challengeHandler,
			apiDown:    true,
			wantStatus: model.StatusReqFailed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			trace := httptest.NewServer(traceHandler("US"))
			defer trace.Close()
			override(t, &claudeTraceURL, trace.URL)
			if tc.webDown {
				override(t, &claudeURL, closedURL(t))
			} else {
				web := httptest.NewServer(tc.web)
				defer web.Close()
				override(t, &claudeURL, web.URL+"/")
			}
			if tc.apiDown {
				override(t, &claudeAPIURL, closedURL(t))
			} else {
				api := httptest.NewServer(tc.api)
				defer api.Close()
				override(t, &claudeAPIURL, api.URL)
			}
			got := checkClaude(context.Background(), directDialer)
			if got.Status != tc.wantStatus {
				t.Fatalf("status = %q (%s), want %q", got.Status, got.Info, tc.wantStatus)
			}
			if tc.wantStatus != model.StatusReqFailed && got.Region != "US" {
				t.Fatalf("region = %q, want US", got.Region)
			}
			if tc.wantStatus == model.StatusReqFailed && (!strings.Contains(got.Info, "connection refused") || strings.HasPrefix(got.Info, "Get ")) {
				t.Fatalf("info = %q, want the bare network error", got.Info)
			}
		})
	}
}
