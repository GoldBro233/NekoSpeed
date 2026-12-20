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

// serve 启动返回固定响应体的测试服务器，并在测试结束后关闭。
func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

// body 返回直接写出固定正文的处理器。
func body(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(s)) }
}

func TestCheckTikTok(t *testing.T) {
	// 真实页面同时含机房标识 "region":"sg-tiktok" 与 app-context 中的用户地区，只能取后者。
	page := func(region string) string {
		return `<script>{"mssdk":{"region":"sg-tiktok"}}</script><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">` +
			`{"__DEFAULT_SCOPE__":{"webapp.app-context":{"language":"en","region":"` + region + `","appId":1180,"clusterRegion":"ALL_SG"}}}</script>`
	}
	tests := []struct {
		name       string
		h          http.HandlerFunc
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"地区取 app-context 且转大写", body(page("tw")), model.StatusUnlock, "TW"},
		{"WAF 引导页无 region", body(`<script id="slardar-config">{"slardarClient":"SlardarWAF"}</script>`), model.StatusFailed, ""},
		{"仅有机房 region 不算", body(`{"region":"sg-tiktok","vregion":"Singapore-Central"}`), model.StatusFailed, ""},
		{"HTTP 403", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, model.StatusFailed, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &tiktokURL, serve(t, tc.h))
			got := checkTikTok(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q (%s), want %q/%q", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion)
			}
		})
	}
	t.Run("网络错误", func(t *testing.T) {
		override(t, &tiktokURL, closedURL(t))
		if got := checkTikTok(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}

func TestCheckPrimeVideo(t *testing.T) {
	tests := []struct {
		name       string
		h          http.HandlerFunc
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"可用地区带 currentTerritory", body(`{"currentTerritory":"JP","x":1}`), model.StatusUnlock, "JP"},
		{
			"跳转 servicerestricted 即受限，仍保留地区",
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/region/eu/servicerestricted", http.StatusFound)
					return
				}
				_, _ = w.Write([]byte(`{"currentTerritory":"CN"}`))
			},
			model.StatusFailed, "CN",
		},
		{"页面 pageType 为 ATVServiceRestricted", body(`DVWebNode.pageType='ATVServiceRestricted';`), model.StatusFailed, ""},
		{"无 currentTerritory", body(`<html>ok</html>`), model.StatusFailed, ""},
		{"503 且无地区", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, model.StatusFailed, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &primeVideoURL, serve(t, tc.h)+"/")
			got := checkPrimeVideo(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q (%s), want %q/%q", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion)
			}
		})
	}
	t.Run("网络错误", func(t *testing.T) {
		override(t, &primeVideoURL, closedURL(t))
		if got := checkPrimeVideo(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}

func TestCheckHBOMax(t *testing.T) {
	list := `"supportedCountries":[{"countryCode":"hk","countryName":"Hong Kong"},{"countryCode":"jp","countryName":"Japan"},{"countryCode":"us","countryName":"United States"}],"next":{"countryCode":"cn"}`
	handler := func(cookie, page string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "one=22.2.4; path=/")
			if cookie != "" {
				w.Header().Add("Set-Cookie", cookie)
			}
			_, _ = w.Write([]byte(page))
		}
	}
	tests := []struct {
		name       string
		h          http.HandlerFunc
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"地区在列表内", handler("countryCode=HK; path=/; domain=.hbomax.com", list), model.StatusUnlock, "HK"},
		{"地区不在列表内（列表外的 cn 不算）", handler("countryCode=CN; path=/", list), model.StatusFailed, "CN"},
		{"缺少 countryCode cookie", handler("", list), model.StatusFailed, ""},
		{"页面无 supportedCountries", handler("countryCode=US; path=/", `<html></html>`), model.StatusFailed, "US"},
		{"supportedCountries 被截断", handler("countryCode=US; path=/", `"supportedCountries":[{"countryCode":"us"`), model.StatusFailed, "US"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &hboMaxURL, serve(t, tc.h))
			got := checkHBOMax(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q (%s), want %q/%q", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion)
			}
		})
	}
	t.Run("网络错误", func(t *testing.T) {
		override(t, &hboMaxURL, closedURL(t))
		if got := checkHBOMax(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}

func TestCheckGemini(t *testing.T) {
	page := func(a3 string) string {
		return `[1,"AA2Y","",2,1,200,"` + a3 + `",null,null,"269"]`
	}
	tests := []struct {
		name       string
		h          http.HandlerFunc
		wantStatus model.UnlockStatus
		wantRegion string
		wantInfo   string
	}{
		{"台湾", body(page("TWN")), model.StatusUnlock, "TW", ""},
		{"香港仅网页版", body(page("HKG")), model.StatusUnlock, "HK", "API"},
		{"俄罗斯不在名单", body(page("RUS")), model.StatusFailed, "RU", "不支持"},
		{"大陆仅 Workspace", body(page("CHN")), model.StatusFailed, "CN", "Workspace"},
		{"页面无地区标记", body(`<html>Gemini</html>`), model.StatusFailed, "", "无地区标记"},
		{"429 验证页视为无法判断", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`Our systems have detected unusual traffic`))
		}, model.StatusReqFailed, "", "429"},
		{"302 到 /sorry/ 且 continue 指回原页面（不能循环跳转）", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/sorry/") {
				http.Redirect(w, r, "/app", http.StatusFound)
				return
			}
			http.Redirect(w, r, "/sorry/index?continue=/app", http.StatusFound)
		}, model.StatusReqFailed, "", "验证页"},
		{"HTTP 500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, model.StatusFailed, "", "500"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &geminiURL, serve(t, tc.h))
			got := checkGemini(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion || !strings.Contains(got.Info, tc.wantInfo) {
				t.Fatalf("got %q/%q (%s), want %q/%q (%s)", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion, tc.wantInfo)
			}
		})
	}
	t.Run("网络错误", func(t *testing.T) {
		override(t, &geminiURL, closedURL(t))
		if got := checkGemini(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}

func TestAlpha3Table(t *testing.T) {
	m := alpha3ToAlpha2()
	for a3, a2 := range map[string]string{"HKG": "HK", "TWN": "TW", "JPN": "JP", "USA": "US", "SGP": "SG", "CHN": "CN", "RUS": "RU"} {
		if m[a3] != a2 {
			t.Errorf("%s → %q, want %q", a3, m[a3], a2)
		}
	}
	if len(m) < 249 {
		t.Errorf("table has %d entries, want ≥249 ISO 3166-1 codes", len(m))
	}
}

func TestCheckSora(t *testing.T) {
	tests := []struct {
		name       string
		h          http.HandlerFunc
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"日本在白名单", traceHandler("JP"), model.StatusUnlock, "JP"},
		{"香港不在白名单", traceHandler("HK"), model.StatusFailed, "HK"},
		{"trace 无地区码", body("fl=1\nh=sora.chatgpt.com\n"), model.StatusFailed, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &soraTraceURL, serve(t, tc.h))
			got := checkSora(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q (%s), want %q/%q", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion)
			}
		})
	}
	t.Run("网络错误", func(t *testing.T) {
		override(t, &soraTraceURL, closedURL(t))
		if got := checkSora(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}

func TestCheckGrok(t *testing.T) {
	status := func(code int, b string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(b))
		}
	}
	tests := []struct {
		name       string
		api        http.HandlerFunc
		traceDown  bool
		wantStatus model.UnlockStatus
		wantRegion string
	}{
		{"API 401 即可达并带地区", status(401, `{"code":"unauthenticated:no-credentials"}`), false, model.StatusUnlock, "JP"},
		{"trace 不可用仍可判定", status(401, ``), true, model.StatusUnlock, ""},
		{"API 403 视为失败", status(403, `forbidden`), false, model.StatusFailed, "JP"},
		{"API 404 视为失败", status(404, ``), false, model.StatusFailed, "JP"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			override(t, &grokAPIURL, serve(t, tc.api))
			if tc.traceDown {
				override(t, &grokTraceURL, closedURL(t))
			} else {
				override(t, &grokTraceURL, serve(t, traceHandler("JP")))
			}
			got := checkGrok(context.Background(), directDialer)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion {
				t.Fatalf("got %q/%q (%s), want %q/%q", got.Status, got.Region, got.Info, tc.wantStatus, tc.wantRegion)
			}
		})
	}
	t.Run("API 无法连接", func(t *testing.T) {
		override(t, &grokAPIURL, closedURL(t))
		override(t, &grokTraceURL, serve(t, traceHandler("JP")))
		if got := checkGrok(context.Background(), directDialer); got.Status != model.StatusReqFailed {
			t.Fatalf("status = %q, want reqfailed", got.Status)
		}
	})
}
