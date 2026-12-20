package unlock

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"nekospeed/internal/model"
)

// 各 AI 平台检测端点（包内变量，测试时可替换）。
var (
	openAITraceURL      = "https://chat.openai.com/cdn-cgi/trace"
	openAIComplianceURL = "https://api.openai.com/compliance/cookie_requirements"
	openAIIOSURL        = "https://ios.chat.openai.com/"
	copilotURL         = "https://copilot.microsoft.com/"
	geminiURL          = "https://gemini.google.com/app"
	llamaAPIURL        = "https://api.llama.com/v1/models"
	claudeURL          = "https://claude.ai/"
	claudeTraceURL     = "https://claude.ai/cdn-cgi/trace"
	claudeAPIURL       = "https://api.anthropic.com/v1/models"
	perplexityAPIURL   = "https://api.perplexity.ai/chat/completions"
	perplexityTraceURL = "https://www.perplexity.ai/cdn-cgi/trace"
	grokURL            = "https://grok.x.ai/"
)

var traceLocRe = regexp.MustCompile(`(?m)^loc=([A-Z]{2})$`)

// traceRegion 从 Cloudflare /cdn-cgi/trace 文本解析 loc=XX 地区码。
func traceRegion(body []byte) string {
	if m := traceLocRe.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}

// checkOpenAI 先取 cdn-cgi/trace 地区码，再查两个信号：
// compliance 接口 body 含 unsupported_country → 地区封锁（唯一可靠的地区信号）；
// ios 站点 body 含 vpn → IP 被识别为代理。
// 注意 ios 站点对非浏览器/数据中心客户端固定返回 403（Cloudflare dc 拦截），
// 与地区无关，不能把 403 状态码作为依据。
func checkOpenAI(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	trace, err := doGet(ctx, c, openAITraceURL)
	if err != nil {
		return reqFailed(err)
	}
	region := traceRegion(trace.Body)

	comp, err := doRequest(ctx, c, http.MethodGet, openAIComplianceURL, nil, map[string]string{
		"Authorization": "Bearer null",
		"Content-Type":  "application/json",
		"Origin":        "https://platform.openai.com",
		"Referer":       "https://platform.openai.com/",
	})
	if err != nil {
		return reqFailed(err)
	}
	countryBlocked := strings.Contains(strings.ToLower(string(comp.Body)), "unsupported_country")

	ios, err := doGet(ctx, c, openAIIOSURL)
	if err != nil {
		return reqFailed(err)
	}
	vpnBlocked := strings.Contains(strings.ToLower(string(ios.Body)), "vpn")

	switch {
	case countryBlocked && vpnBlocked:
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区不支持且 IP 被识别为代理"}
	case countryBlocked:
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区不支持"}
	case vpnBlocked:
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "IP 被识别为代理"}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkCopilot 首页可访问且非地区限制页即解锁。
func checkCopilot(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), copilotURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "not available in your region") || strings.Contains(body, "unavailable in your market") {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}

// checkGemini app 页面在非支持地区返回 4xx 或限制提示。
func checkGemini(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), geminiURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode >= 400 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "isn't currently supported in your country") ||
		strings.Contains(body, "not available in your country") {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}

// checkLlama 检测 Meta Llama 开发者 API 可达性。无 key 请求 /v1/models 返回 401
// 表示服务可达且未被地区封锁；body 含地区关键词表示封锁。
// api.llama.com 非 Cloudflare（无 cdn-cgi/trace），地区码无来源，留空。
func checkLlama(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), llamaAPIURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode == 401 || r.StatusCode == 200 {
		return model.UnlockResult{Status: model.StatusUnlock}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "country") || strings.Contains(body, "region") || strings.Contains(body, "not supported") {
		return model.UnlockResult{Status: model.StatusFailed, Info: "地区限制"}
	}
	return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d (%db)", r.StatusCode, len(r.Body))}
}

// checkClaude 结合网页与 API 两路信号判断 Claude 可用性，地区取自 cdn-cgi/trace。
//   - 网页：不支持地区的 claude.ai 会跳转到 anthropic.com/app-unavailable-in-region，
//     跟随重定向后最终 URL 含该路径即地区限制。但 Cloudflare 对非浏览器客户端常返回
//     403 + "cf-mitigated: challenge" 的验证页（支持地区也一样），这种响应不能当作失败。
//   - API：api.anthropic.com 无 key 请求返回 401 表示服务可达；不支持地区返回 403。
func checkClaude(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	region := ""
	if trace, terr := doGet(ctx, c, claudeTraceURL); terr == nil {
		region = traceRegion(trace.Body)
	}
	web, webErr := doGet(ctx, c, claudeURL)
	if webErr == nil && strings.Contains(web.FinalURL, "app-unavailable-in-region") {
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区限制"}
	}
	api, apiErr := doGet(ctx, c, claudeAPIURL)
	switch {
	case apiErr == nil && (api.StatusCode == 401 || api.StatusCode == 200):
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	case apiErr == nil && api.StatusCode == 403 && !cfChallenge(api):
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区限制"}
	case webErr == nil && web.StatusCode == 200:
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	case apiErr != nil:
		// API 不可达且网页没有给出结论（验证页或请求失败），无法判断。
		return reqFailed(apiErr)
	}
	return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "网页 " + describeHTTP(web, webErr) + " / API " + describeHTTP(api, apiErr)}
}

// cfChallenge 报告响应是否为 Cloudflare 的浏览器验证页（与地区无关）。
func cfChallenge(r *httpResult) bool {
	return r.Header.Get("Cf-Mitigated") == "challenge"
}

// describeHTTP 把一次请求的结果压缩成简短说明，用于失败原因。
func describeHTTP(r *httpResult, err error) string {
	switch {
	case err != nil:
		return "请求失败"
	case cfChallenge(r):
		return fmt.Sprintf("HTTP %d CF 验证", r.StatusCode)
	default:
		return fmt.Sprintf("HTTP %d", r.StatusCode)
	}
}

// checkPerplexity 通过 API 端点检测：POST /chat/completions 无 key 返回 401 即服务可达。
// Web 首页对机器客户端发 Cloudflare JS 挑战（真人浏览器也要过），不代表地区封锁；
// API 子域 CF 规则宽松，401 是无 key 时的标准可达信号。地区取自 cdn-cgi/trace。
func checkPerplexity(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	r, err := doRequest(ctx, c, http.MethodPost, perplexityAPIURL, strings.NewReader("{}"), map[string]string{
		"Content-Type": "application/json",
	})
	if err != nil {
		return reqFailed(err)
	}
	region := ""
	if trace, terr := doGet(ctx, c, perplexityTraceURL); terr == nil {
		region = traceRegion(trace.Body)
	}
	if r.StatusCode == 401 || r.StatusCode == 200 {
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "country") || strings.Contains(body, "region") || strings.Contains(body, "not supported") || strings.Contains(body, "not available") {
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区限制"}
	}
	return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: fmt.Sprintf("HTTP %d (%db)", r.StatusCode, len(r.Body))}
}

// checkSora 检测 Sora 区域可用性。
//
// 旧实现请求 api.openai.com/v1/videos 并以 401/403 判定,但该端点自 2026 年起
// 对全球任何 IP 均返回 404(OpenAI 已将 Sora 收进 ChatGPT),检测永久失效。
// 现改为:Sora 与 ChatGPT 共用地区体系,用 chatgpt.com cdn-cgi/trace 取地区码,
// 对照 Sora 支持国家白名单判定(名单随 OpenAI 开放政策维护,见 Sora 官网)。
func checkSora(ctx context.Context, d model.Dialer) model.UnlockResult {
	trace, err := doGet(ctx, newClient(d, true), openAITraceURL)
	if err != nil {
		return reqFailed(err)
	}
	region := traceRegion(trace.Body)
	if region == "" {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("trace 无地区码 (HTTP %d)", trace.StatusCode)}
	}
	if soraCountries[region] {
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	}
	return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区限制"}
}

// soraCountries:Sora 已开放的国家/地区码(截至 2026-11,依据 Sora 官网帮助中心;
// 香港/澳门/中国大陆及受制裁国家不在列)。上游维护时请跟进官方开放名单。
var soraCountries = map[string]bool{
	// 北美
	"US": true, "CA": true, "MX": true,
	// 亚太
	"JP": true, "KR": true, "SG": true, "TW": true,
	"AU": true, "NZ": true, "IN": true, "TH": true, "ID": true, "VN": true,
	"MY": true, "PH": true,
	// 欧洲
	"GB": true, "IE": true, "DE": true, "FR": true, "IT": true, "ES": true,
	"PT": true, "NL": true, "BE": true, "LU": true, "AT": true, "CH": true,
	"SE": true, "NO": true, "DK": true, "FI": true, "IS": true,
	"PL": true, "CZ": true, "SK": true, "HU": true, "GR": true, "RO": true,
	"BG": true, "HR": true, "SI": true, "EE": true, "LV": true, "LT": true,
	"MT": true, "CY": true,
	// 拉美与其他
	"BR": true, "AR": true, "CL": true, "CO": true, "PE": true,
	"IL": true, "TR": true, "AE": true, "SA": true, "ZA": true,
}

// checkGrok xAI Grok 可用性检测。
func checkGrok(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), grokURL)
	if err != nil {
		return reqFailed(err)
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "not available in your country") || strings.Contains(body, "unsupported_country") {
		return model.UnlockResult{Status: model.StatusFailed, Info: "地区限制"}
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d (%db)", r.StatusCode, len(r.Body))}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}
