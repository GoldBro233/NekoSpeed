package unlock

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"nekospeed/internal/model"
)

// 各 AI 平台检测端点（包内变量，测试时可替换）。
var (
	openAITraceURL      = "https://chat.openai.com/cdn-cgi/trace"
	openAIComplianceURL = "https://api.openai.com/compliance/cookie_requirements"
	openAIIOSURL        = "https://ios.chat.openai.com/"
	copilotURL          = "https://copilot.microsoft.com/"
	geminiURL           = "https://gemini.google.com/app"
	llamaAPIURL         = "https://api.llama.com/v1/models"
	claudeURL           = "https://claude.ai/"
	claudeTraceURL      = "https://claude.ai/cdn-cgi/trace"
	claudeAPIURL        = "https://api.anthropic.com/v1/models"
	perplexityAPIURL    = "https://api.perplexity.ai/chat/completions"
	perplexityTraceURL  = "https://www.perplexity.ai/cdn-cgi/trace"
	soraTraceURL        = "https://sora.chatgpt.com/cdn-cgi/trace"
	grokAPIURL          = "https://api.x.ai/v1/models"
	grokTraceURL        = "https://grok.com/cdn-cgi/trace"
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

// checkGemini 请求 gemini.google.com/app（不登录），页面内嵌 `,2,1,200,"XXX"` 是 Google 判定的
// 出口国家（ISO alpha-3，如 HKG/TWN/USA；OpenClash、lmc999 脚本同用此标记）。
//
// 未登录的 HTTP 响应在所有地区都是同样的 200 页面，没有可靠的“已封锁”标记（实测港/台/日/美页面功能标志一致，
// 旧的 "45631641,null,true" 标志已从所有地区消失）；Google 在登录后才按国家拦截。因此可用性按 Google
// 公布的网页版支持名单判定：名单外的国家（geminiUnsupported）为不支持，其余支持。
// 港澳缅只开放网页版/Android，Gemini API 与 AI Studio 不开放，仅在 Info 中注明。
// Google 对被限流的出口会返回 429 的 /sorry/ 验证页（实测新加坡节点）或 302 跳转到 /sorry/index（实测香港节点），
// 此时无法判断，按请求失败处理。
func checkGemini(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	// 被限流时 Google 返回 302 到 /sorry/index，其 continue 参数又指回原页面，会一直跳到 10 次上限；
	// 遇到 /sorry/ 就停下，保留 302 响应交给下面识别。
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/sorry/") {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	r, err := doGet(ctx, c, geminiURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode == http.StatusTooManyRequests || strings.Contains(r.FinalURL, "/sorry/") || strings.Contains(r.Header.Get("Location"), "/sorry/") {
		return model.UnlockResult{Status: model.StatusReqFailed, Info: fmt.Sprintf("Google 异常流量验证页 (HTTP %d)", r.StatusCode)}
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d", r.StatusCode)}
	}
	m := geminiRegionRe.FindSubmatch(r.Body)
	if m == nil {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("页面无地区标记 (%db)", len(r.Body))}
	}
	region := alpha3ToAlpha2()[string(m[1])]
	switch {
	case region == "CN":
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "大陆仅限 Workspace 企业账号"}
	case geminiUnsupported[region]:
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区不支持"}
	case geminiWebOnly[region]:
		return model.UnlockResult{Status: model.StatusUnlock, Region: region, Info: "仅网页版，API 不支持"}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

var geminiRegionRe = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)

// geminiUnsupported 是 ISO 3166-1 国家中不在 Google「Where you can use the Gemini web app」名单里的
// 地区（2026-12 核对，名单含 242 个地区）：阿富汗、布韦岛、白俄罗斯、古巴、伊朗、朝鲜、俄罗斯、叙利亚。
// 中国大陆在名单中标注为 Workspace only，个人账号不可用，单独处理。
var geminiUnsupported = map[string]bool{
	"AF": true, "BV": true, "BY": true, "CU": true, "IR": true, "KP": true, "RU": true, "SY": true,
}

// geminiWebOnly 在网页版名单中、但不在 Gemini API / AI Studio 名单中的地区（香港、澳门、缅甸）。
var geminiWebOnly = map[string]bool{"HK": true, "MO": true, "MM": true}

// alpha3Table 是 ISO 3166-1 alpha-3 → alpha-2 对照表（含科索沃 XKX）。
const alpha3Table = "" +
	"ABW:AW AFG:AF AGO:AO AIA:AI ALA:AX ALB:AL AND:AD ARE:AE ARG:AR ARM:AM ASM:AS ATA:AQ ATF:TF " +
	"ATG:AG AUS:AU AUT:AT AZE:AZ BDI:BI BEL:BE BEN:BJ BES:BQ BFA:BF BGD:BD BGR:BG BHR:BH BHS:BS " +
	"BIH:BA BLM:BL BLR:BY BLZ:BZ BMU:BM BOL:BO BRA:BR BRB:BB BRN:BN BTN:BT BVT:BV BWA:BW CAF:CF " +
	"CAN:CA CCK:CC CHE:CH CHL:CL CHN:CN CIV:CI CMR:CM COD:CD COG:CG COK:CK COL:CO COM:KM CPV:CV " +
	"CRI:CR CUB:CU CUW:CW CXR:CX CYM:KY CYP:CY CZE:CZ DEU:DE DJI:DJ DMA:DM DNK:DK DOM:DO DZA:DZ " +
	"ECU:EC EGY:EG ERI:ER ESH:EH ESP:ES EST:EE ETH:ET FIN:FI FJI:FJ FLK:FK FRA:FR FRO:FO FSM:FM " +
	"GAB:GA GBR:GB GEO:GE GGY:GG GHA:GH GIB:GI GIN:GN GLP:GP GMB:GM GNB:GW GNQ:GQ GRC:GR GRD:GD " +
	"GRL:GL GTM:GT GUF:GF GUM:GU GUY:GY HKG:HK HMD:HM HND:HN HRV:HR HTI:HT HUN:HU IDN:ID IMN:IM " +
	"IND:IN IOT:IO IRL:IE IRN:IR IRQ:IQ ISL:IS ISR:IL ITA:IT JAM:JM JEY:JE JOR:JO JPN:JP KAZ:KZ " +
	"KEN:KE KGZ:KG KHM:KH KIR:KI KNA:KN KOR:KR KWT:KW LAO:LA LBN:LB LBR:LR LBY:LY LCA:LC LIE:LI " +
	"LKA:LK LSO:LS LTU:LT LUX:LU LVA:LV MAC:MO MAF:MF MAR:MA MCO:MC MDA:MD MDG:MG MDV:MV MEX:MX " +
	"MHL:MH MKD:MK MLI:ML MLT:MT MMR:MM MNE:ME MNG:MN MNP:MP MOZ:MZ MRT:MR MSR:MS MTQ:MQ MUS:MU " +
	"MWI:MW MYS:MY MYT:YT NAM:NA NCL:NC NER:NE NFK:NF NGA:NG NIC:NI NIU:NU NLD:NL NOR:NO NPL:NP " +
	"NRU:NR NZL:NZ OMN:OM PAK:PK PAN:PA PCN:PN PER:PE PHL:PH PLW:PW PNG:PG POL:PL PRI:PR PRK:KP " +
	"PRT:PT PRY:PY PSE:PS PYF:PF QAT:QA REU:RE ROU:RO RUS:RU RWA:RW SAU:SA SDN:SD SEN:SN SGP:SG " +
	"SGS:GS SHN:SH SJM:SJ SLB:SB SLE:SL SLV:SV SMR:SM SOM:SO SPM:PM SRB:RS SSD:SS STP:ST SUR:SR " +
	"SVK:SK SVN:SI SWE:SE SWZ:SZ SXM:SX SYC:SC SYR:SY TCA:TC TCD:TD TGO:TG THA:TH TJK:TJ TKL:TK " +
	"TKM:TM TLS:TL TON:TO TTO:TT TUN:TN TUR:TR TUV:TV TWN:TW TZA:TZ UGA:UG UKR:UA UMI:UM URY:UY " +
	"USA:US UZB:UZ VAT:VA VCT:VC VEN:VE VGB:VG VIR:VI VNM:VN VUT:VU WLF:WF WSM:WS XKX:XK YEM:YE " +
	"ZAF:ZA ZMB:ZM ZWE:ZW"

// alpha3ToAlpha2 解析 alpha3Table，只在首次使用时构建。
var alpha3ToAlpha2 = sync.OnceValue(func() map[string]string {
	fields := strings.Fields(alpha3Table)
	m := make(map[string]string, len(fields))
	for _, f := range fields {
		a3, a2, _ := strings.Cut(f, ":")
		m[a3] = a2
	}
	return m
})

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
// 现改为:Sora 与 ChatGPT 共用地区体系,用 sora.chatgpt.com cdn-cgi/trace 取地区码,
// 对照 Sora 支持国家白名单判定(名单随 OpenAI 开放政策维护,见 Sora 官网)。
func checkSora(ctx context.Context, d model.Dialer) model.UnlockResult {
	trace, err := doGet(ctx, newClient(d, true), soraTraceURL)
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

// checkGrok 检测 xAI Grok 的服务可达性。xAI 不公布支持地区名单，grok.x.ai 已 301 到公司主页（不能再用），
// grok.com 首页对部分地区的家宽出口也会返回 Cloudflare 验证页（实测港/台/新，与地区无关），
// 也没有观察到专门的地区封锁页，所以这里只判断 API 是否可达：api.x.ai 无凭据请求返回 401
// （{"code":"unauthenticated:no-credentials"}）即服务可达；地区取自 grok.com 的 cdn-cgi/trace。
func checkGrok(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	r, err := doGet(ctx, c, grokAPIURL)
	if err != nil {
		return reqFailed(err)
	}
	region := ""
	if trace, terr := doGet(ctx, c, grokTraceURL); terr == nil {
		region = traceRegion(trace.Body)
	}
	if r.StatusCode == 401 || r.StatusCode == 200 {
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	}
	return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: fmt.Sprintf("HTTP %d (%db)", r.StatusCode, len(r.Body))}
}
