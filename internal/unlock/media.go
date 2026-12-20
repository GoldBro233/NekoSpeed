package unlock

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"

	"nekospeed/internal/model"
)

// 各平台检测端点（包内变量，测试时可替换为 httptest 服务器地址）。
var (
	youtubeURL           = "https://www.youtube.com/premium"
	netflixNonOriginalID = "https://www.netflix.com/title/81280792" // 非自制剧（乐高幻影忍者），各区库不同步
	netflixOriginalID    = "https://www.netflix.com/title/80057281" // 自制剧（怪奇物语），有网飞即可看
	disneyPlusURL        = "https://www.disneyplus.com/"
	bilibiliPlayURL      = "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi" // 港澳台限定剧集（2026-07 验证：CN/US 返回 -10403）；旧剧集 ep_id=307247 已被纳入大陆片库会误判
	tiktokURL            = "https://www.tiktok.com/explore"
	daznStartupURL       = "https://startup.core.indazn.com/misl/v5/Startup"
	abemaAPIURL          = "https://api.abema.io/v1/ip/check?device=android"
	bahamutDeviceURL     = "https://ani.gamer.com.tw/ajax/getdeviceid.php"
	bahamutTokenURL      = "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=37783"
	bahamutHomeURL       = "https://ani.gamer.com.tw/"
	steamAppURL          = "https://store.steampowered.com/app/761830"
	spotifySignupURL     = "https://www.spotify.com/signup/"
)

var (
	// Prime Video 根路径对美日返回 >1MiB 页面且 currentTerritory 在截断之后，此页各区均 ~250KB 且带该字段。
	primeVideoURL = "https://www.primevideo.com/offers/nonprimehomepage"
	// max.com 已 301 到 hbomax.com；Set-Cookie 带 countryCode，页面内嵌 supportedCountries。
	hboMaxURL = "https://www.hbomax.com/"
)

var (
	youtubeGLRe  = regexp.MustCompile(`"gl"\s*:\s*"([A-Z]{2})"`)
	youtubeURLRe = regexp.MustCompile(`[?&]gl=([A-Z]{2})`)
	netflixLocRe = regexp.MustCompile(`"requestCountry"\s*:\s*\{[^}]*"id"\s*:\s*"([A-Z]{2})"`)
	// 只认 webapp.app-context 里的用户地区；同页还有 "region":"sg-tiktok"/"ALISG" 这类机房标识，不能取。
	tiktokRegRe  = regexp.MustCompile(`"webapp\.app-context"\s*:\s*\{[^{}]{0,200}?"region"\s*:\s*"([A-Za-z]{2})"`)
	primeTerrRe  = regexp.MustCompile(`"currentTerritory"\s*:\s*"([A-Z]{2})"`)
	hboCookieRe  = regexp.MustCompile(`(?:^|[;\s])countryCode=([A-Z]{2})`)
	hboCountryRe = regexp.MustCompile(`"countryCode"\s*:\s*"([a-z]{2})"`)
	steamCurrRe  = regexp.MustCompile(`itemprop="priceCurrency"\s+content="([A-Z]{3})"`)
	bahamutGeoRe = regexp.MustCompile(`data-geo="([^"]+)"`)
)

// randHex16 生成 16 字节随机 hex（bilibili session 参数用）。
func randHex16() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "0123456789abcdef0123456789abcdef"
	}
	return hex.EncodeToString(b)
}

// checkYouTube 通过 premium 页面提取 gl=XX 地区码；CN 或无地区码视为送中。
func checkYouTube(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), youtubeURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	region := ""
	if m := youtubeGLRe.FindSubmatch(r.Body); m != nil {
		region = string(m[1])
	} else if m := youtubeURLRe.FindStringSubmatch(r.FinalURL); m != nil {
		region = m[1]
	}
	if region == "" || region == "CN" {
		return model.UnlockResult{Status: model.StatusSentToCN, Region: "CN"}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkNetflix 分别请求非自制剧与自制剧页面（跟随重定向），页面含 "Oh no!" 即本区不可看：
// 非自制可看 → 全解锁；仅自制可看 → 待解锁；均不可看 → 失败。
// 注意不能靠状态码判断：Netflix 对地区限制页也返回 200，特征在正文。
func checkNetflix(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	nonOriginal, err := doGet(ctx, c, netflixNonOriginalID)
	if err != nil {
		return reqFailed(err)
	}
	original, err := doGet(ctx, c, netflixOriginalID)
	if err != nil {
		return reqFailed(err)
	}
	nonAvail := bytes.Contains(nonOriginal.Body, []byte("Oh no!"))
	origAvail := bytes.Contains(original.Body, []byte("Oh no!"))
	if !nonAvail {
		region := ""
		if m := netflixLocRe.FindSubmatch(nonOriginal.Body); m != nil {
			region = string(m[1])
		}
		return model.UnlockResult{Status: model.StatusUnlock, Region: region}
	}
	if !origAvail {
		return model.UnlockResult{Status: model.StatusPending}
	}
	return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("非自制/自制均不可看 (%d/%d)", nonOriginal.StatusCode, original.StatusCode)}
}

// checkDisneyPlus 首页跳转 blocked/unavailable 即未解锁，否则视为解锁。
func checkDisneyPlus(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, false), disneyPlusURL)
	if err != nil {
		return reqFailed(err)
	}
	loc := strings.ToLower(r.Header.Get("Location"))
	if strings.Contains(loc, "blocked") || strings.Contains(loc, "unavailable") {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "not available in your region") {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	if r.StatusCode >= 400 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}

// checkBilibili 请求港澳台限定番剧 playurl（带随机 session 防缓存），code==0 即解锁港澳台地区。
func checkBilibili(ctx context.Context, d model.Dialer) model.UnlockResult {
	u, err := url.Parse(bilibiliPlayURL)
	if err != nil {
		return reqFailed(err)
	}
	q := u.Query()
	q.Set("session", randHex16())
	u.RawQuery = q.Encode()
	r, err := doGet(ctx, newClient(d, true), u.String())
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(r.Body, &resp); err != nil {
		return model.UnlockResult{Status: model.StatusFailed, Info: "响应非 JSON"}
	}
	if resp.Code == 0 {
		return model.UnlockResult{Status: model.StatusUnlock, Region: "港澳台地区"}
	}
	return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("code:%d %s", resp.Code, resp.Message)}
}

// checkTikTok 请求 /explore 页面，取内嵌 JSON webapp.app-context 的 region（TikTok 判定的用户地区）。
// 首页对非美区只返回 1.4KB 的 Slardar WAF JS 引导页，无地区信息；/explore 在 HK/TW/JP/SG/US 均返回完整页面。
// 取不到 region（引导页、被跳转到 notfound、被墙等）即视为不可用。
// 注意 region 是 TikTok 自己的 IP 归属判断，可能与真实出口国不同（实测港区家宽被判为 JP）。
func checkTikTok(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doRequest(ctx, newClient(d, true), "GET", tiktokURL, nil, map[string]string{"Accept-Language": "en"})
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d(%db)", r.StatusCode, len(r.Body))}
	}
	if m := tiktokRegRe.FindSubmatch(r.Body); m != nil {
		return model.UnlockResult{Status: model.StatusUnlock, Region: strings.ToUpper(string(m[1]))}
	}
	return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("页面无 region(%db)", len(r.Body))}
}

// checkPrimeVideo 请求 Prime Video 非会员首页：
//   - 服务受限地区（实测中国大陆）会被跳转到 /servicerestricted（或 /region/eu/servicerestricted），页面 pageType 为 ATVServiceRestricted；
//   - 可用地区停留在原 URL，页面内嵌 "currentTerritory":"XX" 即 Amazon 判定的地区。
func checkPrimeVideo(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), primeVideoURL)
	if err != nil {
		return reqFailed(err)
	}
	region := ""
	if m := primeTerrRe.FindSubmatch(r.Body); m != nil {
		region = string(m[1])
	}
	if strings.Contains(r.FinalURL, "servicerestricted") || bytes.Contains(r.Body, []byte("ATVServiceRestricted")) {
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "服务区域受限"}
	}
	if region == "" {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("页面无 currentTerritory (HTTP %d)", r.StatusCode)}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkHBOMax 首页响应 Set-Cookie: countryCode=XX 给出站点判定的地区，页面内嵌 "supportedCountries"
// 为当前开通地区列表（小写 ISO 码）；地区在列表内即解锁。
func checkHBOMax(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), hboMaxURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d", r.StatusCode)}
	}
	region := ""
	for _, c := range r.Header.Values("Set-Cookie") {
		if m := hboCookieRe.FindStringSubmatch(c); m != nil {
			region = m[1]
			break
		}
	}
	if region == "" {
		return model.UnlockResult{Status: model.StatusFailed, Info: "响应无 countryCode"}
	}
	list, ok := hboSupportedList(r.Body)
	if !ok {
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "页面无 supportedCountries"}
	}
	for _, m := range hboCountryRe.FindAllSubmatch(list, -1) {
		if strings.EqualFold(string(m[1]), region) {
			return model.UnlockResult{Status: model.StatusUnlock, Region: region}
		}
	}
	return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "地区未开通"}
}

// hboSupportedList 截取页面中 "supportedCountries":[ ... ] 数组文本。
func hboSupportedList(body []byte) ([]byte, bool) {
	const key = `"supportedCountries":[`
	i := bytes.Index(body, []byte(key))
	if i < 0 {
		return nil, false
	}
	rest := body[i+len(key):]
	j := bytes.IndexByte(rest, ']')
	if j < 0 {
		return nil, false
	}
	return rest[:j], true
}

// checkDazn 解析启动接口的 Region 对象：isAllowed 为是否可用，
// GeolocatedCountry 为小写国家码（如 "us"），统一转大写。
func checkDazn(ctx context.Context, d model.Dialer) model.UnlockResult {
	payload := strings.NewReader(`{"LandingPageKey":"generic","Languages":"en","Platform":"web","Version":"2"}`)
	r, err := doRequest(ctx, newClient(d, true), "POST", daznStartupURL, payload,
		map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d", r.StatusCode)}
	}
	var resp struct {
		Region struct {
			IsAllowed         *bool  `json:"isAllowed"`
			GeolocatedCountry string `json:"GeolocatedCountry"`
		} `json:"Region"`
	}
	if err := json.Unmarshal(r.Body, &resp); err != nil {
		return model.UnlockResult{Status: model.StatusFailed, Info: "响应非 JSON"}
	}
	region := strings.ToUpper(resp.Region.GeolocatedCountry)
	switch {
	case resp.Region.IsAllowed == nil:
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "响应无 isAllowed"}
	case !*resp.Region.IsAllowed:
		return model.UnlockResult{Status: model.StatusFailed, Region: region}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkAbema 通过 IP 检查接口取 isoCountryCode；仅日本解锁。
// 注意主站 abema.tv 在任何地区都返回 200（限制发生在播放时），不能作为依据。
func checkAbema(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), abemaAPIURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("HTTP %d", r.StatusCode)}
	}
	var resp struct {
		ISOCountryCode string `json:"isoCountryCode"`
	}
	if err := json.Unmarshal(r.Body, &resp); err != nil || resp.ISOCountryCode == "" {
		return model.UnlockResult{Status: model.StatusFailed, Info: "响应无地区码"}
	}
	region := strings.ToUpper(resp.ISOCountryCode)
	if region != "JP" {
		return model.UnlockResult{Status: model.StatusFailed, Region: region, Info: "仅限日本"}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkBahamut 动画疯需先取 deviceid（带 cookie）再请求 token 接口，返回 animeSn 即解锁。
// 地区取自首页 data-geo 属性（TW/HK/MO）。
func checkBahamut(ctx context.Context, d model.Dialer) model.UnlockResult {
	c := newClient(d, true)
	c.Jar, _ = cookiejar.New(nil)

	dev, err := doGet(ctx, c, bahamutDeviceURL)
	if err != nil {
		return reqFailed(err)
	}
	var devResp struct {
		DeviceID string `json:"deviceid"`
	}
	if err := json.Unmarshal(dev.Body, &devResp); err != nil || devResp.DeviceID == "" {
		return model.UnlockResult{Status: model.StatusFailed, Info: "无法获取 deviceid"}
	}

	token, err := doGet(ctx, c, bahamutTokenURL+"&device="+devResp.DeviceID)
	if err != nil {
		return reqFailed(err)
	}
	if !bytes.Contains(token.Body, []byte("animeSn")) {
		return model.UnlockResult{Status: model.StatusFailed, Info: fmt.Sprintf("token 无 animeSn (%d)", token.StatusCode)}
	}

	region := "TW"
	if home, err := doGet(ctx, c, bahamutHomeURL); err == nil {
		if m := bahamutGeoRe.FindSubmatch(home.Body); m != nil {
			region = string(m[1])
		}
	}
	return model.UnlockResult{Status: model.StatusUnlock, Region: region}
}

// checkSteam 商店页面 HTML 的 priceCurrency 即账户钱包货币（随 IP 地区）。
func checkSteam(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), steamAppURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	if m := steamCurrRe.FindSubmatch(r.Body); m != nil {
		return model.UnlockResult{Status: model.StatusUnlock, Info: "货币：" + string(m[1])}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}

// checkSpotify 注册页含地区限制提示即不可注册。
func checkSpotify(ctx context.Context, d model.Dialer) model.UnlockResult {
	r, err := doGet(ctx, newClient(d, true), spotifySignupURL)
	if err != nil {
		return reqFailed(err)
	}
	if r.StatusCode != 200 {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	body := strings.ToLower(string(r.Body))
	if strings.Contains(body, "not available in your country") || strings.Contains(body, "spotify is currently not available") {
		return model.UnlockResult{Status: model.StatusFailed}
	}
	return model.UnlockResult{Status: model.StatusUnlock}
}
