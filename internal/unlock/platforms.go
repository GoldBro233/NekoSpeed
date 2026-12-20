package unlock

import (
	"context"
	"net/url"

	"nekospeed/internal/model"
)

// probeURLs 记录各平台 checker 实际请求的端点（指向包级 URL 变量，测试替换后同步生效）。
// 分流规则检测用这些域名判断检测流量会被订阅规则送往哪个节点，
// 并核对它们是否落在对应服务的分流规则集内。顺序即重要性：第一个为主检测域名。
var probeURLs = map[string][]*string{
	"youtube":     {&youtubeURL},
	"netflix":     {&netflixNonOriginalID, &netflixOriginalID},
	"disney_plus": {&disneyPlusURL},
	"bilibili":    {&bilibiliPlayURL},
	"dazn":        {&daznStartupURL},
	"abema":       {&abemaAPIURL},
	"bahamut":     {&bahamutTokenURL, &bahamutDeviceURL, &bahamutHomeURL},
	"steam":       {&steamAppURL},
	"spotify":     {&spotifySignupURL},
	"tiktok":      {&tiktokURL},
	"prime_video": {&primeVideoURL},
	"hbo_max":     {&hboMaxURL},
	"openai":      {&openAIComplianceURL, &openAITraceURL, &openAIIOSURL},
	"copilot":     {&copilotURL},
	"gemini":      {&geminiURL},
	"llama":       {&llamaAPIURL},
	"claude":      {&claudeURL, &claudeTraceURL, &claudeAPIURL},
	"perplexity":  {&perplexityAPIURL, &perplexityTraceURL},
	"sora":        {&soraTraceURL},
	"grok":        {&grokAPIURL, &grokTraceURL},
}

// ProbeHosts 返回平台检测请求的主机名（去重，主检测域名在前）。
func ProbeHosts(platform string) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, p := range probeURLs[platform] {
		u, err := url.Parse(*p)
		if err != nil || u.Hostname() == "" || seen[u.Hostname()] {
			continue
		}
		seen[u.Hostname()] = true
		hosts = append(hosts, u.Hostname())
	}
	return hosts
}

// Platform 一个可检测平台。
type Platform struct {
	Name  string
	Kind  string // "media" 或 "ai"
	check Checker
}

// Platforms 按图上列顺序返回全部平台（先媒体后 AI）。
func Platforms() []Platform {
	out := make([]Platform, 0, len(mediaCheckers)+len(aiCheckers))
	for _, c := range mediaCheckers {
		out = append(out, Platform{Name: c.Platform(), Kind: "media", check: c})
	}
	for _, c := range aiCheckers {
		out = append(out, Platform{Name: c.Platform(), Kind: "ai", check: c})
	}
	return out
}

// Check 经 d 执行该平台的检测。
func (p Platform) Check(ctx context.Context, d model.Dialer) model.UnlockResult {
	return p.check.Check(ctx, d)
}
