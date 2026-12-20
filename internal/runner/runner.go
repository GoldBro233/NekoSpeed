// Package runner 封装一次完整测速流程的编排逻辑：
// 加载订阅 → 过滤 → 并发测试 → 聚合拓扑 → 渲染 PNG → 写出 JSON。
// CLI（cmd/nekospeed）与 Web UI（internal/webui）共用本包。
package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"nekospeed/internal/geo"
	"nekospeed/internal/model"
	"nekospeed/internal/nodepool"
	"nekospeed/internal/render"
	"nekospeed/internal/report"
	"nekospeed/internal/route"
	"nekospeed/internal/rulecheck"
	"nekospeed/internal/rulelist"
	"nekospeed/internal/subscription"
	"nekospeed/internal/tester"
	"nekospeed/internal/unlock"
)

// Version 输出图片与 JSON 中的版本标识。
var Version = "0.1.0"

// 完整配置使用 Mihomo 进程全局状态；不同测速任务不能相互覆盖。
var runMu sync.Mutex

// Options 一次测速任务的全部参数。
type Options struct {
	Source      string // 订阅链接或本地文件路径
	Tests       string // 测试项，逗号分隔：speed,media,ai,topo,nat,route,rules 或 all
	Threads     int    // 测速线程数
	Duration    int    // 测速时长秒
	Concurrency int    // 同时测试的节点数
	PingCount   int    // 每节点延迟测试次数
	Single      bool   // 单线程测速（等价于 Threads=1）
	Filter      string // 节点名过滤正则
	OutDir      string // 输出目录
	MMDB        string // MaxMind GeoIP2 mmdb 路径（空则用在线 API）
	FontPath    string // 自定义中文字体路径
	// Name 手动指定订阅名称，用于输出文件名前缀（覆盖自动提取）。
	Name string
	// Theme 手动指定渲染主题，为空时随机选择。
	Theme     string
	Watermark string // 图片水印文字
	SpeedURL  string // 自定义测速文件 URL（默认 Google / Cloudflare 大文件）
	PingURL   string // 延迟测试地址
	// Preflight 已停用，仅保留旧调用方兼容；不覆盖订阅的 DNS 和入口。
	Preflight bool
	// Bandwidth 手动指定的本地带宽标签（如 "1Gbps"），为空时取测速峰值。
	Bandwidth string
	// Proxy 拉取订阅使用的代理（如 http://127.0.0.1:7890），为空时读取 HTTPS_PROXY 等环境变量。
	Proxy       string
	DNSProvince string // DNS ECS 省份预设。
	DNSISP      string // DNS ECS 运营商预设。
	DNSECS      string // 自定义 ECS IP/CIDR，优先于省份和运营商。
	DNS         string // 可选上游覆盖，清除订阅 DNS 策略。
}

// Output 一次测速任务的结果摘要。
type Output struct {
	Files     []string      // 生成的文件（含路径）
	Total     int           // 节点总数
	Succeeded int           // 成功节点数
	Elapsed   time.Duration // 测试耗时
}

// Run 执行一次完整测速流程，日志通过 logf 输出（logf 可为 nil）。
func Run(ctx context.Context, o Options, logf func(format string, args ...any)) (*Output, error) {
	runMu.Lock()
	defer runMu.Unlock()
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if o.Source == "" {
		return nil, fmt.Errorf("必须提供订阅 URL 或本地文件路径")
	}
	if o.Single {
		o.Threads = 1
	}
	upstream, err := nodepool.ParseDNS(o.DNS)
	if err != nil {
		return nil, err
	}
	ecs, err := nodepool.ResolveECS(o.DNSProvince, o.DNSISP, o.DNSECS)
	if err != nil {
		return nil, err
	}
	if err := subscription.SetProxy(o.Proxy); err != nil {
		return nil, err
	}

	testSet := parseTests(o.Tests)

	// 1. 加载订阅
	doc, err := subscription.LoadDocument(o.Source)
	if err != nil {
		return nil, fmt.Errorf("加载订阅失败: %w", err)
	}
	nodes, subName := doc.Nodes, doc.Name
	if ecs != "" && doc.Config == nil && upstream == nil {
		return nil, fmt.Errorf("DNS ECS 需要包含 DNS 配置的 Clash 订阅，或通过 -dns 指定上游")
	}
	newDialer := nodepool.NewDialer
	keepRules := hasTest(testSet, "rules") && doc.Config != nil
	if hasTest(testSet, "rules") && doc.Config == nil {
		logf("订阅不是 Clash 配置，没有分流规则，跳过分流规则检测")
	}
	var session *nodepool.ConfigSession
	if doc.Config != nil || upstream != nil {
		session, err = nodepool.OpenConfig(doc.Config, doc.BaseDir, nodes, ecs, upstream, keepRules)
		if err != nil && keepRules {
			logf("加载订阅分流规则失败，跳过分流规则检测：%v", err)
			keepRules = false
			session, err = nodepool.OpenConfig(doc.Config, doc.BaseDir, nodes, ecs, upstream, false)
		}
		if err != nil {
			return nil, err
		}
		defer session.Close()
		nodes, newDialer = session.Nodes, session.NewDialer
		if keepRules && !session.HasRules() {
			logf("订阅没有分流规则，跳过分流规则检测")
			keepRules = false
		}
		for _, w := range session.RuleWarnings {
			logf("%s", w)
		}
		if keepRules {
			logf("已加载节点、hosts 和分流规则；节点测试直连各节点，分流规则只用于分流规则检测；代理组按默认首选展开为实际节点；不覆盖入口 IP")
		} else {
			logf("已加载节点和 hosts；忽略分流规则，代理组按默认首选展开为实际节点；不覆盖入口 IP")
		}
		if upstream != nil {
			logf("DNS 上游已按参数覆盖；忽略订阅的 nameserver-policy、proxy-server-nameserver-policy 和 fallback")
		} else {
			logf("DNS 上游和解析策略沿用订阅设置")
		}
		if ecs != "" {
			logf("DNS ECS：%s（向订阅 DNS 上游提示位置，是否采用由上游决定）", ecs)
		}
	}
	if o.Name != "" {
		subName = o.Name
	}
	if o.Filter != "" {
		re, err := regexp.Compile(o.Filter)
		if err != nil {
			return nil, fmt.Errorf("编译过滤正则失败: %w", err)
		}
		var kept []model.Node
		for _, n := range nodes {
			if re.MatchString(n.Name) {
				kept = append(kept, n)
			}
		}
		nodes = kept
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("没有可用节点")
	}
	logf("共 %d 个节点，测试项：%s", len(nodes), strings.Join(testSet, ","))

	// 2. GeoIP 解析器（topo 需要，speed 图本地运营商标签也需要）
	resolver, err := geo.NewResolver(o.MMDB)
	if err != nil {
		return nil, fmt.Errorf("初始化 GeoIP 失败: %w", err)
	}
	defer resolver.Close()

	// 3. 并发测试
	results := make([]*model.NodeResult, len(nodes))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	start := time.Now()
	perNode := false
	for _, t := range []string{"speed", "media", "ai", "topo", "nat", "route"} {
		perNode = perNode || hasTest(testSet, t)
	}
	for i, node := range nodes {
		results[i] = &model.NodeResult{Node: node}
		if !perNode {
			continue
		}
		wg.Add(1)
		go func(i int, node model.Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			testNode(ctx, node, results[i], testSet, testOpts{
				threads:   o.Threads,
				duration:  o.Duration,
				speedURL:  o.SpeedURL,
				pingURL:   o.PingURL,
				pingCount: o.PingCount,
				resolver:  resolver,
				newDialer: newDialer,
			})
			logf("[%d/%d] %s 完成", i+1, len(nodes), node.Name)
		}(i, node)
	}
	wg.Wait()

	// 去程路由在节点测试之后集中追踪：入口 IP 此时已全部解析，NextTrace API 连接只在追踪期间保持，
	// 也避免与测速流量交错。
	traced := hasTest(testSet, "route")
	if traced {
		traceRoutes(ctx, results, logf)
	}

	var ruleChecks []model.RuleCheck
	if keepRules {
		logf("分流规则检测：按订阅规则为各平台选节点并检测解锁，对照 blackmatrix7 规则集核对分流一致性")
		ruleChecks = rulecheck.Run(ctx, session, rulelist.NewLoader(subscription.Get, ""))
	}
	elapsed := time.Since(start).Round(time.Second)

	// 4. 线路分析聚合
	var topo *model.Topology
	if hasTest(testSet, "topo") {
		topo = geo.BuildTopology(results)
	}

	// 5. 输出
	if err := os.MkdirAll(o.OutDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建输出目录失败: %w", err)
	}
	local := resolver.LookupLocalNetwork(ctx)
	stamp := time.Now().Format("20060102_150405")
	prefix := stamp
	if subName != "" {
		prefix = subName + "_" + stamp
	}
	meta := render.Meta{
		Version:   Version,
		Threads:   o.Threads,
		Total:     len(results),
		Succeeded: countOK(results),
		StartTime: start,
		Watermark: o.Watermark,
		FontPath:  o.FontPath,
		Single:    o.Single,
		LocalISP:  formatLocalISP(local),
		Bandwidth: maxBandwidth(results, o.Bandwidth),
		Theme:     render.RandomTheme(),
	}
	if o.Theme != "" {
		meta.Theme = render.ThemeByName(o.Theme)
	}

	out := &Output{
		Total:     len(results),
		Succeeded: countOK(results),
		Elapsed:   elapsed,
	}
	save := func(fn func(string) error, name, what string) error {
		path := filepath.Join(o.OutDir, name)
		if err := fn(path); err != nil {
			return fmt.Errorf("%s失败: %w", what, err)
		}
		out.Files = append(out.Files, path)
		return nil
	}

	if hasTest(testSet, "speed") {
		if err := save(func(p string) error { return render.SaveSpeedImage(results, meta, p) }, prefix+"_speed.png", "渲染测速图"); err != nil {
			return nil, err
		}
	}
	if hasTest(testSet, "media") {
		if err := save(func(p string) error { return render.SaveMediaImage(results, meta, p) }, prefix+"_media.png", "渲染流媒体图"); err != nil {
			return nil, err
		}
	}
	if hasTest(testSet, "ai") {
		if err := save(func(p string) error { return render.SaveAIImage(results, meta, p) }, prefix+"_ai.png", "渲染 AI 图"); err != nil {
			return nil, err
		}
	}
	if hasTest(testSet, "speed") && (hasTest(testSet, "media") || hasTest(testSet, "ai")) {
		if err := save(func(p string) error { return render.SaveFullImage(results, meta, p) }, prefix+"_full.png", "渲染综合图"); err != nil {
			return nil, err
		}
	}
	if topo != nil {
		if err := save(func(p string) error { return render.SaveTopologyImage(results, topo, meta, p) }, prefix+"_topology.png", "渲染线路分析图"); err != nil {
			return nil, err
		}
	}
	if traced {
		if err := save(func(p string) error { return render.SaveRouteImage(results, meta, p) }, prefix+"_route.png", "渲染去程路由图"); err != nil {
			return nil, err
		}
	}
	if ruleChecks != nil {
		if err := save(func(p string) error { return render.SaveRulesImage(ruleChecks, meta, p) }, prefix+"_rules.png", "渲染分流规则图"); err != nil {
			return nil, err
		}
	}
	if err := save(func(p string) error {
		return report.SaveJSON(results, topo, ruleChecks, meta.Version, start, elapsed, p)
	}, prefix+"_result.json", "写出 JSON"); err != nil {
		return nil, err
	}

	logf("完成：成功 %d/%d，耗时 %s，输出目录 %s", out.Succeeded, out.Total, elapsed, o.OutDir)
	return out, nil
}

type testOpts struct {
	threads   int
	duration  int
	speedURL  string
	pingURL   string
	pingCount int
	resolver  *geo.Resolver
	newDialer func(model.Node) (model.Dialer, error)
}

// traceRoutes 对每个不同的入口 IP 追踪一次去程路由，同入口节点共享结果。
func traceRoutes(ctx context.Context, results []*model.NodeResult, logf func(string, ...any)) {
	var targets []model.GeoInfo
	seen := map[string]bool{}
	for _, r := range results {
		if r.Inbound != nil && r.Inbound.IP != "" && !seen[r.Inbound.IP] {
			seen[r.Inbound.IP] = true
			targets = append(targets, *r.Inbound)
		}
	}
	if len(targets) == 0 {
		return
	}
	tracer := route.New(ctx, logf)
	defer tracer.Close()
	routes := make(map[string]*model.RouteResult, len(targets))
	for i, in := range targets {
		rt := tracer.Trace(ctx, in)
		routes[in.IP] = rt
		if rt.Err != "" && len(rt.Hops) == 0 {
			logf("去程路由 [%d/%d] %s：%s", i+1, len(targets), in.IP, rt.Err)
		} else {
			logf("去程路由 [%d/%d] %s：%s", i+1, len(targets), in.IP, rt.Label)
		}
	}
	for _, r := range results {
		if r.Inbound != nil {
			r.Route = routes[r.Inbound.IP]
		}
	}
}

// testNode 对单个节点执行选中的测试项，结果写入 r。
func testNode(ctx context.Context, node model.Node, r *model.NodeResult, testSet []string, o testOpts) {
	newDialer := o.newDialer
	if newDialer == nil {
		newDialer = nodepool.NewDialer
	}
	dialer, err := newDialer(node)
	if err != nil {
		r.Err = err.Error()
		return
	}

	needLatency := hasTest(testSet, "speed") || hasTest(testSet, "media")
	if needLatency {
		r.Latency = tester.Latency(ctx, dialer, o.pingURL, o.pingCount)
	}
	if hasTest(testSet, "speed") {
		r.Speed = tester.Speed(ctx, dialer, o.speedURL, o.threads, o.duration)
	}
	if hasTest(testSet, "nat") {
		r.NAT = tester.NAT(ctx, dialer)
	}
	if hasTest(testSet, "media") {
		r.Media = unlock.RunMedia(ctx, dialer)
	}
	if hasTest(testSet, "ai") {
		r.AI = unlock.RunAI(ctx, dialer)
	}
	if o.resolver != nil {
		in, out := o.resolver.ResolveNode(ctx, node, dialer)
		r.Inbound, r.Outbound = in, out
	}
}

func parseTests(s string) []string {
	if s == "all" {
		return []string{"speed", "media", "ai", "topo", "nat", "route", "rules"}
	}
	var out []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func hasTest(set []string, name string) bool {
	for _, t := range set {
		if t == name {
			return true
		}
	}
	return false
}

func countOK(rs []*model.NodeResult) int {
	n := 0
	for _, r := range rs {
		if r.OK() {
			n++
		}
	}
	return n
}

// formatLocalISP 把 GeoInfo 整理为 "城市运营商" 的展示字符串。
// 优先使用城市 + 地区，ISP 名称会简化为中文简称；信息不足时返回空。
func formatLocalISP(g model.GeoInfo) string {
	loc := g.City
	if loc == "" {
		loc = g.Region
	}
	if loc == "" {
		return ""
	}
	isp := g.ISP
	if isp == "" {
		isp = g.Org
	}
	isp = localizeISP(isp)
	if isp == "" {
		return loc
	}
	return loc + isp
}

// localizeISP 把常见中英运营商名统一简化为中文简称。
func localizeISP(isp string) string {
	if strings.Contains(isp, "电信") {
		return "电信"
	}
	if strings.Contains(isp, "联通") {
		return "联通"
	}
	if strings.Contains(isp, "移动") {
		return "移动"
	}
	if strings.Contains(isp, "广电") {
		return "广电"
	}
	lower := strings.ToLower(isp)
	switch {
	case strings.Contains(lower, "telecom") || strings.Contains(lower, "chinanet"):
		return "电信"
	case strings.Contains(lower, "unicom"):
		return "联通"
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "cmcc"):
		return "移动"
	case strings.Contains(lower, "crtc") || strings.Contains(lower, "broadcasting"):
		return "广电"
	}
	return isp
}

// maxBandwidth 取所有节点测速峰值的最大值，统一格式化为 Mbps。
// 手动指定 override 时优先使用 override；没有有效速度时返回空字符串。
func maxBandwidth(results []*model.NodeResult, override string) string {
	if override != "" {
		return override
	}
	var maxBPS float64
	for _, r := range results {
		if r != nil && r.Speed != nil && r.Speed.Max > maxBPS {
			maxBPS = r.Speed.Max
		}
	}
	if maxBPS <= 0 {
		return ""
	}
	mbps := maxBPS * 8 / 1e6
	if mbps < 1 {
		return "<1Mbps"
	}
	return fmt.Sprintf("%.0fMbps", mbps)
}
