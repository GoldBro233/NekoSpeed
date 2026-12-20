package route

import (
	"net/netip"
	"runtime"
	"strings"

	"nekospeed/internal/model"
)

// osType 对应 NextTrace trace.Config.OSType：1=darwin，2=windows，3=其他。
var osType = func() int {
	switch runtime.GOOS {
	case "darwin":
		return 1
	case "windows":
		return 2
	}
	return 3
}()

// 骨干网识别：优先看 NextTrace 给出的 ASN，查不到归属时按各骨干的固定 IP 段兜底。
const (
	asChinaNet   = "AS4134"  // 电信 163 骨干
	asCN2        = "AS4809"  // 电信 CN2
	asUnicom169  = "AS4837"  // 联通 169 骨干
	asUnicom9929 = "AS9929"  // 联通 A 网（CUII，精品网）
	asUnicomCUG  = "AS10099" // 联通国际 CUG
	asCMNET      = "AS9808"  // 移动 CMNET
	asCMI        = "AS58453" // 移动国际 CMI
	asCMIN2      = "AS58807" // 移动 CMIN2 精品网
	asCERNET     = "AS4538"  // 教育网
)

// 各骨干的典型 IP 段：202.97 为 163 骨干，59.43 为 CN2，219.158 为 169 骨干，
// 218.105/210.51 为 9929，221.183/221.176 为 CMNET 骨干，223.118–223.121 为 CMI。
// IPv6：240e::/32 为电信 163 骨干（省网在 240e:1xx 等段），2400:9380::/32 为 CN2。
var prefixAS = []struct {
	prefix netip.Prefix
	asn    string
}{
	{netip.MustParsePrefix("202.97.0.0/16"), asChinaNet},
	{netip.MustParsePrefix("59.43.0.0/16"), asCN2},
	{netip.MustParsePrefix("219.158.0.0/16"), asUnicom169},
	{netip.MustParsePrefix("218.105.0.0/16"), asUnicom9929},
	{netip.MustParsePrefix("210.51.0.0/16"), asUnicom9929},
	{netip.MustParsePrefix("221.183.0.0/16"), asCMNET},
	{netip.MustParsePrefix("221.176.0.0/16"), asCMNET},
	{netip.MustParsePrefix("223.118.0.0/15"), asCMI},
	{netip.MustParsePrefix("223.120.0.0/15"), asCMI},
	{netip.MustParsePrefix("240e::/32"), asChinaNet},
	{netip.MustParsePrefix("2400:9380::/32"), asCN2},
}

// backboneAS 报告一跳在识别用途上属于哪个骨干。独立 AS 的骨干（CN2、9929、CMI 等）以 ASN 为准；
// 163、169 与省网同属 AS4134/AS4837，只能靠 202.97、219.158 骨干段区分。
// NextTrace 没给出 ASN 时按 IP 段兜底。
func backboneAS(h model.RouteHop) string {
	switch h.ASN {
	case asCN2, asUnicom9929, asUnicomCUG, asCMNET, asCMI, asCMIN2, asCERNET:
		return h.ASN
	}
	ip, err := netip.ParseAddr(h.IP)
	if err != nil {
		return ""
	}
	for _, p := range prefixAS {
		if p.prefix.Contains(ip) && (h.ASN == "" || h.ASN == p.asn) {
			return p.asn
		}
	}
	return ""
}

// Classify 根据逐跳信息填写 Label（去程线路）、Exit（出境后首个境外网络）与 ASPath。
// mainland 表示入口 IP 归属中国大陆（GeoIP 结果），此时节点为国内中转，去程只到国内入口。
func Classify(r *model.RouteResult, mainland bool) {
	r.ASPath = asPath(r.Hops)
	seen := map[string]bool{}
	for _, h := range r.Hops {
		if as := backboneAS(h); as != "" {
			seen[as] = true
		}
	}
	if mainland {
		r.Label = "国内中转"
		if dst := lastHop(r.Hops); dst != nil && r.Reached {
			if loc := joinNonEmpty(strings.TrimPrefix(dst.Location, "中国"), dst.Owner); loc != "" {
				r.Label += "（" + loc + "）"
			}
		}
		return
	}
	r.Label = backboneLabel(seen)
	if exit := firstAbroad(r.Hops); exit != nil {
		r.Exit = joinNonEmpty(exit.ASN, exit.Owner)
	}
}

// backboneLabel 按经过的骨干给出线路名。CN2 同时经过 163 骨干即为 CN2 GT。
func backboneLabel(seen map[string]bool) string {
	switch {
	case seen[asCN2] && seen[asChinaNet]:
		return "电信 CN2 GT"
	case seen[asCN2]:
		return "电信 CN2 GIA"
	case seen[asChinaNet]:
		return "电信 163"
	case seen[asUnicom9929]:
		return "联通 9929"
	case seen[asUnicomCUG]:
		return "联通 CUG(10099)"
	case seen[asUnicom169]:
		return "联通 169"
	case seen[asCMIN2]:
		return "移动 CMIN2"
	case seen[asCMI]:
		return "移动 CMI"
	case seen[asCMNET]:
		return "移动 CMNET"
	case seen[asCERNET]:
		return "教育网"
	}
	return "未识别"
}

// isMainland 判断一跳是否位于中国大陆（NextTrace 中文归属以“中国”开头，港澳台单列）。
func isMainland(h model.RouteHop) bool {
	if h.Country != "中国" && h.Country != "China" && h.Country != "CN" {
		return false
	}
	for _, s := range []string{"香港", "澳门", "台湾", "Hong Kong", "Macao", "Macau", "Taiwan"} {
		if strings.Contains(h.Location, s) {
			return false
		}
	}
	return true
}

// mainlandCarriers 三大运营商的骨干/国际/省网 AS。电信、移动的境外 PoP（如 202.97 香港、
// 223.120 东京）仍属这些 AS，不算出境后的网络。
var mainlandCarriers = map[string]bool{
	asChinaNet: true, asCN2: true, "AS4812": true, "AS23764": true, // 电信：163、CN2、上海电信、CTG
	asUnicom169: true, asUnicom9929: true, asUnicomCUG: true, "AS17621": true, "AS17622": true, "AS17623": true, "AS17816": true,
	asCMNET: true, asCMI: true, asCMIN2: true, "AS56040": true, "AS56041": true, "AS56042": true, "AS56044": true,
	"AS56046": true, "AS56047": true, "AS56048": true, "AS24400": true, "AS24444": true, "AS24445": true,
	asCERNET: true,
}

// firstAbroad 返回离开三大运营商网络后的第一个大陆以外的跳（对端网络）。
// 部分对端设备没有 ASN，此时以归属方为准。
func firstAbroad(hops []model.RouteHop) *model.RouteHop {
	for i := range hops {
		h := &hops[i]
		if h.IP == "" || h.Country == "" || isMainland(*h) || isPrivate(*h) || mainlandCarriers[backboneOrASN(*h)] {
			continue
		}
		if h.ASN != "" || h.Owner != "" {
			return h
		}
	}
	return nil
}

func backboneOrASN(h model.RouteHop) string {
	if as := backboneAS(h); as != "" {
		return as
	}
	return h.ASN
}

func lastHop(hops []model.RouteHop) *model.RouteHop {
	for i := len(hops) - 1; i >= 0; i-- {
		if hops[i].IP != "" {
			return &hops[i]
		}
	}
	return nil
}

// isPrivate 识别局域网、运营商 CGNAT 与链路本地地址的跳。
func isPrivate(h model.RouteHop) bool {
	ip, err := netip.ParseAddr(h.IP)
	if err != nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() || cgnat.Contains(ip)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// asPath 合并相邻重复的 ASN，得到经过的自治系统序列。
func asPath(hops []model.RouteHop) []string {
	var path []string
	for _, h := range hops {
		as := h.ASN
		if as == "" {
			as = backboneAS(h)
		}
		if as == "" || (len(path) > 0 && path[len(path)-1] == as) {
			continue
		}
		path = append(path, as)
	}
	return path
}

// normalizeASN 统一为 "AS4134" 形式；空值或 "*" 返回空。
func normalizeASN(s string) string {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "AS"))
	if s == "" || s == "*" {
		return ""
	}
	return "AS" + s
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" && (len(out) == 0 || out[len(out)-1] != p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// firstNonEmpty 返回首个非空值，并把连续空白压成一个空格。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if f := strings.Fields(v); len(f) > 0 {
			return strings.Join(f, " ")
		}
	}
	return ""
}
