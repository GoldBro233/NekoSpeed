package nodepool

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"nekospeed/internal/model"
)

// HasRules 报告会话是否加载了订阅的分流规则。
func (s *ConfigSession) HasRules() bool { return len(s.rules) > 0 }

// Route 按订阅分流规则为 host 的 TCP/443 连接选出口，语义与 Mihomo tunnel 的规则匹配一致：
// 规则按顺序匹配，需要 IP 的规则才用订阅 DNS 解析，PASS 继续向下匹配，全不命中走 DIRECT。
// 代理组按默认首选展开为实际节点（url-test/fallback 等也取第一个可选项）。
func (s *ConfigSession) Route(ctx context.Context, host string) model.RuleRoute {
	md := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: host, DstPort: 443, DNSMode: C.DNSNormal}
	if ip, err := netip.ParseAddr(host); err == nil {
		md.Host, md.DstIP = "", ip.Unmap()
	}
	resolved := false
	helper := C.RuleMatchHelper{
		ResolveIP: func() {
			if resolved || md.DstIP.IsValid() {
				return
			}
			resolved = true
			if ip, err := resolver.ResolveIP(ctx, host); err == nil {
				md.DstIP = ip
			}
		},
		FindProcess: func() {},
		CheckPassRule: func(name string) bool {
			p, ok := s.proxies[name]
			return ok && p.Type() == C.Pass
		},
	}
	for _, rule := range s.rules {
		matched, policy := rule.Match(md, helper)
		if !matched {
			continue
		}
		p, ok := s.proxies[policy]
		if !ok || p.Type() == C.Pass {
			continue
		}
		return model.RuleRoute{Host: host, Rule: ruleText(rule), Policy: policy, Node: p.Name()}
	}
	return model.RuleRoute{Host: host, Rule: "未命中", Policy: "DIRECT", Node: "DIRECT"}
}

func ruleText(r C.Rule) string {
	if r.Payload() == "" {
		return r.RuleType().String()
	}
	return r.RuleType().String() + "," + r.Payload()
}

// RuleDialer 返回按订阅分流规则逐连接选节点的拨号器，模拟“按订阅配置正常使用”时的出口。
func (s *ConfigSession) RuleDialer() model.Dialer {
	return model.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		route := s.Route(ctx, host)
		p := s.proxies[route.Policy]
		if p == nil {
			return nil, fmt.Errorf("规则出口 %q 不存在", route.Policy)
		}
		if p.Type() == C.Reject || p.Type() == C.RejectDrop {
			return nil, fmt.Errorf("被分流规则 %s 拒绝", route.Rule)
		}
		return (&proxyDialer{proxy: p}).DialContext(ctx, network, addr)
	})
}
