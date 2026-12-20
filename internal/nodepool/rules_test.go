package nodepool

import (
	"context"
	"strings"
	"testing"

	"nekospeed/internal/model"
)

const rulesConfig = `
proxies:
  - {name: hk1, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}
  - {name: hk2, type: ss, server: 127.0.0.1, port: 2, cipher: aes-128-gcm, password: x}
  - {name: jp1, type: ss, server: 127.0.0.1, port: 3, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: HK, type: select, proxies: [hk1, hk2]}
  - {name: Media, type: select, proxies: [HK, jp1]}
  - {name: Proxy, type: url-test, proxies: [jp1, hk1], url: "http://www.gstatic.com/generate_204", interval: 300}
rules:
  - DOMAIN-SUFFIX,netflix.com,Media
  - DOMAIN,pass.example.com,PASS
  - DOMAIN-SUFFIX,example.com,HK
  - DOMAIN-KEYWORD,adserver,REJECT
  - AND,((NETWORK,UDP),(DOMAIN-SUFFIX,udp-only.org)),hk2
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - MATCH,Proxy
`

func TestRouteFollowsSubscriptionRules(t *testing.T) {
	s, err := OpenConfig([]byte(rulesConfig), "", nil, "", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.HasRules() {
		t.Fatal("rules not kept")
	}
	ctx := context.Background()
	tests := []struct {
		host                  string
		wantPolicy, wantNode  string
		wantRuleHasPrefixOrEq string
	}{
		{"www.netflix.com", "Media", "hk1", "DomainSuffix,netflix.com"}, // 嵌套组展开到默认首选
		{"pass.example.com", "HK", "hk1", "DomainSuffix,example.com"},   // PASS 继续向下匹配
		{"x.adserver.net", "REJECT", "REJECT", "DomainKeyword,adserver"},
		{"a.udp-only.org", "Proxy", "jp1", "Match"}, // 路由按 TCP 连接匹配
		{"10.1.2.3", "DIRECT", "DIRECT", "IPCIDR,10.0.0.0/8"},
		{"other.org", "Proxy", "jp1", "Match"}, // url-test 取第一个可选项
	}
	for _, tc := range tests {
		got := s.Route(ctx, tc.host)
		if got.Policy != tc.wantPolicy || got.Node != tc.wantNode || got.Rule != tc.wantRuleHasPrefixOrEq {
			t.Errorf("Route(%q) = %+v, want policy=%s node=%s rule=%s", tc.host, got, tc.wantPolicy, tc.wantNode, tc.wantRuleHasPrefixOrEq)
		}
	}
	if _, err := s.RuleDialer().DialContext(ctx, "tcp", "x.adserver.net:443"); err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("dial through REJECT rule: err = %v", err)
	}
}

func TestOpenConfigWithoutRules(t *testing.T) {
	s, err := OpenConfig([]byte(rulesConfig), "", nil, "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.HasRules() {
		t.Fatal("rules loaded although keepRules=false")
	}
	if got := s.Route(context.Background(), "www.netflix.com"); got != (model.RuleRoute{Host: "www.netflix.com", Rule: "未命中", Policy: "DIRECT", Node: "DIRECT"}) {
		t.Fatalf("Route without rules = %+v", got)
	}
}
