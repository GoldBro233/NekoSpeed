package rulecheck

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"nekospeed/internal/model"
	"nekospeed/internal/rulelist"
	"nekospeed/internal/unlock"
)

// fakeRouter 按域名后缀分配出口；拨号一律失败，解锁结果应为请求失败。
type fakeRouter map[string]string

func (f fakeRouter) Route(_ context.Context, host string) model.RuleRoute {
	for suffix, node := range f {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return model.RuleRoute{Host: host, Rule: "DomainSuffix," + suffix, Policy: "G-" + node, Node: node}
		}
	}
	return model.RuleRoute{Host: host, Rule: "Match", Policy: "Proxy", Node: "default"}
}

func (fakeRouter) RuleDialer() model.Dialer {
	return model.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("offline")
	})
}

const netflixList = `payload:
  - DOMAIN-SUFFIX,netflix.com
  - DOMAIN-SUFFIX,nflxvideo.net
  - DOMAIN-SUFFIX,fast.com
  - DOMAIN,ichnaea.netflix.com
  - DOMAIN-SUFFIX,nflxext-tracker.net
`

func TestRunReportsDivergedDomainsAndUncoveredProbes(t *testing.T) {
	fetch := func(_ context.Context, url string) ([]byte, error) {
		if strings.HasSuffix(url, "/Netflix.yaml") {
			return []byte(netflixList), nil
		}
		return nil, errors.New("not found")
	}
	loader := rulelist.NewLoader(fetch, t.TempDir())
	r := fakeRouter{"netflix.com": "hk1", "nflxvideo.net": "hk1", "fast.com": "us1", "nflxext-tracker.net": "REJECT"}

	checks := Run(context.Background(), r, loader)
	if len(checks) != len(unlock.Platforms()) {
		t.Fatalf("got %d checks, want one per platform", len(checks))
	}
	var nf, yt *model.RuleCheck
	for i := range checks {
		switch checks[i].Platform {
		case "netflix":
			nf = &checks[i]
		case "youtube":
			yt = &checks[i]
		}
	}
	if nf == nil || yt == nil {
		t.Fatal("missing netflix/youtube")
	}
	// 检测请求的 www.netflix.com 已核对，规则集里的 netflix.com 后缀本身仍作为一个域名参与统计；
	// 被拒绝的统计域名不计入一致性。
	if nf.Probes[0].Node != "hk1" || nf.Domains != 4 || nf.Same != 3 || nf.Rejected != 1 {
		t.Fatalf("netflix: probe=%+v domains=%d same=%d rejected=%d", nf.Probes[0], nf.Domains, nf.Same, nf.Rejected)
	}
	if len(nf.Diverged) != 1 || nf.Diverged[0].Host != "fast.com" || nf.Diverged[0].Node != "us1" {
		t.Fatalf("netflix diverged = %+v", nf.Diverged)
	}
	if len(nf.Uncovered) != 0 || nf.Err != "" {
		t.Fatalf("netflix uncovered=%v err=%q", nf.Uncovered, nf.Err)
	}
	if nf.Unlock.Status != model.StatusReqFailed {
		t.Fatalf("netflix unlock = %+v, want reqfailed through failing rule dialer", nf.Unlock)
	}
	// YouTube 规则集下载失败：不统计域名，报告错误，但检测域名的出口仍给出。
	if yt.Err == "" || yt.Domains != 0 || len(yt.Probes) == 0 || yt.Probes[0].Node != "default" {
		t.Fatalf("youtube = %+v", yt)
	}
	if !slices.Equal(yt.Lists, []string{"YouTube"}) {
		t.Fatalf("youtube lists = %v", yt.Lists)
	}
}

func TestEveryPlatformHasProbeHosts(t *testing.T) {
	for _, p := range unlock.Platforms() {
		if len(unlock.ProbeHosts(p.Name)) == 0 {
			t.Errorf("platform %s has no probe hosts registered", p.Name)
		}
	}
}
