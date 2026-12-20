package route

import (
	"slices"
	"testing"

	"nekospeed/internal/model"
)

func hop(ip, asn, country, location, owner string) model.RouteHop {
	return model.RouteHop{IP: ip, ASN: asn, Country: country, Location: location, Owner: owner}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name      string
		hops      []model.RouteHop
		reached   bool
		mainland  bool
		wantLabel string
		wantExit  string
		wantPath  []string
	}{
		{
			// 苏州电信 → 202.97 上海 → 202.97 香港 → PCCW → HKT（实测）
			name: "电信 163 到香港",
			hops: []model.RouteHop{
				hop("100.72.211.1", "", "", "", ""),
				hop("222.92.174.161", "AS4134", "中国", "中国 江苏 苏州市", "电信"),
				hop("202.97.24.146", "AS4134", "中国", "中国 上海", "电信"),
				hop("202.97.58.114", "AS4134", "中国", "中国 香港", "电信"),
				hop("63.218.211.18", "AS3491", "中国", "中国 香港", "pccwglobal.com"),
				hop("220.246.89.166", "AS4760", "中国", "中国 香港", "netvigator.com"),
			},
			reached:   true,
			wantLabel: "电信 163",
			wantExit:  "AS3491 pccwglobal.com",
			wantPath:  []string{"AS4134", "AS3491", "AS4760"},
		},
		{
			name: "CN2 GIA 只走 59.43",
			hops: []model.RouteHop{
				hop("61.152.1.1", "AS4812", "中国", "中国 上海", "电信"),
				hop("59.43.130.1", "AS4809", "中国", "中国 上海", "电信 CN2"),
				hop("59.43.186.1", "AS4809", "美国", "美国 加利福尼亚州 洛杉矶", "电信 CN2"),
				hop("38.1.1.1", "AS174", "美国", "美国 加利福尼亚州 洛杉矶", "cogentco.com"),
			},
			wantLabel: "电信 CN2 GIA",
			wantExit:  "AS174 cogentco.com",
			wantPath:  []string{"AS4812", "AS4809", "AS174"},
		},
		{
			name: "经 202.97 再进 59.43 为 CN2 GT",
			hops: []model.RouteHop{
				hop("202.97.12.1", "AS4134", "中国", "中国 广东 广州", "电信"),
				hop("59.43.80.1", "AS4809", "中国", "中国 广东 广州", "电信 CN2"),
			},
			wantLabel: "电信 CN2 GT",
			wantPath:  []string{"AS4134", "AS4809"},
		},
		{
			// 南京移动 → CMNET → CMI 东京 → Softbank（实测）
			name: "移动 CMI 到日本",
			hops: []model.RouteHop{
				hop("221.183.89.70", "AS9808", "中国", "中国 上海", "移动"),
				hop("223.120.3.145", "AS58453", "日本", "日本 东京都 东京", "cmi.chinamobile.com"),
				hop("221.111.202.237", "AS17676", "日本", "日本 东京都 东京", "softbank.jp"),
			},
			wantLabel: "移动 CMI",
			wantExit:  "AS17676 softbank.jp",
			wantPath:  []string{"AS9808", "AS58453", "AS17676"},
		},
		{
			name: "CMIN2 优先于 CMI",
			hops: []model.RouteHop{
				hop("221.183.1.1", "AS9808", "中国", "中国 广东", "移动"),
				hop("223.119.1.1", "AS58807", "中国", "中国 香港", "移动 CMIN2"),
			},
			wantLabel: "移动 CMIN2",
			wantPath:  []string{"AS9808", "AS58807"},
		},
		{
			name: "联通 9929 优先于 169",
			hops: []model.RouteHop{
				hop("219.158.1.1", "AS4837", "中国", "中国 北京", "联通"),
				hop("218.105.1.1", "AS9929", "中国", "中国 北京", "联通"),
			},
			wantLabel: "联通 9929",
			wantPath:  []string{"AS4837", "AS9929"},
		},
		{
			// 对端设备没有 ASN 时以归属方为出境后网络
			name: "对端无 ASN",
			hops: []model.RouteHop{
				hop("202.97.33.42", "AS4134", "中国", "中国 台湾 台北", "电信"),
				hop("220.128.30.53", "", "中国", "中国 台湾省 台北市", "中华电信"),
			},
			wantLabel: "电信 163",
			wantExit:  "中华电信",
			wantPath:  []string{"AS4134"},
		},
		{
			name: "大陆入口为国内中转",
			hops: []model.RouteHop{
				hop("202.97.1.1", "AS4134", "中国", "中国 上海", "电信"),
				hop("120.1.1.1", "AS56041", "中国", "中国 广东省 广州市", "移动"),
			},
			reached:   true,
			mainland:  true,
			wantLabel: "国内中转（广东省 广州市 移动）",
			wantPath:  []string{"AS4134", "AS56041"},
		},
		{
			// 苏州电信 IPv6：省网 240e:1a → 骨干 240e:0:a → CN2 2400:9380 → NTT（实测）
			name: "IPv6 163 骨干接 CN2 为 CN2 GT",
			hops: []model.RouteHop{
				hop("240e:1a:50:f23f::2", "AS140292", "中国", "中国 江苏省 苏州市", "电信"),
				hop("240e::1:21:61:6b42", "AS4134", "中国", "中国 上海市", "电信"),
				hop("2400:9380:8141::23", "", "中国", "中国 香港", "电信"),
				hop("2001:218:0:2000::9e", "AS2914", "日本", "日本 东京都 东京", "gin.ntt.net"),
			},
			wantLabel: "电信 CN2 GT",
			wantExit:  "AS2914 gin.ntt.net",
			wantPath:  []string{"AS140292", "AS4134", "AS4809", "AS2914"},
		},
		{
			name:      "全部无响应",
			hops:      []model.RouteHop{{}, {}},
			wantLabel: "未识别",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &model.RouteResult{Hops: tc.hops, Reached: tc.reached}
			Classify(r, tc.mainland)
			if r.Label != tc.wantLabel || r.Exit != tc.wantExit || !slices.Equal(r.ASPath, tc.wantPath) {
				t.Fatalf("got label=%q exit=%q path=%v, want %q %q %v", r.Label, r.Exit, r.ASPath, tc.wantLabel, tc.wantExit, tc.wantPath)
			}
		})
	}
}

func TestNormalizeASN(t *testing.T) {
	for in, want := range map[string]string{"4134": "AS4134", "as4809": "AS4809", " AS58453 ": "AS58453", "*": "", "": ""} {
		if got := normalizeASN(in); got != want {
			t.Errorf("normalizeASN(%q) = %q, want %q", in, got, want)
		}
	}
}
