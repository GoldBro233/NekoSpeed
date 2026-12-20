package render

import (
	"fmt"
	"strings"

	"nekospeed/internal/model"
)

// SaveRulesImage 渲染分流规则检测图（*_rules.png）：每个平台一行，
// 展示检测请求按订阅规则走到哪个节点、该路径下的解锁结果，
// 以及 blackmatrix7 规则集中同一服务的域名有多少与检测域名同出口。
func SaveRulesImage(checks []model.RuleCheck, meta Meta, path string) error {
	t := &Table{Cols: []Col{
		{Header: "平台"},
		{Header: "命中规则"},
		{Header: "策略组"},
		{Header: "实际节点", Kind: kindName},
		{Header: "按分流解锁"},
		{Header: "同出口域名"},
		{Header: "备注", Kind: kindName},
	}}
	split := 0
	for _, c := range checks {
		var probe model.RuleRoute
		if len(c.Probes) > 0 {
			probe = c.Probes[0]
		}
		same := Cell{Text: "-", Align: AlignCenter}
		if c.Domains > 0 {
			st := model.StatusUnlock
			switch {
			case c.Same == c.Domains:
			case c.Same*5 >= c.Domains*4:
				st = model.StatusPending
			default:
				st = model.StatusFailed
			}
			same = Cell{Text: fmt.Sprintf("%d/%d", c.Same, c.Domains), BG: meta.Theme.statusColor(st), Align: AlignCenter}
		}
		note := ruleNote(c)
		if note != "" {
			split++
		}
		t.Rows = append(t.Rows, []Cell{
			{Text: c.Platform, Align: AlignCenter},
			{Text: dash(probe.Rule), Align: AlignCenter},
			{Text: dash(probe.Policy), Align: AlignCenter},
			{Text: dash(probe.Node), Align: AlignLeft},
			{Text: c.Unlock.Label(), BG: meta.Theme.statusColor(c.Unlock.Status), Align: AlignCenter},
			same,
			{Text: dash(note), Align: AlignLeft},
		})
	}
	footer := fmt.Sprintf("平台=%d, 有备注=%d；代理组按默认首选展开；同出口域名对照 blackmatrix7/ios_rule_script 规则集（不含被订阅 REJECT 的域名），完整列表见 JSON", len(checks), split)
	img, err := renderTables(meta, LocalISPTitle("NekoSpeed | rules - ", "分流规则检测", meta.LocalISP, meta.Bandwidth, meta.Single), footer, []*Table{t})
	if err != nil {
		return err
	}
	return savePNG(img, path)
}

// ruleNote 汇总需要注意的情况：检测请求的多个域名被分到不同节点、
// 检测域名不在参考规则集内、规则集下载失败。
func ruleNote(c model.RuleCheck) string {
	var notes []string
	for _, p := range c.Probes[min(1, len(c.Probes)):] {
		if p.Node != c.Probes[0].Node {
			notes = append(notes, p.Host+"→"+p.Node)
		}
	}
	if len(c.Uncovered) > 0 {
		notes = append(notes, "不在规则集："+strings.Join(c.Uncovered, ","))
	}
	if c.Err != "" {
		notes = append(notes, "规则集下载失败")
	}
	return strings.Join(notes, "；")
}
