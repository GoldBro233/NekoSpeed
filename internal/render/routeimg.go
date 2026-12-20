package render

import (
	"fmt"
	"image/color"
	"strings"

	"nekospeed/internal/model"
)

// SaveRouteImage 渲染去程路由图（*_route.png）：每个入口一行（同入口节点共享一次追踪）。
// 不展示入口 IP，只展示归属与线路，便于公开分享。
func SaveRouteImage(results []*model.NodeResult, meta Meta, path string) error {
	t := &Table{Cols: []Col{
		{Header: "入口"},
		{Header: "入口归属"},
		{Header: "去程线路"},
		{Header: "出境后网络"},
		{Header: "途经 AS"},
		{Header: "跳数"},
		{Header: "末跳延迟"},
		{Header: "节点", Kind: kindName},
	}}
	type entry struct {
		in    *model.GeoInfo
		route *model.RouteResult
		names []string
	}
	var entries []*entry
	byIP := map[string]*entry{}
	for _, r := range results {
		if r.Route == nil || r.Inbound == nil {
			continue
		}
		e, ok := byIP[r.Route.Target]
		if !ok {
			e = &entry{in: r.Inbound, route: r.Route}
			byIP[r.Route.Target] = e
			entries = append(entries, e)
		}
		e.names = append(e.names, r.Node.Name)
	}
	failed := 0
	for i, e := range entries {
		rt := e.route
		label := Cell{Text: rt.Label, BG: routeColor(rt, meta.Theme), Align: AlignCenter}
		hops, last := "-", "-"
		if rt.Err != "" && len(rt.Hops) == 0 {
			failed++
			label = Cell{Text: "追踪失败", BG: meta.Theme.FailBG, Align: AlignCenter}
		} else {
			hops = fmt.Sprintf("%d", len(rt.Hops))
			if !rt.Reached {
				hops += "+"
			}
			if h := lastResponder(rt.Hops); h != nil {
				last = fmt.Sprintf("%.0fms", h.RTT)
			}
		}
		names := e.names[0]
		if len(e.names) > 1 {
			names += fmt.Sprintf(" 等 %d 个", len(e.names))
		}
		t.Rows = append(t.Rows, []Cell{
			{Text: fmt.Sprintf("%d", i+1), FG: meta.Theme.IndexFG, Align: AlignCenter},
			{Text: dash(joinSpace(e.in.Country, e.in.Org)), Align: AlignCenter},
			label,
			{Text: dash(rt.Exit), Align: AlignCenter},
			{Text: dash(strings.Join(rt.ASPath, " → ")), Align: AlignCenter},
			{Text: hops, Align: AlignCenter},
			{Text: last, Align: AlignCenter},
			{Text: names, Align: AlignLeft},
		})
	}
	footer := fmt.Sprintf("入口=%d, 追踪失败=%d；本机直连入口 IP 做 ICMP traceroute（NextTrace），跳数带 + 表示目标未回应", len(entries), failed)
	img, err := renderTables(meta, LocalISPTitle("NekoSpeed | route - ", "去程路由", meta.LocalISP, meta.Bandwidth, meta.Single), footer, []*Table{t})
	if err != nil {
		return err
	}
	return savePNG(img, path)
}

// routeColor 精品线路（CN2 GIA、9929、CMIN2）用解锁色，次优（CN2 GT、CUG、CMI）用待解锁色，
// 普通骨干与国内中转不着色。
func routeColor(rt *model.RouteResult, theme Theme) color.Color {
	switch {
	case strings.Contains(rt.Label, "CN2 GIA"), strings.Contains(rt.Label, "9929"), strings.Contains(rt.Label, "CMIN2"):
		return theme.statusColor(model.StatusUnlock)
	case strings.Contains(rt.Label, "CN2 GT"), strings.Contains(rt.Label, "CUG"), strings.Contains(rt.Label, "CMI"):
		return theme.statusColor(model.StatusPending)
	}
	return nil
}

func lastResponder(hops []model.RouteHop) *model.RouteHop {
	for i := len(hops) - 1; i >= 0; i-- {
		if hops[i].IP != "" {
			return &hops[i]
		}
	}
	return nil
}

func joinSpace(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
