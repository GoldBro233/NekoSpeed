// Package rulecheck 按订阅自带的分流规则检测各平台：检测请求实际会走哪个节点、
// 按规则使用时能否解锁，以及 blackmatrix7 规则集里同一服务的其他域名是否被分到同一出口。
package rulecheck

import (
	"context"
	"strings"
	"sync"

	"nekospeed/internal/model"
	"nekospeed/internal/rulelist"
	"nekospeed/internal/unlock"
)

// Router 按分流规则选出口（由 nodepool.ConfigSession 实现）。
type Router interface {
	Route(ctx context.Context, host string) model.RuleRoute
	RuleDialer() model.Dialer
}

// checkConcurrency 同时进行的解锁检测数。规则常把多个平台分到同一个节点，
// 一次性并发全部检测会让部分家宽节点重置连接，检测结果变成请求失败。
const checkConcurrency = 4

// Run 对全部平台检测，结果按图上列顺序返回。域名路由核对全并发，解锁检测限流。
func Run(ctx context.Context, r Router, loader *rulelist.Loader) []model.RuleCheck {
	platforms := unlock.Platforms()
	out := make([]model.RuleCheck, len(platforms))
	dialer := r.RuleDialer()
	sem := make(chan struct{}, checkConcurrency)
	var wg sync.WaitGroup
	for i, p := range platforms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = routes(ctx, r, loader, p)
			sem <- struct{}{}
			out[i].Unlock = p.Check(ctx, dialer)
			<-sem
		}()
	}
	wg.Wait()
	return out
}

// routes 核对平台检测域名与规则集域名的出口（不含解锁检测）。
func routes(ctx context.Context, r Router, loader *rulelist.Loader, p unlock.Platform) model.RuleCheck {
	rc := model.RuleCheck{Platform: p.Name, Kind: p.Kind, Lists: rulelist.PlatformLists[p.Name]}
	var lists []*rulelist.List
	var errs []string
	for _, name := range rc.Lists {
		l, err := loader.Load(ctx, name)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		lists = append(lists, l)
	}
	rc.Err = strings.Join(errs, "; ")

	seen := map[string]bool{}
	for _, h := range unlock.ProbeHosts(p.Name) {
		seen[h] = true
		rc.Probes = append(rc.Probes, r.Route(ctx, h))
		if len(lists) > 0 && !matchAny(lists, h) {
			rc.Uncovered = append(rc.Uncovered, h)
		}
	}
	if len(rc.Probes) > 0 {
		main := rc.Probes[0].Node
		for _, l := range lists {
			for _, h := range l.Hosts() {
				if seen[h] {
					continue
				}
				seen[h] = true
				route := r.Route(ctx, h)
				if isReject(route.Node) && !isReject(main) {
					// 规则集里的统计/广告域名常被订阅的去广告规则拒绝，不算分流不一致。
					rc.Rejected++
					continue
				}
				rc.Domains++
				if route.Node == main {
					rc.Same++
				} else {
					rc.Diverged = append(rc.Diverged, route)
				}
			}
		}
	}
	return rc
}

func isReject(node string) bool {
	return node == "REJECT" || node == "REJECT-DROP"
}

func matchAny(lists []*rulelist.List, host string) bool {
	for _, l := range lists {
		if l.Match(host) {
			return true
		}
	}
	return false
}
