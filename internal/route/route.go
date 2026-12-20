// Package route 用 NextTrace（nxtrace/NTrace-core）对节点入口做去程路由追踪：
// 从本机直连（不经代理）向入口 IP 发 ICMP traceroute，逐跳取 NextTrace API 的
// ASN/归属，再按骨干网特征归类去程线路（CN2 GIA/GT、163、169、9929、CMI 等）。
package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nxtrace/NTrace-core/ipgeo"
	"github.com/nxtrace/NTrace-core/trace"
	"github.com/nxtrace/NTrace-core/wshandle"

	"nekospeed/internal/model"
)

// 追踪参数，取 nexttrace 命令行的默认值。
const (
	maxHops        = 30
	queries        = 3
	hopTimeout     = 2 * time.Second
	packetInterval = 50  // ms
	ttlInterval    = 300 // ms
	geoLang        = "cn"
	traceDeadline  = 90 * time.Second // 单个目标追踪（含逐跳归属查询）的总时限
)

// Tracer 持有一次任务的 NextTrace API 连接。Trace 需依次调用（不并发），
// 避免多个原始套接字探测互相干扰和触发 ICMP 限速。
type Tracer struct {
	ws    *wshandle.WsConn
	src   ipgeo.Source
	fatal error // 权限不足等对所有目标都会失败的错误，出现后不再尝试
}

// New 建立 NextTrace GeoIP 数据源。NextTrace API 不可用时退化为只按 IP 段归类，
// 原因通过 logf 输出；追踪本身不依赖该 API。
func New(ctx context.Context, logf func(string, ...any)) *Tracer {
	t := &Tracer{}
	if ipgeo.NextTraceAPIV4TokenConfigured() {
		t.src = ipgeo.NextTraceAPIV4GeoIP
		return t
	}
	ws, err := dialNextTraceAPI(ctx)
	if err != nil {
		logf("NextTrace API 连接失败，链路测试仅按 IP 段识别线路：%v", err)
		return t
	}
	t.ws, t.src = ws, ipgeo.NextTraceAPIV3GeoIP
	return t
}

// dialNextTraceAPI 建立 v3 WebSocket 连接。wshandle 首次连接失败时会 panic，
// 并为 SIGINT 注册通知（会吞掉 Ctrl-C），这里都还原为普通行为。
// 它断线后每秒重连并用标准库 log 打印错误，连接期间屏蔽标准库 log（本程序自身不用它）。
func dialNextTraceAPI(ctx context.Context) (ws *wshandle.WsConn, err error) {
	log.SetOutput(io.Discard)
	defer func() {
		if err != nil {
			log.SetOutput(os.Stderr)
		}
	}()
	defer signal.Reset(os.Interrupt)
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	return wshandle.NewWithContext(ctx), nil
}

// Close 关闭 NextTrace API 连接。
func (t *Tracer) Close() {
	if t.ws != nil {
		t.ws.Close()
		log.SetOutput(os.Stderr)
	}
}

// Trace 追踪到入口 in.IP 的去程路由。in.Country 为 CN 时按国内中转入口归类。
func (t *Tracer) Trace(ctx context.Context, in model.GeoInfo) *model.RouteResult {
	dst := net.ParseIP(in.IP)
	switch {
	case dst == nil:
		return &model.RouteResult{Target: in.IP, Err: "入口 IP 无效"}
	case t.fatal != nil:
		return &model.RouteResult{Target: in.IP, Err: t.fatal.Error()}
	}
	return t.run(ctx, dst, in.Country == "CN")
}

func (t *Tracer) run(ctx context.Context, dst net.IP, mainland bool) *model.RouteResult {
	ctx, cancel := context.WithTimeout(ctx, traceDeadline)
	defer cancel()
	res, err := trace.TracerouteWithContext(ctx, trace.ICMPTrace, trace.Config{
		OSType:          osType,
		DstIP:           dst,
		BeginHop:        1,
		MaxHops:         maxHops,
		NumMeasurements: queries,
		Timeout:         hopTimeout,
		PacketInterval:  packetInterval,
		TTLInterval:     ttlInterval,
		IPGeoSource:     t.src,
		RDNS:            true,
		Lang:            geoLang,
	})
	out := &model.RouteResult{Target: dst.String()}
	if err != nil {
		out.Err = err.Error()
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.fatal = fmt.Errorf("链路测试需要 root 或 CAP_NET_RAW 权限: %w", err)
			out.Err = t.fatal.Error()
		}
		if res == nil || len(res.Hops) == 0 {
			return out
		}
	}
	out.Hops = collectHops(res)
	out.Reached = res.StopReason != nil && res.StopReason.Reason == trace.StopReasonDestination
	Classify(out, mainland)
	return out
}

// collectHops 把每个 TTL 的多次探测合并为一跳：取首个有响应的地址，RTT 取最小值。
// 末尾连续无响应的 TTL 被裁掉。
func collectHops(res *trace.Result) []model.RouteHop {
	hops := make([]model.RouteHop, 0, len(res.Hops))
	last := -1
	for i, probes := range res.Hops {
		h := model.RouteHop{TTL: i + 1}
		for _, p := range probes {
			if p.Address == nil {
				continue
			}
			ms := float64(p.RTT.Microseconds()) / 1000
			if h.IP == "" {
				h.IP = addrIP(p.Address)
				h.Hostname = p.Hostname
				h.RTT = ms
				if g := p.Geo; g != nil && g.Source != trace.PendingGeoSource && g.Source != "timeout" {
					h.ASN = normalizeASN(g.Asnumber)
					h.Country = g.Country
					h.Location = joinNonEmpty(g.Country, g.Prov, g.City)
					h.Owner = firstNonEmpty(g.Owner, g.Isp)
				}
			} else if ms > 0 && (h.RTT == 0 || ms < h.RTT) {
				h.RTT = ms
			}
		}
		if h.IP != "" {
			last = len(hops)
		}
		hops = append(hops, h)
	}
	return hops[:last+1]
}

func addrIP(a net.Addr) string {
	switch v := a.(type) {
	case *net.IPAddr:
		return v.IP.String()
	case *net.UDPAddr:
		return v.IP.String()
	case *net.TCPAddr:
		return v.IP.String()
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}
