<div align="center">

<img src="docs/nekospeed-icon.png" width="120" alt="NekoSpeed 图标">

# NekoSpeed

机场（代理订阅）测速工具。参考 [miaospeed](https://github.com/AirportR/miaospeed) 架构（mihomo 内核作拨号层），输入订阅链接或 Clash 配置，一次性跑完测试并输出 MiaoKo 风格的 PNG 结果图 + JSON。

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8.svg)](https://go.dev)
[![Android](https://img.shields.io/badge/Android-8.0+-3DDC84.svg)](android/)

</div>

> 本项目以 **GPL-3.0** 开源。因核心依赖 [mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0）静态链接进二进制，本项目整体遵循 GPL-3.0 授权。详见 [LICENSE](LICENSE) 与[开源与合规](#开源与合规)章节。

## 目录

- [功能](#功能)
- [用法](#用法)
- [参数](#参数)
- [支持的订阅格式](#支持的订阅格式)
- [输出](#输出)
- [排障](#排障)
- [构建](#构建)
- [Windows 部署](#windows-部署)
- [Android 客户端](#android-客户端)
- [架构](#架构)
- [开源与合规](#开源与合规)
- [说明](#说明)

---

## 功能

- **测速**：多/单线程下载测速（每秒速度序列、平均、峰值，统一显示 Mbps）、HTTP 复用 RTT、HTTPS 首次请求延迟（httptrace 精确计时，TLS1.3）
- **本地网络标注**：自动探测本机公网 IP 的运营商/城市，并在测速图/综合图标题显示（如 `上海电信@1Gbps`），可手动指定带宽
- **流媒体解锁**：YouTube / Netflix / Disney+ / B站港澳台 / DAZN / Abema / 巴哈姆特 / Steam 货币 / Spotify / TikTok / Prime Video / HBO Max
- **AI 解锁**：OpenAI / Copilot / Gemini / MetaAI / Claude / Perplexity / Sora / Grok（Grok 仅表示 api.x.ai 可达，xAI 未公布地区名单）
- **线路分析**：入口（节点服务器 IP 归属）/ 出口（落地 IP 归属）聚合表，GeoLite2 mmdb 或在线 API
- **去程路由**：内置 [NextTrace](https://github.com/nxtrace/NTrace-core)，从本机直连各入口 IP 做 ICMP traceroute，逐跳取 NextTrace API 的 ASN/归属，识别电信 CN2 GIA / CN2 GT / 163、联通 9929 / CUG / 169、移动 CMIN2 / CMI / CMNET 等去程线路与出境后的对端网络；入口在大陆时标为国内中转。同入口只追踪一次，需要 root 或 `CAP_NET_RAW`
- **分流规则检测**：加载订阅自带的 `rules` / `rule-providers`，查看各平台的检测请求会被规则送到哪个策略组和节点，并按规则逐连接选节点再测一次解锁；同时下载 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) 中对应服务的规则集，统计其中有多少域名与检测域名同出口，并标出不在规则集内的检测域名
- **UDP NAT 类型**：STUN（RFC 5780）检测 FullCone / Restricted / PortRestricted / Symmetric
- **内嵌 Web UI**：`-web` 一键启动浏览器操作界面（填订阅、实时日志、查看/下载结果图），零额外文件
- **订阅节点测速**：保留 DNS 策略、hosts、前置链和外部节点列表，忽略分流规则，代理组展开为默认节点，不改写订阅或强制替换入口 IP
- **DNS ECS 位置提示**：指定省份和运营商，或自定义 IPv4/IPv6 网段，向订阅 DNS 上游提示解析位置
- **指定 DNS 上游**：可选覆盖订阅 DNS 及域名策略，配合 ECS 查询其他运营商入口
- **输出文件名**：自动从订阅 URL/文件/内容中提取订阅名称，作为输出文件前缀（如 `xx机场_20260724_105252_speed.png`），也可用 `-name` 手动指定
- **随机主题**：以 16 款柔和浅色主题为主（带 subtle 背景花纹），另有 4 款深色精选与 `default`，每次运行随机一套；也可通过 `-theme` 指定

---

## 用法

```bash
# 全量测试（速度+流媒体+AI+线路+NAT）
./nekospeed -sub "https://example.com/sub" -o out/

# 只测速度，单线程
./nekospeed -sub "https://example.com/sub" -tests speed -single

# 本地 Clash 配置 + 过滤节点 + GeoIP 数据库
./nekospeed -config clash.yaml -tests speed,media -filter "香港|日本" -mmdb GeoLite2-ASN.mmdb

# 启动内嵌 Web UI（浏览器操作，实时日志+查看结果图）
./nekospeed -web 18189
```

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-sub` | - | 订阅链接或本地文件（Clash YAML 或分享链接订阅，自动识别） |
| `-config` | - | 本地 Clash 配置文件（等价 `-sub` 本地文件） |
| `-tests` | `all` | 逗号分隔：`speed,media,ai,topo,nat,route,rules` 或 `all` |
| `-threads` | 8 | 测速线程数（1-32） |
| `-duration` | 10 | 测速时长秒（1-30） |
| `-single` | false | 单线程测速 |
| `-filter` | - | 节点名过滤正则 |
| `-concurrency` | 1 | 同时测试的节点数（默认 1，避免节点间抢占带宽；可加大快速筛查） |
| `-o` | `out` | 输出目录 |
| `-mmdb` | - | MaxMind GeoIP2 mmdb 路径（不给则用 ip-api.com / ipinfo.io） |
| `-font` | - | 自定义中文字体（默认自动探测 PingFang / Noto CJK / 雅黑） |
| `-watermark` | 无 | 图片水印文字（默认无水印） |
| `-bandwidth` | 自动 | 本地带宽标签（如 `1Gbps` / `1000Mbps`），未指定时取所有节点测速峰值 |
| `-name` | 自动 | 订阅名称，用于输出文件名前缀（覆盖自动提取） |
| `-theme` | 随机 | 渲染主题，如 `mint_light` / `rose_light` / `nord_dark` / `default`，为空时随机 |
| `-speed-url` | - | 自定义测速文件 URL（默认 Google / Cloudflare 大文件） |
| `-ping-url` | `https://www.gstatic.com/generate_204` | 延迟测试目标，分别请求同一路径的 HTTP 和 HTTPS 地址 |
| `-ping-count` | 4 | 每节点延迟测试次数 |
| `-preflight` | false | 已停用；仅兼容旧命令，不会覆盖订阅 DNS 或固定入口 IP |
| `-dns` | - | 指定单个 DNS 上游（IP[:端口] 或 DNS URL），覆盖订阅 DNS 策略，可与 ECS 配合 |
| `-dns-province` | - | DNS ECS 省份，如 `广东`、`福建省`，与 `-dns-isp` 配合使用 |
| `-dns-isp` | - | DNS ECS 运营商：电信、联通、移动（也接受 telecom/unicom/mobile） |
| `-dns-ecs` | - | 自定义 ECS IP/CIDR，优先于省份和运营商预设 |
| `-list-dns-ecs` | false | 列出省份、运营商及对应 ECS 网段后退出 |
| `-web` | - | 启动内嵌 Web UI（如 `:18189` 或 `18189`），非空即启用 |

## 支持的订阅格式

- Clash YAML（完整配置或 `proxies:` 列表，也支持仅使用 `proxy-providers:` 的配置），支持 `anytls` 等 mihomo 全部协议
- 分享链接订阅（base64 或明文逐行）：`ss://` `ssr://` `vmess://` `vless://` `trojan://` `hysteria2://`/`hy2://` `tuic://` `snell://`（`anytls://` 分享链接暂不支持，请用 Clash YAML 形式）

Clash 订阅文件保持原样，不重新生成 YAML，也不回写源文件。未选 `rules` 测试时，在内存中忽略 `rules`、`sub-rules` 和仅用于分流的 `rule-providers`；选了 `rules` 时会加载它们，但只用于分流规则检测，节点测试仍直接调用各节点。分流规则或其 GEOIP/GEOSITE 数据加载失败时跳过分流规则检测，不影响其他测试。未指定 `-dns` 时，节点服务器仍按订阅的 `nameserver-policy`、`proxy-server-nameserver-policy` 等策略解析；DNS 策略显式依赖的规则集会单独保留，不参与流量分流。不强制查询工具写死的公共 DNS，也不把解析结果注入 hosts。

代理组仅在加载时用于展开默认首选节点：优先 `default-selected`，否则取组中的首个节点，嵌套组递归展开。节点的 `dialer-proxy` 或 DNS 对组的引用会指向展开后的固定节点，不运行组的自动选择、故障切换或负载均衡策略。`-filter` 只筛选测速目标，前置节点仍保留；不继承其他客户端的当前选择。

测速直接调用当前节点的内核出站，无额外的本机 SOCKS5 桥接。DNS 的 `respect-rules` / `#RULES` 不再经过订阅分流，按直连处理；显式指定节点或组的 DNS 连接仍使用对应节点。不启动订阅中的代理端口、DNS 监听、TUN 或防火墙设置。本地配置的 provider 相对路径以原文件所在目录为基准，URL 订阅使用独立临时工作目录，任务结束后清理。

### 指定 DNS 上游

```sh
./nekospeed -config ./clash.yaml -dns https://dns.alidns.com/dns-query
./nekospeed -config ./clash.yaml -dns https://dns.alidns.com/dns-query -dns-ecs 58.60.0.0/24
./nekospeed -config ./clash.yaml -dns tcp://223.5.5.5:53
```

`-dns` 接受单个上游，裸 IP 或 `IP:端口` 默认使用 UDP，也支持 `udp://`、`tcp://`、`tls://`、`https://`、`http://`、`quic://` URL，IPv6 带端口时使用 `[IPv6]:端口`。留空保持订阅设置；填写后仅在内存中启用 DNS，替换普通、节点域名和直连 DNS 上游，清除 `nameserver-policy`、`proxy-server-nameserver-policy`、fallback 与其筛选条件，避免入口域名仍命中私有 DNS。DNS 策略不再引用的规则集也不加载。

IP 形式的上游同时用于 bootstrap；域名形式的上游沿用订阅的 `default-nameserver`，仅用于解析 DNS 服务自身的域名。分享链接订阅也可指定 `-dns`，在内存中为节点建立 DNS 运行配置。不会改写订阅、系统 DNS 或影响订阅拉取，订阅中的 hosts 与 IP 字面量仍优先。

Web UI 的“DNS 上游覆盖”输入框与 `-dns` 等效，可与下方省份、运营商或自定义 ECS 同时填写。

### 指定 DNS 解析的省份与运营商

```sh
./nekospeed -config ./clash.yaml -dns-province 广东 -dns-isp 联通
./nekospeed -config ./clash.yaml -dns-ecs 210.21.196.0/24
./nekospeed -list-dns-ecs
```

Web UI 中可直接选择“DNS ECS 省份”和“运营商”，也可填写“自定义 ECS”；留空使用订阅默认设置。

这使用 ECS（EDNS Client Subnet）向 DNS 上游提示客户端网段，实际是否采用、返回哪个入口由 DNS 上游及权威服务决定。未指定 `-dns` 时，上游仍使用订阅中的地址和协议，不会改用 ECS 预设对应的 DNS 服务器，也不会改变实际出口 IP。只影响测速内核的 DNS 查询，不影响订阅拉取；IP 字面量和 hosts 命中时不产生 DNS 查询。

需使用已启用 `dns.enable` 且配置了上游的 Clash 订阅，或通过 `-dns` 指定上游，支持 UDP、TCP、DoH、DoT 和 DoQ。没有可用 DNS 配置，或实际使用 system/dhcp/tailscale 上游时会明确报错。ECS 参数留空时保持选用上游的 ECS 设置；指定后覆盖本次任务内各 DNS 上游及域名策略的 ECS 参数，不改写源文件。自定义 IP 默认使用完整地址（IPv4 `/32`、IPv6 `/128`），CIDR 会规范化为网络地址。自定义值优先于省份/运营商选择。

内置 31 个省级地区 × 三网共 93 个代表网段，采用地区运营商 DNS 地址所属的 `/24` 作为 ECS 提示，不能保证每个 DNS 服务的地理库判断相同。地址事实来源：[dping 地区运营商表](https://github.com/RJ-SRE/dping/blob/5fa6b1e444d0fd202fdec6c548c3b4d1cc33412b/internal/model.go)、[dns-test-tool 地址表](https://github.com/tonydon140/dns-test-tool/blob/bacf37074a2b477c8dfa85e411744979bc11550b/src/main/resources/dns.json)。可用自定义网段替换预设。

## 输出

输出目录下按时间戳生成：

| 文件 | 说明 |
|---|---|
| `*_speed.png` | 测速图（延迟色块、平均/最高速度、每秒速度迷你柱状图、UDP 类型） |
| `*_media.png` | 流媒体解锁图 |
| `*_ai.png` | AI 可用性检测图 |
| `*_full.png` | 综合图（测速 + 解锁合并宽图，选 speed 且选 media/ai 时生成） |
| `*_topology.png` | 线路分析图（入口/出口表，选 topo 时生成） |
| `*_route.png` | 去程路由图（每个入口一行：线路类型、出境后网络、途经 AS、跳数，选 route 时生成；不显示入口 IP，逐跳数据见 JSON） |
| `*_rules.png` | 分流规则检测图（每个平台一行：命中规则、策略组、实际节点、按分流解锁、同出口域名，选 rules 且订阅含分流规则时生成） |
| `*_result.json` | 全部原始数据（延迟序列、每秒速度、解锁状态、GeoIP、NAT、去程路由逐跳 `route`、分流规则检测 `rules`） |

HTTP RTT：每次采样先以 HEAD 预热 HTTP 连接，再计第二次请求到首字节的耗时；未能复用连接时记为失败。HTTPS 延迟：每次新建 TLS 连接，从请求开始计到响应首字节，验证证书并要求 TLS 1.3。HTTP 与 HTTPS 独立记录样本及失败率，JSON 字段分别为 `httpRTT` / `avgHttpRTT` / `httpPacketLoss` 和 `httpsPing` / `avgHTTPS` / `packetLoss`。

测速图、综合图和 Android 节点列表的平均/峰值速度统一显示为 Mbps，保留两位小数，换算公式为 `字节/秒 × 8 ÷ 1,000,000`。JSON 速度原始值仍以字节/秒存储。平均速度不计前 2 秒起步阶段（测速不足 5 秒时不跳过），跳过的秒数记在 JSON 的 `warmupSec`；`perSecond` 仍保留全部样本。标题自动估计的带宽也使用 Mbps；手动传入 `-bandwidth` 时保留指定文本。

## 排障

本地测试出现"全部节点丢包 100%、速度为 0 但显示成功"时，先看 [docs/troubleshooting.md](docs/troubleshooting.md)：常见原因是机场 DDNS 轮换 IP 中部分被运营商/GFW 封锁，重跑一次通常可恢复。

---

## 构建

### GitHub Actions 构建与发布

[Build NekoSpeed](https://github.com/qssn70/NekoSpeed/actions/workflows/build-linux.yml) 在主分支代码变更后自动构建，也可以手动运行。提供以下八种产物，每份包含程序、README、许可证和压缩包 SHA256：

| 系统 | 架构 | 压缩格式 |
|---|---|---|
| Linux | amd64、arm64 | `.tar.gz` |
| Windows | amd64、arm64 | `.zip` |
| macOS（darwin） | amd64、arm64 | `.tar.gz` |
| Android 核心程序 | amd64、arm64 | `.tar.gz` |

Android 产物是命令行核心，不是 APK。使用 NDK r29、Android API 26（Android 8.0+）、CGO 和 PIE 编译，链接 Android bionic，CI 校验 ELF 架构与 `/system/bin/linker64`。解压后的 `nekospeed-android-arm64` / `nekospeed-android-amd64` 可供 Android 客户端打包，也可在设备上运行，例如：

```sh
chmod +x nekospeed-android-arm64
/system/bin/linker64 "$PWD/nekospeed-android-arm64" -h
```

在 [Publish Release](https://github.com/qssn70/NekoSpeed/actions/workflows/release.yml) 中点击 **Run workflow**，填写版本标签（如 `v0.2.0`），即可重新构建全部平台并创建 GitHub Release，附带全部压缩包、统一的 `SHA256SUMS` 和自动生成的更新说明。可选择草稿或预发布；默认正式发布。工作流使用自带的 GitHub token，无需额外配置密钥。已有 Release 不会被覆盖，已有标签若指向其他提交则会停止发布。

CI 和 Release 共用一套构建流程，版本标签会写入程序生成的报告。推送代码只触发构建，发布需手动运行发布工作流。编译检查覆盖全部八个平台，程序启动检查在 Linux amd64 上执行，Android 核心另做 ELF 格式检查。

### 本地构建

Go 版本要求见 `go.mod`：

```bash
go build -o nekospeed ./cmd/nekospeed
```

### 跨平台编译（含 Windows）

```bash
./scripts/build.sh
```

产物在 `dist/`：`nekospeed-windows-amd64.exe`、`nekospeed-windows-arm64.exe`、`nekospeed-darwin-*`、`nekospeed-linux-*`。

## Windows 部署

**方式一（推荐）**：拿源码在任意有 Go 的机器上执行 `./scripts/build.sh`，把 `dist/nekospeed-windows-amd64.exe` 拷到 Windows 机器即可，**无需安装任何依赖**（单文件、CGO 关闭）。

**方式二**：在 Windows 本机构建——安装 [Go for Windows](https://go.dev/dl/) 后在 PowerShell 执行：

```powershell
go build -o nekospeed.exe ./cmd/nekospeed
```

使用（PowerShell / CMD 均可）：

```powershell
.\nekospeed.exe -sub "https://example.com/sub" -o out
.\nekospeed.exe -sub "https://example.com/sub" -tests speed -single
```

### Windows 部署 WebUI

WebUI 已内嵌在二进制中（`go:embed`），无需任何额外文件：

```powershell
.\nekospeed-windows-amd64.exe -web 18189
```

- 启动后自动打开浏览器，或手动访问 `http://localhost:18189`
- 局域网其他设备访问：`http://<Windows的IP>:18189`
- 浏览器里填订阅 → 选测试项 → 实时日志 → 查看/下载 PNG 结果图与 JSON
- 长期运行可用 `start /min` 后台运行，或注册为计划任务开机自启

**Windows 注意事项：**

- **字体**：自动探测 `C:\Windows\Fonts\msyh.ttc`（微软雅黑）与 `simhei.ttf`，正常 Windows 系统开箱即用；渲染报字体错误时用 `-font` 指定一个 ttf/ttc 中文字体。
- **TUN 类代理**：本机若开着 Clash/V2rayN 的 TUN 模式，请关闭后再测，否则入口分析与 NAT 结果会失真。
- 结果图默认写到 `out\` 目录，Windows 防火墙若提示联网请选择允许。

## Android 客户端

Android 原生客户端（Jetpack Compose + 预编译 Go 二进制），源码位于 `android/`，APK 发布在 [GitHub Releases](https://github.com/KaWaIDeSuNe/NekoSpeed/releases)。

- **功能**：订阅测速（URL / 粘贴内容）、五项测试（测速/流媒体/AI/拓扑/NAT）、节点/解锁/拓扑/图片四 Tab 报告、报告图预览与保存相册、历史记录（自动归档可查看/删除）、前台服务保活、VPN 冲突检测
- **适配**：arm64 / amd64 双架构；内置 NotoSansCJKsc 中文字体（厂商 ROM 如 HyperOS 魔改系统字体时兜底）；兼容 Android 14+ SELinux（经 `linker64` 执行）
- **隐私**：订阅 URL 落盘后以文件路径传给二进制，订阅 token 不暴露于进程命令行；订阅解析失败日志脱敏
- **构建**：

  ```bash
  ./scripts/build.sh          # 交叉编译 arm64/amd64 二进制 → assets（含字体下载）
  cd android
  ./gradlew assembleDebug     # 调试版
  ./gradlew assembleRelease   # 正式版（需 android/keystore.properties 签名配置）
  ```

- **签名**：正式版需自备 keystore（生成后务必备份，丢失将无法升级覆盖已安装版本）

---

## 架构

```
cmd/nekospeed     CLI 入口与编排
internal/
  subscription    订阅拉取与解析（分享链接 → clash proxy map）
  nodepool        完整 Mihomo 配置运行环境与原生代理拨号
  tester          延迟（httptrace）/ 下载测速 / STUN NAT
  unlock          流媒体与 AI 平台解锁检测
  geo             GeoIP（mmdb / 在线 API）与出入口聚合
  route           NextTrace 去程路由追踪与线路识别
  rulelist        blackmatrix7 分流规则集下载、缓存与域名匹配
  rulecheck       按订阅分流规则检测各平台出口与解锁
  render          PNG 表格图渲染（x/image 手绘，无外部绘图依赖）
  report          JSON 输出
  model           共享数据结构
```

---

## 开源与合规

本项目以 **GPL-3.0** 发布（见 [LICENSE](LICENSE)），以下为第三方依赖与数据的合规说明：

### mihomo（GPL-3.0）

- 版本：`github.com/metacubex/mihomo v1.19.29`
- 用途：`internal/nodepool` 通过 `adapter.ParseProxy` 解析节点配置并作拨号层，支持 mihomo 全部代理协议（anytls 等）
- 合规：mihomo 以 GPL-3.0 授权，本项目静态链接并整体以 GPL-3.0 开源，即满足 GPL-3.0 的分发义务。分发二进制（CLI / WebUI / Android APK）时请一并提供本仓库源码。

### NextTrace（GPL-3.0）

- 依赖：`github.com/nxtrace/NTrace-core`
- 用途：`internal/route` 调用其 traceroute 引擎与 NextTrace API GeoIP 数据源做去程路由追踪
- 合规：与 mihomo 相同，GPL-3.0 静态链接，随本项目整体以 GPL-3.0 开源；逐跳归属数据来自 NextTrace API（api.nxtrace.org），请遵守其使用条款。支持 NextTrace 的 `NEXTTRACE_*` 环境变量（如 `NEXTTRACE_TOKEN`、`NEXTTRACE_POWPROVIDER=sakura`）

### blackmatrix7/ios_rule_script（GPL-2.0）

- 用途：分流规则检测时运行时下载 `rule/Clash/<服务>/<服务>.yaml`（jsDelivr 优先，raw.githubusercontent.com 兜底），缓存在用户缓存目录 `nekospeed/rules`，7 天后刷新
- 合规：规则数据不随程序分发，也不嵌入二进制

### 中文字体（SIL OFL 1.1）

- Android 客户端内置 `NotoSansCJKsc-Regular.otf`（思源黑体，Google Noto CJK 项目）
- 许可：[SIL Open Font License 1.1](https://openfontlicense.org/)，允许自由使用、修改与再分发（再分发需保留许可声明）
- 用途：厂商 ROM 系统字体（如 HyperOS）可能无法被正确解析时，经 `-font` 参数兜底渲染报告图

### GeoIP 数据与在线 API

- `GeoLite2` mmdb 数据库（如使用）：MaxMind 要求署名，[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)，需保留 MaxMind 版权声明
- 在线查询（未提供 mmdb 时）：`ip-api.com`（非商业用途免费）、`ipinfo.io`（免费版需按条款署名），请自行确认各自使用条款

### 其他第三方依赖

均为宽松许可，按各自 LICENSE 要求保留版权声明：

| 依赖 | 许可 |
|---|---|
| `golang.org/x/image` | BSD-3-Clause |
| `github.com/miekg/dns` | BSD-3-Clause |
| `gopkg.in/yaml.v3` | MIT |
| `github.com/pion/stun` | MIT |
| `github.com/oschwald/maxminddb-golang` | MIT |
| Android：Compose / Navigation / Coil 等 | Apache-2.0 |

### 免责声明

- 本项目仅供网络质量测试与学习交流，请遵守所在地区法律法规与机场服务条款
- 测速与解锁检测基于各平台公开页面特征，结果仅供参考，平台改版可能导致检测项失效

---

## 说明

- 测速与解锁结果受本地网络、节点负载影响，仅供参考。
