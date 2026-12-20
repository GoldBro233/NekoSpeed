// Package rulelist 读取 blackmatrix7/ios_rule_script 的 Clash 分流规则集，
// 作为各平台“服务域名全集”的参考：一是核对解锁检测请求的域名是否属于该服务，
// 二是检查订阅的分流规则是否把同一服务的全部域名送往同一出口。
//
// 规则集运行时下载（GPL-2.0 数据不随程序分发），缓存在用户缓存目录，
// 下载失败时沿用旧缓存。
package rulelist

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// PlatformLists 平台 → blackmatrix7 规则集名（rule/Clash/<名>/<名>.yaml）。
// 没有对应规则集的平台（如 llama、perplexity）不在表内，只核对检测域名本身的路由。
var PlatformLists = map[string][]string{
	"youtube":     {"YouTube"},
	"netflix":     {"Netflix"},
	"disney_plus": {"Disney"},
	"bilibili":    {"BiliBili"},
	"dazn":        {"DAZN"},
	"abema":       {"AbemaTV"},
	"bahamut":     {"Bahamut"},
	"steam":       {"Steam"},
	"spotify":     {"Spotify"},
	"tiktok":      {"TikTok"},
	"prime_video": {"PrimeVideo"},
	"hbo_max":     {"HBO"},
	"openai":      {"OpenAI"},
	"copilot":     {"Copilot"},
	"gemini":      {"Gemini"},
	"claude":      {"Claude", "Anthropic"},
	"sora":        {"OpenAI"},
}

// 下载源按顺序尝试；jsDelivr 在大陆直连通常可用，raw.githubusercontent.com 兜底。
var sources = []string{
	"https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/%[1]s/%[1]s.yaml",
	"https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/%[1]s/%[1]s.yaml",
	"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/%[1]s/%[1]s.yaml",
}

// cacheTTL 缓存有效期，过期后重新下载（失败则继续用旧缓存）。
const cacheTTL = 7 * 24 * time.Hour

// List 一个规则集中与域名相关的条目。IP 类与进程类规则不参与域名匹配。
type List struct {
	Name     string
	Domains  []string // DOMAIN
	Suffixes []string // DOMAIN-SUFFIX
	Keywords []string // DOMAIN-KEYWORD
}

// Match 报告 host 是否命中该规则集（与 Clash 的 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD 语义一致）。
func (l *List) Match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range l.Domains {
		if host == d {
			return true
		}
	}
	for _, s := range l.Suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	for _, k := range l.Keywords {
		if strings.Contains(host, k) {
			return true
		}
	}
	return false
}

// Hosts 返回可直接拿来做路由匹配的主机名：DOMAIN 原样，DOMAIN-SUFFIX 取后缀本身。
func (l *List) Hosts() []string {
	out := make([]string, 0, len(l.Domains)+len(l.Suffixes))
	out = append(out, l.Domains...)
	return append(out, l.Suffixes...)
}

// Parse 解析 Clash classical 格式（payload: - TYPE,VALUE[,...]）。
func Parse(name string, data []byte) (*List, error) {
	var doc struct {
		Payload []string `yaml:"payload"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("解析规则集 %s: %w", name, err)
	}
	if len(doc.Payload) == 0 {
		return nil, fmt.Errorf("规则集 %s 为空", name)
	}
	l := &List{Name: name}
	for _, line := range doc.Payload {
		typ, value, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, ",")
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(typ)) {
		case "DOMAIN":
			l.Domains = append(l.Domains, value)
		case "DOMAIN-SUFFIX":
			l.Suffixes = append(l.Suffixes, strings.TrimPrefix(value, "."))
		case "DOMAIN-KEYWORD":
			l.Keywords = append(l.Keywords, value)
		}
	}
	return l, nil
}

// Fetcher 下载规则集原始内容。
type Fetcher func(ctx context.Context, url string) ([]byte, error)

// Loader 带磁盘缓存的规则集加载器，同一名称在一次任务内只加载一次。
type Loader struct {
	fetch    Fetcher
	cacheDir string

	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	once sync.Once
	list *List
	err  error
}

// NewLoader 创建加载器；cacheDir 为空时使用 <用户缓存目录>/nekospeed/rules。
func NewLoader(fetch Fetcher, cacheDir string) *Loader {
	if cacheDir == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			cacheDir = filepath.Join(dir, "nekospeed", "rules")
		} else {
			cacheDir = filepath.Join(os.TempDir(), "nekospeed-rules")
		}
	}
	return &Loader{fetch: fetch, cacheDir: cacheDir, entries: map[string]*entry{}}
}

// Load 返回规则集；下载失败且无缓存时返回错误。不同名称可并发加载。
func (ld *Loader) Load(ctx context.Context, name string) (*List, error) {
	ld.mu.Lock()
	e, ok := ld.entries[name]
	if !ok {
		e = &entry{}
		ld.entries[name] = e
	}
	ld.mu.Unlock()
	e.once.Do(func() { e.list, e.err = ld.load(ctx, name) })
	return e.list, e.err
}

func (ld *Loader) load(ctx context.Context, name string) (*List, error) {
	path := filepath.Join(ld.cacheDir, name+".yaml")
	cached, cacheErr := os.ReadFile(path)
	if cacheErr == nil {
		if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < cacheTTL {
			if l, err := Parse(name, cached); err == nil {
				return l, nil
			}
		}
	}
	var lastErr error
	for _, src := range sources {
		data, err := ld.fetch(ctx, fmt.Sprintf(src, name))
		if err != nil {
			lastErr = err
			continue
		}
		l, err := Parse(name, data)
		if err != nil {
			lastErr = err
			continue
		}
		if err := os.MkdirAll(ld.cacheDir, 0o755); err == nil {
			_ = os.WriteFile(path, data, 0o644)
		}
		return l, nil
	}
	if cacheErr == nil {
		if l, err := Parse(name, cached); err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("下载规则集 %s 失败: %w", name, lastErr)
}
