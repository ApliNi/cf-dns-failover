package main

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractDomain_Valid(t *testing.T) {
	tests := []struct {
		detect string
		want   string
	}{
		{detect: "https://xx1.xxx.cc", want: "xx1.xxx.cc"},
		{detect: "http://xx1.xxx.cc", want: "xx1.xxx.cc"},
		{detect: "http://xx1.xxx.cc:8080", want: "xx1.xxx.cc"},
		{detect: "https://xx1.xxx.cc:443/health", want: "xx1.xxx.cc"},
		{detect: "https://xx1.xxx.cc:8080/path/to/check?query=1#hash", want: "xx1.xxx.cc"},
		{detect: "xx1.xxx.cc", want: "xx1.xxx.cc"},
		{detect: "xx1.xxx.cc:8080", want: "xx1.xxx.cc"},
		{detect: "xx1.xxx.cc/path", want: "xx1.xxx.cc"},
		{detect: "xx1.xxx.cc:8080/path", want: "xx1.xxx.cc"},
		{detect: "//xx1.xxx.cc", want: "xx1.xxx.cc"},
		{detect: "  HTTPS://XX1.XXX.CC/  ", want: "xx1.xxx.cc"},
		{detect: "sub-node.example.com", want: "sub-node.example.com"},
		{detect: "sub_node.example.com", want: "sub_node.example.com"},
		{detect: "node1.sub.example.com.", want: "node1.sub.example.com"},
		{detect: "https://my.domain.cn:9000/api", want: "my.domain.cn"},
		{detect: "my.domain.cn/path?url=https://other.com", want: "my.domain.cn"},
		{detect: "my.domain.cn:8080/path?url=ftp://files.org#anchor://test", want: "my.domain.cn"},
	}
	for _, tc := range tests {
		got, err := extractDomain(tc.detect)
		if err != nil {
			t.Errorf("extractDomain(%q) 期望成功，但返回错误: %v", tc.detect, err)
			continue
		}
		if got != tc.want {
			t.Errorf("extractDomain(%q) = %q, 期望 %q", tc.detect, got, tc.want)
		}
	}
}

func TestExtractDomain_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		detect string
	}{
		{name: "空字符串", detect: ""},
		{name: "纯空格", detect: "   "},
		{name: "只有协议", detect: "http://"},
		{name: "协议加根路径", detect: "http:///"},
		{name: "IPv4 直连", detect: "192.168.1.1"},
		{name: "IPv4 带协议", detect: "http://192.168.1.1"},
		{name: "IPv4 带端口", detect: "http://192.168.1.1:8080"},
		{name: "IPv4 带路径", detect: "http://192.168.1.1/path"},
		{name: "IPv6 括号格式", detect: "[2001:db8::1]"},
		{name: "IPv6 带协议端口", detect: "http://[2001:db8::1]:8080"},
		{name: "无顶级域名单标签", detect: "localhost"},
		{name: "带协议的 localhost", detect: "http://localhost:8080"},
		{name: "单域名无点", detect: "myserver"},
		{name: "标签以短横线开头", detect: "-invalid.example.com"},
		{name: "标签以短横线结尾", detect: "invalid-.example.com"},
		{name: "连续点空标签", detect: "invalid..example.com"},
		{name: "包含空格的非法字符", detect: "http://bad host.com"},
		{name: "超长标签", detect: strings.Repeat("a", 64) + ".com"},
	}

	for _, tc := range tests {
		got, err := extractDomain(tc.detect)
		if err == nil {
			t.Errorf("extractDomain(%q) [%s] 期望返回错误，但得到了: %q", tc.detect, tc.name, got)
		}
	}
}

func writeTempConfigFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "test_config.yml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("创建临时测试配置文件失败: %v", err)
	}
	return path
}

// makeHistory 构造包含指定成功与失败次数的稳定性历史记录
func makeHistory(okCount, failCount int) []bool {
	history := make([]bool, 0, okCount+failCount)
	for range okCount {
		history = append(history, true)
	}
	for range failCount {
		history = append(history, false)
	}
	return history
}

func TestLoadConfig_SyncCandidateDNS_TopLevel(t *testing.T) {
	content := `
loop_time: 5
sync_candidate_dns: true
cf:
  record_name: "test.example.com"
  record_type: "CNAME"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}

	if !cfg.SyncCandidateDNS {
		t.Errorf("期望 cfg.SyncCandidateDNS 为 true, 实际为 false")
	}
	if !cfg.CF.SyncCandidateDNS {
		t.Errorf("期望 cfg.CF.SyncCandidateDNS 兼容设置为 true, 实际为 false")
	}
}

func TestLoadConfig_SyncCandidateDNS_InCFBlock(t *testing.T) {
	content := `
loop_time: 5
cf:
  record_name: "test.example.com"
  record_type: "CNAME"
  sync_candidate_dns: true
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}

	if !cfg.CF.SyncCandidateDNS {
		t.Errorf("期望 cfg.CF.SyncCandidateDNS 为 true, 实际为 false")
	}
	if !cfg.SyncCandidateDNS {
		t.Errorf("期望 cfg.SyncCandidateDNS 兼容设置为 true, 实际为 false")
	}
}

func TestLoadConfig_SyncCandidateDNS_BothTrue(t *testing.T) {
	content := `
sync_candidate_dns: true
cf:
  record_name: "test.example.com"
  sync_candidate_dns: true
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}

	if !cfg.SyncCandidateDNS || !cfg.CF.SyncCandidateDNS {
		t.Errorf("期望配置两处均为 true")
	}
}

func TestLoadConfig_SyncCandidateDNS_DefaultFalse(t *testing.T) {
	content := `
loop_time: 5
cf:
  record_name: "test.example.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}

	if cfg.SyncCandidateDNS {
		t.Errorf("期望 cfg.SyncCandidateDNS 默认为 false, 实际为 true")
	}
	if cfg.CF.SyncCandidateDNS {
		t.Errorf("期望 cfg.CF.SyncCandidateDNS 默认为 false, 实际为 true")
	}
}
func TestLoadConfig_RealConfigFile(t *testing.T) {
	cfg, err := loadConfig("config.example.yml")
	if err != nil {
		t.Fatalf("加载 config.example.yml 失败: %v", err)
	}
	if len(cfg.List) != 2 {
		t.Errorf("期望候选列表包含 2 个节点, 实际为 %d", len(cfg.List))
	}
	if cfg.List[0].Detect != "https://xx1.xxx.cc" || cfg.List[0].Value != "frp1.cc" {
		t.Errorf("候选节点 0 解析不符合预期: %+v", cfg.List[0])
	}
	if cfg.List[1].Detect != "https://xx2.xxx.cc" || cfg.List[1].Value != "frp2.cc" {
		t.Errorf("候选节点 1 解析不符合预期: %+v", cfg.List[1])
	}
	if cfg.CF.RecordName != "xxx.xxx.cc" {
		t.Errorf("cfg.CF.RecordName 期望为 xxx.xxx.cc, 实际为 %s", cfg.CF.RecordName)
	}
	if cfg.SwitchMode != DefaultSwitchMode {
		t.Errorf("cfg.SwitchMode 期望为 %s, 实际为 %s", DefaultSwitchMode, cfg.SwitchMode)
	}
	if cfg.StabilityWindow != 30 {
		t.Errorf("cfg.StabilityWindow 期望为 30, 实际为 %d", cfg.StabilityWindow)
	}
	if cfg.ProbeTimeout != DefaultProbeTimeout {
		t.Errorf("cfg.ProbeTimeout 期望为默认值 %d, 实际为 %d", DefaultProbeTimeout, cfg.ProbeTimeout)
	}
	if cfg.StabilityPenalty != DefaultStabilityPenalty || cfg.BalancedMargin != DefaultBalancedMargin {
		t.Errorf("均衡参数期望为默认值 (%v, %v), 实际 (%v, %v)", DefaultStabilityPenalty, DefaultBalancedMargin, cfg.StabilityPenalty, cfg.BalancedMargin)
	}
}

func TestSyncCandidateDnsRecords_Disabled(t *testing.T) {
	cfg := &Config{
		SyncCandidateDNS: false,
		List: []CandidateNode{
			{Detect: "https://node1.example.com", Value: "target1.com"},
		},
	}
	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = "http://127.0.0.1:0"

	if err := app.syncCandidateDnsRecords(); err != nil {
		t.Errorf("未开启 sync_candidate_dns 时期望直接返回 nil, 实际为: %v", err)
	}
}
func TestFetchDnsRecordByName(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		recType := r.URL.Query().Get("type")

		if name == "auth-fail.example.com" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: false,
				Errors:  []CFError{{Code: 10000, Message: "Authentication error"}},
			})
			return
		}

		if name == "missing.example.com" {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result:  []DnsRecord{},
			})
			return
		}

		if name == "found.example.com" {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{
						ID:      "rec-123",
						Name:    name,
						Type:    recType,
						Content: "target.com",
						TTL:     60,
						Proxied: false,
					},
				},
			})
			return
		}

		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	cfg := &Config{
		CF: CFConfig{
			ZoneID:     "test-zone",
			RecordName: "found.example.com",
			RecordType: "CNAME",
			APIToken:   "test-token",
		},
	}
	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	// 1. 查询存在的记录
	rec, err, isAuth := app.fetchDnsRecordByName("found.example.com", "CNAME")
	if err != nil || isAuth {
		t.Fatalf("期望成功获取记录，但返回错误: %v, isAuth=%v", err, isAuth)
	}
	if rec.ID != "rec-123" || rec.Content != "target.com" {
		t.Errorf("获取记录内容不符合预期: %+v", rec)
	}

	// 2. 查询不存在的记录
	_, err, isAuth = app.fetchDnsRecordByName("missing.example.com", "CNAME")
	if err == nil {
		t.Fatalf("期望不存在记录返回错误，但返回成功")
	}
	if !errors.Is(err, ErrRecordNotFound) {
		t.Errorf("期望错误满足 errors.Is(err, ErrRecordNotFound), 实际为: %v", err)
	}
	if isAuth {
		t.Errorf("不存在记录不应被标记为鉴权错误")
	}

	// 3. 鉴权失败
	_, err, isAuth = app.fetchDnsRecordByName("auth-fail.example.com", "CNAME")
	if err == nil || !isAuth {
		t.Errorf("期望鉴权错误返回 isAuth=true, 实际 isAuth=%v, err=%v", isAuth, err)
	}
}

func TestUpdateDnsRecord(t *testing.T) {
	var receivedContent string
	var receivedTTL int
	var receivedProxied bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" && strings.Contains(r.URL.Path, "/dns_records/rec-456") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if c, ok := body["content"].(string); ok {
				receivedContent = c
			}
			if ttl, ok := body["ttl"].(float64); ok {
				receivedTTL = int(ttl)
			}
			if p, ok := body["proxied"].(bool); ok {
				receivedProxied = p
			}

			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{Success: true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	cfg := &Config{
		CF: CFConfig{
			ZoneID:   "test-zone",
			APIToken: "test-token",
		},
	}
	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err, isAuth := app.updateDnsRecord("rec-456", "new-target.com", 120, true)
	if err != nil || isAuth {
		t.Fatalf("updateDnsRecord 失败: %v (isAuth=%v)", err, isAuth)
	}
	if receivedContent != "new-target.com" || receivedTTL != 120 || !receivedProxied {
		t.Errorf("更新内容不符合预期: content=%s, ttl=%d, proxied=%v", receivedContent, receivedTTL, receivedProxied)
	}
}

func TestSyncCandidateDnsRecords(t *testing.T) {
	var patchCount int32
	var updatedDomains []string
	var queriesCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/dns_records") {
			atomic.AddInt32(&queriesCount, 1)
			name := r.URL.Query().Get("name")

			switch name {
			case "node1.example.com":
				// 记录内容与配置相同
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(CFResponse{
					Success: true,
					Result: []DnsRecord{
						{ID: "rec-node1", Name: name, Content: "target1.com", Type: "CNAME"},
					},
				})
			case "node2.example.com":
				// 记录内容与配置不同 (旧值 old-target2.com -> 应更新为 target2.com)
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(CFResponse{
					Success: true,
					Result: []DnsRecord{
						{ID: "rec-node2", Name: name, Content: "old-target2.com", Type: "CNAME"},
					},
				})
			case "missing.example.com":
				// 记录未找到
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(CFResponse{
					Success: true,
					Result:  []DnsRecord{},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}

		if r.Method == "PATCH" && strings.Contains(r.URL.Path, "/dns_records/rec-node2") {
			atomic.AddInt32(&patchCount, 1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if c, ok := body["content"].(string); ok {
				updatedDomains = append(updatedDomains, c)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{Success: true})
			return
		}

		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			RecordType: "CNAME",
			APIToken:   "token",
			TTL:        60,
			Proxied:    false,
		},
		List: []CandidateNode{
			// 对等：应跳过更新
			{Detect: "https://node1.example.com:8080/health", Value: "target1.com"},
			// 不对等：应触发更新
			{Detect: "http://node2.example.com/check", Value: "target2.com"},
			// 重复域名：应自动去重，不重复发起探测
			{Detect: "https://node2.example.com/another", Value: "target2.com"},
			// 记录未找到：应跳过更新并打印警告
			{Detect: "https://missing.example.com", Value: "missing-target.com"},
			// IP 地址候选：应跳过
			{Detect: "http://192.168.1.100:8080", Value: "192.168.1.100"},
			// 非法地址：应跳过
			{Detect: "   ", Value: "bad"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err = app.syncCandidateDnsRecords()
	if err != nil {
		t.Fatalf("syncCandidateDnsRecords 期望成功，但返回错误: %v", err)
	}

	// 期望只对 node1, node2, missing 发起探测 (共 3 次，node2 去重，IP 与非法地址跳过)
	if queries := atomic.LoadInt32(&queriesCount); queries != 3 {
		t.Errorf("期望发起 3 次探测查询, 实际发起 %d 次", queries)
	}

	// 期望只有 node2 被 PATCH 更新 1 次
	if patches := atomic.LoadInt32(&patchCount); patches != 1 {
		t.Errorf("期望更新 1 次，实际更新 %d 次", patches)
	}

	if len(updatedDomains) > 0 && updatedDomains[0] != "target2.com" {
		t.Errorf("更新值期望为 target2.com, 实际为 %v", updatedDomains)
	}
}

func TestSyncCandidateDnsRecords_AuthError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(CFResponse{
			Success: false,
			Errors:  []CFError{{Code: 10000, Message: "Authentication error"}},
		})
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			RecordType: "CNAME",
			APIToken:   "bad-token",
		},
		List: []CandidateNode{
			{Detect: "https://node1.example.com", Value: "target1.com"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err = app.syncCandidateDnsRecords()
	if err == nil {
		t.Fatalf("期望鉴权错误时立即返回错误，但返回了 nil")
	}
}

func TestInitialize_Concurrent(t *testing.T) {
	primaryProbed := make(chan struct{})
	candidateProbed := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "main.example.com" {
			close(primaryProbed)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{ID: "rec-main", Name: name, Content: "target1.com", Type: "CNAME"},
				},
			})
			return
		}
		if name == "candidate.example.com" {
			close(candidateProbed)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{ID: "rec-cand", Name: name, Content: "target1.com", Type: "CNAME"},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			RecordType: "CNAME",
			APIToken:   "token",
		},
		List: []CandidateNode{
			{Detect: "https://candidate.example.com", Value: "target1.com"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	initErrCh := make(chan error, 1)
	go func() {
		initErrCh <- app.Initialize()
	}()

	select {
	case <-primaryProbed:
	case <-time.After(2 * time.Second):
		t.Fatal("超时: primary 未被探测")
	}

	select {
	case <-candidateProbed:
	case <-time.After(2 * time.Second):
		t.Fatal("超时: candidate 未被探测")
	}

	select {
	case err := <-initErrCh:
		if err != nil {
			t.Fatalf("Initialize 期望成功，但返回错误: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("超时: Initialize 未能按时完成")
	}

	if app.dnsRecordID != "rec-main" {
		t.Errorf("dnsRecordID 期望为 rec-main, 实际为 %s", app.dnsRecordID)
	}
	if app.activeIndex != 0 {
		t.Errorf("activeIndex 期望为 0, 实际为 %d", app.activeIndex)
	}
}

func TestParseYAML_JSONFastPath(t *testing.T) {
	jsonContent := `{"cf": {"zone_id": "zone-123", "record_name": "test.com"}, "probe_interval": 10}`
	m, err := parseYAML([]byte(jsonContent))
	if err != nil {
		t.Fatalf("parseYAML 解析 JSON 失败: %v", err)
	}
	cf, ok := m["cf"].(map[string]any)
	if !ok || cf["zone_id"] != "zone-123" {
		t.Fatalf("解析得到的 zone_id 不符合预期: %v", m)
	}
}

func TestParseYAML_TabIndentation(t *testing.T) {
	yamlWithTabs := "cf:\n\tzone_id: zone-tab\n\trecord_name: tab.example.com\nlist:\n\t- detect: http://tab.example.com\n\t  value: 1.1.1.1\n"
	m, err := parseYAML([]byte(yamlWithTabs))
	if err != nil {
		t.Fatalf("parseYAML 解析含 tab 失败: %v", err)
	}
	cf, ok := m["cf"].(map[string]any)
	if !ok || cf["zone_id"] != "zone-tab" {
		t.Fatalf("zone_id 解析不符合预期: %v", m)
	}
}

func TestInitPrimaryRecord_NotFoundExitsImmediately(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(CFResponse{
			Success: true,
			Result:  []DnsRecord{},
		})
	}))
	defer server.Close()

	cfg := &Config{
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "notfound.example.com",
			RecordType: "A",
			APIToken:   "token",
		},
		List: []CandidateNode{
			{Detect: "http://example.com", Value: "1.1.1.1"},
		},
	}
	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	done := make(chan error, 1)
	go func() {
		done <- app.initPrimaryRecord()
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrRecordNotFound) {
			t.Fatalf("期望 ErrRecordNotFound, 实际: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("initPrimaryRecord 在 ErrRecordNotFound 时未立即退出，发生死循环或超时")
	}
}

func TestSyncCandidateDnsRecords_TypeInferenceAndPreserveSettings(t *testing.T) {
	var patchedBody map[string]any
	var queriedType string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/dns_records") {
			queriedType = r.URL.Query().Get("type")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{
						ID:      "rec-node-ipv4",
						Name:    "node-ipv4.example.com",
						Type:    "A",
						Content: "1.2.3.4",
						TTL:     300,
						Proxied: false,
					},
				},
			})
			return
		}
		if r.Method == "PATCH" && strings.Contains(r.URL.Path, "/dns_records/rec-node-ipv4") {
			_ = json.NewDecoder(r.Body).Decode(&patchedBody)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{Success: true})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			RecordType: "CNAME", // 主域名是 CNAME，Proxied 为 true
			APIToken:   "token",
			TTL:        60,
			Proxied:    true,
		},
		List: []CandidateNode{
			// 候选值是 IPv4，推断类型应为 A；且更新时应保留原记录的 TTL=300 和 Proxied=false，而非主域名的 60 和 true
			{Detect: "http://node-ipv4.example.com", Value: "1.2.3.5"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err = app.syncCandidateDnsRecords()
	if err != nil {
		t.Fatalf("syncCandidateDnsRecords 失败: %v", err)
	}

	if queriedType != "A" {
		t.Errorf("查询类型推断错误: 期望 A, 实际为 %s", queriedType)
	}
	if patchedBody["content"] != "1.2.3.5" {
		t.Errorf("更新内容错误: %v", patchedBody["content"])
	}
	// 保留候选节点自身的 TTL=300 和 Proxied=false
	if int(patchedBody["ttl"].(float64)) != 300 {
		t.Errorf("TTL 未保留候选记录自身的值: %v", patchedBody["ttl"])
	}
	if patchedBody["proxied"].(bool) != false {
		t.Errorf("Proxied 未保留候选记录自身的值: %v", patchedBody["proxied"])
	}
}

func TestSyncCandidateDnsRecords_IPEqualSkipUpdate(t *testing.T) {
	var patchCalled bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/dns_records") {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{
						ID:      "rec-node-ipv6",
						Name:    "node-ipv6.example.com",
						Type:    "AAAA",
						Content: "2001:0db8:0000:0000:0000:ff00:0042:8329",
						TTL:     120,
						Proxied: false,
					},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			patchCalled = true
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{Success: true})
			return
		}
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			RecordType: "AAAA",
			APIToken:   "token",
		},
		List: []CandidateNode{
			// IPv6 缩写形式与服务器返回的全写形式 net.ParseIP.Equal 应判定一致，跳过更新
			{Detect: "http://node-ipv6.example.com", Value: "2001:db8::ff00:42:8329"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err = app.syncCandidateDnsRecords()
	if err != nil {
		t.Fatalf("syncCandidateDnsRecords 失败: %v", err)
	}

	if patchCalled {
		t.Errorf("等价 IP 不应触发 PATCH 更新")
	}
}

func TestSyncCandidateDnsRecords_PatchAuthError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.Contains(r.URL.Path, "/dns_records") {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: true,
				Result: []DnsRecord{
					{ID: "rec-1", Name: "node1.example.com", Type: "CNAME", Content: "old.com"},
				},
			})
			return
		}
		if r.Method == "PATCH" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(CFResponse{
				Success: false,
				Errors:  []CFError{{Code: 10000, Message: "Authentication error"}},
			})
			return
		}
	}))
	defer server.Close()

	cfg := &Config{
		SyncCandidateDNS: true,
		CF: CFConfig{
			ZoneID:     "zone-123",
			RecordName: "main.example.com",
			APIToken:   "invalid-token",
		},
		List: []CandidateNode{
			{Detect: "http://node1.example.com", Value: "new.com"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = server.URL

	err = app.syncCandidateDnsRecords()
	if err == nil {
		t.Fatalf("期望 PATCH 鉴权错误返回 error，但得到了 nil")
	}
	if !strings.Contains(err.Error(), "10000") && !strings.Contains(err.Error(), "Authentication") {
		t.Fatalf("返回的错误信息不包含鉴权信息: %v", err)
	}
}

func TestParseSwitchMode(t *testing.T) {
	tests := []struct {
		input       string
		expected    []SwitchStrategy
		expectedStr string
		expectErr   bool
	}{
		{"", []SwitchStrategy{StrategyBalanced, StrategyStability, StrategyLatency, StrategyPriority}, DefaultSwitchMode, false},
		{"   ", []SwitchStrategy{StrategyBalanced, StrategyStability, StrategyLatency, StrategyPriority}, DefaultSwitchMode, false},
		{"priority", []SwitchStrategy{StrategyPriority}, "priority", false},
		{"latency", []SwitchStrategy{StrategyLatency}, "latency", false},
		{"stability", []SwitchStrategy{StrategyStability}, "stability", false},
		{"balanced", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"balanced,priority", []SwitchStrategy{StrategyBalanced, StrategyPriority}, "balanced,priority", false},
		{"balanced > priority", []SwitchStrategy{StrategyBalanced, StrategyPriority}, "balanced,priority", false},
		{"balance", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"score", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"hybrid", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"weighted", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"综合", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"均衡", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"平衡", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"综合评分", []SwitchStrategy{StrategyBalanced}, "balanced", false},
		{"latency,priority", []SwitchStrategy{StrategyLatency, StrategyPriority}, "latency,priority", false},
		{"latency, priority", []SwitchStrategy{StrategyLatency, StrategyPriority}, "latency,priority", false},
		{"latency，priority", []SwitchStrategy{StrategyLatency, StrategyPriority}, "latency,priority", false},
		{"stability > latency -> priority", []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority}, "stability,latency,priority", false},
		{"历史稳定性 > 最低延迟 -> 列表顺序", []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority}, "stability,latency,priority", false},
		{"stable,rtt,order", []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority}, "stability,latency,priority", false},
		{"history,min_latency,list", []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority}, "stability,latency,priority", false},
		{"稳定性,延迟,优先级", []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority}, "stability,latency,priority", false},
		{"latency,latency", []SwitchStrategy{StrategyLatency}, "latency", false},
		{"invalid_strategy", nil, "", true},
		{"latency,invalid", nil, "", true},
	}

	for _, tc := range tests {
		strategies, str, err := parseSwitchMode(tc.input)
		if tc.expectErr {
			if err == nil {
				t.Errorf("输入 %q 期望报错，但成功解析为 %v", tc.input, strategies)
			}
			continue
		}
		if err != nil {
			t.Errorf("输入 %q 意外报错: %v", tc.input, err)
			continue
		}
		if str != tc.expectedStr {
			t.Errorf("输入 %q 规范化字符串期望 %q, 实际 %q", tc.input, tc.expectedStr, str)
		}
		if len(strategies) != len(tc.expected) {
			t.Fatalf("输入 %q 策略长度期望 %d, 实际 %d", tc.input, len(tc.expected), len(strategies))
		}
		for i := range strategies {
			if strategies[i] != tc.expected[i] {
				t.Errorf("输入 %q 策略[%d] 期望 %s, 实际 %s", tc.input, i, tc.expected[i], strategies[i])
			}
		}
	}
}

func TestNodeState_RecordProbeAndStabilityRate(t *testing.T) {
	node := &NodeState{}
	if rate := node.StabilityRate(); rate != 0.0 {
		t.Errorf("空历史期望可用率 0.0, 实际 %f", rate)
	}

	window := 5
	// 记录 3 次成功
	node.RecordProbe(true, window)
	node.RecordProbe(true, window)
	node.RecordProbe(true, window)
	if len(node.History) != 3 {
		t.Fatalf("历史长度期望 3, 实际 %d", len(node.History))
	}
	if rate := node.StabilityRate(); rate != 1.0 {
		t.Errorf("期望可用率 1.0, 实际 %f", rate)
	}

	// 记录 2 次失败
	node.RecordProbe(false, window)
	node.RecordProbe(false, window)
	if len(node.History) != 5 {
		t.Fatalf("历史长度期望 5, 实际 %d", len(node.History))
	}
	if rate := node.StabilityRate(); rate != 0.6 {
		t.Errorf("期望可用率 0.6, 实际 %f", rate)
	}

	// 超过窗口，触发滑动窗口淘汰 (新记录 2 次成功，淘汰最早的 2 次成功)
	node.RecordProbe(true, window)
	node.RecordProbe(true, window)
	if len(node.History) != 5 {
		t.Fatalf("超出窗口长度期望维持在 5, 实际 %d", len(node.History))
	}
	// 当前历史: [true, false, false, true, true] => 3/5 = 0.6
	if rate := node.StabilityRate(); rate != 0.6 {
		t.Errorf("滑动后期望可用率 0.6, 实际 %f", rate)
	}
}

func TestObserveLatency(t *testing.T) {
	t.Run("EWMA", func(t *testing.T) {
		node := &NodeState{}
		node.ObserveLatency(100)
		if node.SmoothedDuration != 100 {
			t.Errorf("首个延迟期望直接赋值 100, 实际 %v", node.SmoothedDuration)
		}
		node.ObserveLatency(200)
		if got := node.SmoothedDuration; math.Abs(got-130) > 1e-9 {
			t.Errorf("期望平滑延迟为 130, 实际 %v", got)
		}
		node.ObserveLatency(-50) // 负值按 0 参与平滑
		if got := node.SmoothedDuration; math.Abs(got-91) > 1e-9 {
			t.Errorf("期望负延迟归零后平滑延迟为 91, 实际 %v", got)
		}
	})

	t.Run("零延迟为有效平滑样本", func(t *testing.T) {
		node := &NodeState{LastDuration: 999}
		node.ObserveLatency(0)
		if node.SmoothedDuration != 0 || !node.SmoothedLatencySet {
			t.Errorf("0ms 期望作为有效样本并标记, 实际 smoothed=%v set=%v", node.SmoothedDuration, node.SmoothedLatencySet)
		}
		if got := node.EffectiveLatency(); got != 0 {
			t.Errorf("已取得 0ms 平滑值时期望返回 0 而非回退 LastDuration, 实际 %v", got)
		}
		node.ObserveLatency(80)
		if got := node.SmoothedDuration; math.Abs(got-24) > 1e-9 {
			t.Errorf("0ms 样本后再次 80ms 期望平滑延迟为 24, 实际 %v", got)
		}
	})

	t.Run("EffectiveLatency 回退 LastDuration", func(t *testing.T) {
		node := &NodeState{LastDuration: 42}
		if got := node.EffectiveLatency(); got != 42 {
			t.Errorf("无平滑值时期望回退 LastDuration 42, 实际 %v", got)
		}
		node.ObserveLatency(55)
		if got := node.EffectiveLatency(); got != 55 {
			t.Errorf("存在平滑值时期望返回 55, 实际 %v", got)
		}
	})
}

func TestApplyProbeResult_Latency(t *testing.T) {
	app := &FailoverApp{cfg: &Config{ProbeCount: 2}}
	node := &NodeState{Status: StatusHealthy}

	app.applyProbeResult(node, probeResult{ok: true, duration: 100})
	if node.SmoothedDuration != 100 {
		t.Errorf("成功探测后期望平滑延迟为 100, 实际 %v", node.SmoothedDuration)
	}
	app.applyProbeResult(node, probeResult{ok: true, duration: 200})
	if got := node.SmoothedDuration; math.Abs(got-130) > 1e-9 {
		t.Errorf("再次成功探测后期望平滑延迟为 130, 实际 %v", got)
	}

	// 失败探测即使耗时异常大也不参与平滑延迟计算
	app.applyProbeResult(node, probeResult{ok: false, duration: 99999, errStr: "请求超时"})
	if got := node.SmoothedDuration; math.Abs(got-130) > 1e-9 {
		t.Errorf("失败探测不应更新平滑延迟, 期望保持 130, 实际 %v", got)
	}
	if node.LastDuration != 99999 {
		t.Errorf("失败探测仍应记录 LastDuration 99999, 实际 %d", node.LastDuration)
	}
	if got := node.EffectiveLatency(); math.Abs(got-130) > 1e-9 {
		t.Errorf("EffectiveLatency 期望使用平滑延迟 130, 实际 %v", got)
	}

	// 从未成功过的节点, 失败探测不会产生平滑延迟
	neverOK := &NodeState{Status: StatusUnknown}
	app.applyProbeResult(neverOK, probeResult{ok: false, duration: 8888, errStr: "连接失败"})
	if neverOK.SmoothedDuration != 0 || neverOK.SmoothedLatencySet {
		t.Errorf("从未成功过的节点期望平滑延迟保持未设置, 实际 smoothed=%v set=%v", neverOK.SmoothedDuration, neverOK.SmoothedLatencySet)
	}

	// 历史成功延迟均为 0ms 时, 单次失败探测耗时不得通过回退污染平滑延迟
	zeroNode := &NodeState{Status: StatusHealthy}
	app.applyProbeResult(zeroNode, probeResult{ok: true, duration: 0})
	app.applyProbeResult(zeroNode, probeResult{ok: false, duration: 4000, errStr: "请求超时"})
	if zeroNode.Status != StatusHealthy {
		t.Fatalf("probe_count=2 下单次失败后节点仍应保持健康, 实际 %s", zeroNode.Status)
	}
	if got := zeroNode.EffectiveLatency(); got != 0 {
		t.Errorf("0ms 成功样本后期望持续使用平滑延迟 0, 实际 %v", got)
	}

	// 故障期间保留平滑延迟, 恢复成功后继续按 EWMA 混合
	recovering := &NodeState{Status: StatusHealthy}
	app.applyProbeResult(recovering, probeResult{ok: true, duration: 100})
	app.applyProbeResult(recovering, probeResult{ok: false, duration: 500, errStr: "请求超时"})
	app.applyProbeResult(recovering, probeResult{ok: false, duration: 500, errStr: "请求超时"})
	if recovering.Status != StatusUnhealthy {
		t.Fatalf("probe_count=2 下连续失败后期望离线, 实际 %s", recovering.Status)
	}
	app.applyProbeResult(recovering, probeResult{ok: true, duration: 300})
	if got := recovering.SmoothedDuration; math.Abs(got-160) > 1e-9 {
		t.Errorf("故障恢复首轮成功后期望平滑延迟为 160, 实际 %v", got)
	}
	if recovering.Status != StatusUnhealthy {
		t.Fatalf("probe_count=2 下首次恢复成功后期望仍离线, 实际 %s", recovering.Status)
	}
	app.applyProbeResult(recovering, probeResult{ok: true, duration: 300})
	if got := recovering.SmoothedDuration; math.Abs(got-202) > 1e-9 {
		t.Errorf("恢复第二轮成功后期望平滑延迟为 202, 实际 %v", got)
	}
	if recovering.Status != StatusHealthy {
		t.Errorf("probe_count=2 下连续两次恢复成功后期望健康, 实际 %s", recovering.Status)
	}
}

func TestComparators(t *testing.T) {
	t.Run("comparePriority", func(t *testing.T) {
		a := &NodeState{Index: 0}
		b := &NodeState{Index: 1}
		if cmp := comparePriority(a, b); cmp >= 0 {
			t.Errorf("期望 a 优于 b, 实际 cmp=%d", cmp)
		}
		if cmp := comparePriority(b, a); cmp <= 0 {
			t.Errorf("期望 b 劣于 a, 实际 cmp=%d", cmp)
		}
		if cmp := comparePriority(a, a); cmp != 0 {
			t.Errorf("期望平局, 实际 cmp=%d", cmp)
		}
	})

	t.Run("compareLatency", func(t *testing.T) {
		a := &NodeState{LastDuration: 20}
		b := &NodeState{LastDuration: 50}
		if cmp := compareLatency(a, b); cmp >= 0 {
			t.Errorf("期望 a 优于 b, 实际 cmp=%d", cmp)
		}
		if cmp := compareLatency(b, a); cmp <= 0 {
			t.Errorf("期望 b 劣于 a, 实际 cmp=%d", cmp)
		}
		if cmp := compareLatency(a, a); cmp != 0 {
			t.Errorf("期望平局, 实际 cmp=%d", cmp)
		}
	})

	t.Run("compareStability", func(t *testing.T) {
		// 1. 可用率不同: 可用率高者胜
		a := &NodeState{History: []bool{true, true, true}}  // 100%
		b := &NodeState{History: []bool{true, false, true}} // 66.7%
		if cmp := compareStability(a, b, 10); cmp >= 0 {
			t.Errorf("期望 a(100%%) 优于 b(66.7%%), 实际 cmp=%d", cmp)
		}

		// 2. 可用率相同 (如均 75%): 历史末尾连续保持正常次数(EventOkStreak)更多者胜
		c := &NodeState{History: []bool{true, true, false, true}} // 3/4=75%, streak=1
		d := &NodeState{History: []bool{false, true, true, true}} // 3/4=75%, streak=3
		if cmp := compareStability(c, d, 10); cmp <= 0 {
			t.Errorf("期望 d(eventStreak=3) 优于 c(eventStreak=1), 实际 cmp=%d", cmp)
		}

		// 3. 可用率与历史末尾连续保持正常次数均相同: 平局
		e := &NodeState{History: []bool{true, true, true}}
		f := &NodeState{History: []bool{true, true, true}}
		if cmp := compareStability(e, f, 30); cmp != 0 {
			t.Errorf("期望历史完全相同表现为平局, 实际 cmp=%d", cmp)
		}

		// 4. 窗口已满且可用率相同: 不再用连续成功次数裁决
		g := &NodeState{History: []bool{true, true, true, false}} // 3/4, streak=0
		h := &NodeState{History: []bool{false, true, true, true}} // 3/4, streak=3
		if cmp := compareStability(g, h, 4); cmp != 0 {
			t.Errorf("期望窗口已满时仅按可用率裁决为平局, 实际 cmp=%d", cmp)
		}
	})

	t.Run("compareBalanced", func(t *testing.T) {
		// 1. 稳定性相同: 低延迟胜出
		fast := &NodeState{LastDuration: 20, History: makeHistory(10, 0)}
		slow := &NodeState{LastDuration: 50, History: makeHistory(10, 0)}
		if cmp := compareBalanced(fast, slow, DefaultStabilityPenalty); cmp >= 0 {
			t.Errorf("期望同稳定性下低延迟的 fast 胜出, 实际 cmp=%d", cmp)
		}

		// 2. 高延迟高稳定 vs 低延迟低稳定: 默认惩罚下低延迟节点评分 140ms 优于稳定节点 150ms
		stable := &NodeState{LastDuration: 150, History: makeHistory(10, 0)}
		flaky := &NodeState{LastDuration: 40, History: makeHistory(28, 2)}
		if cmp := compareBalanced(flaky, stable, DefaultStabilityPenalty); cmp >= 0 {
			t.Errorf("期望默认惩罚下低延迟节点评分更低而胜出, 实际 cmp=%d", cmp)
		}
		// 提高稳定性惩罚后, 稳定节点评分重新占优
		if cmp := compareBalanced(stable, flaky, 20); cmp >= 0 {
			t.Errorf("期望高惩罚下稳定节点胜出, 实际 cmp=%d", cmp)
		}

		// 3. 评分相同 (200ms + 0 vs 50ms + 15ms * 10% * 100 = 200ms): 平局
		tieA := &NodeState{LastDuration: 200, History: makeHistory(10, 0)}
		tieB := &NodeState{LastDuration: 50, History: makeHistory(9, 1)}
		if cmp := compareBalanced(tieA, tieB, DefaultStabilityPenalty); cmp != 0 {
			t.Errorf("期望评分相同返回平局, 实际 cmp=%d", cmp)
		}

		// 4. 平滑延迟优先于 LastDuration: a 的平滑延迟 100ms 劣于 b 的 80ms
		smoothed := &NodeState{LastDuration: 20, SmoothedDuration: 100, SmoothedLatencySet: true, History: makeHistory(10, 0)}
		raw := &NodeState{LastDuration: 80, History: makeHistory(10, 0)}
		if cmp := compareBalanced(smoothed, raw, DefaultStabilityPenalty); cmp <= 0 {
			t.Errorf("期望平滑延迟更高的 smoothed 劣于 raw, 实际 cmp=%d", cmp)
		}
	})

	t.Run("compareNodesWithStrategies_Cascade", func(t *testing.T) {
		strategies := []SwitchStrategy{StrategyLatency, StrategyPriority}
		// 延迟不同时，仅比延迟
		a := &NodeState{Index: 1, LastDuration: 10}
		b := &NodeState{Index: 0, LastDuration: 20}
		if cmp := compareNodesWithStrategies(a, b, strategies, 30, DefaultStabilityPenalty); cmp >= 0 {
			t.Errorf("期望 a 胜出 (较低延迟), 实际 cmp=%d", cmp)
		}

		// 延迟相同时，由第二级 priority 决定
		c := &NodeState{Index: 0, LastDuration: 20}
		d := &NodeState{Index: 1, LastDuration: 20}
		if cmp := compareNodesWithStrategies(c, d, strategies, 30, DefaultStabilityPenalty); cmp >= 0 {
			t.Errorf("期望 c 胜出 (相同延迟，较小索引), 实际 cmp=%d", cmp)
		}

		// 均衡评分相同时，由第二级 priority 决定 (索引 0 的 f 胜出)
		balancedStrategies := []SwitchStrategy{StrategyBalanced, StrategyPriority}
		e := &NodeState{Index: 1, LastDuration: 200, History: makeHistory(10, 0)}
		f := &NodeState{Index: 0, LastDuration: 50, History: makeHistory(9, 1)}
		if cmp := compareNodesWithStrategies(e, f, balancedStrategies, 30, DefaultStabilityPenalty); cmp <= 0 {
			t.Errorf("期望评分平局后由 priority 决定 f 胜出, 实际 cmp=%d", cmp)
		}
	})
}

func TestEvaluateTarget_Modes(t *testing.T) {
	t.Run("AllUnhealthy", func(t *testing.T) {
		app := &FailoverApp{
			cfg: &Config{
				SwitchStrategies: DefaultSwitchStrategies,
				StabilityWindow:  30,
			},
			state: []*NodeState{
				{Index: 0, Status: StatusUnhealthy},
				{Index: 1, Status: StatusUnhealthy},
			},
			activeIndex: -1,
		}
		dec := app.evaluateTarget()
		if dec.TargetIndex != -1 {
			t.Errorf("全不可用节点期望 TargetIndex=-1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("PriorityPreemption", func(t *testing.T) {
		app := &FailoverApp{
			cfg: &Config{
				SwitchStrategies: []SwitchStrategy{StrategyPriority},
			},
			state: []*NodeState{
				{Index: 0, Status: StatusHealthy},
				{Index: 1, Status: StatusHealthy},
			},
			activeIndex: 1, // 当前活跃是 1
		}
		// 节点 0 优先级更高，回切抢占
		dec := app.evaluateTarget()
		if dec.TargetIndex != 0 {
			t.Errorf("期望回切抢占到节点 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("LatencyEqualTieKeepsActive", func(t *testing.T) {
		app := &FailoverApp{
			cfg: &Config{
				SwitchStrategies: []SwitchStrategy{StrategyLatency},
			},
			state: []*NodeState{
				{Index: 0, Status: StatusHealthy, LastDuration: 50},
				{Index: 1, Status: StatusHealthy, LastDuration: 50},
			},
			activeIndex: 1, // 当前活跃是 1，且两者延迟相同
		}
		// 仅配置 latency 且平局时，应保持当前健康节点 1，防止震荡
		dec := app.evaluateTarget()
		if dec.TargetIndex != 1 {
			t.Errorf("期望平局保持活跃节点 1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("LatencyPriorityCascading", func(t *testing.T) {
		app := &FailoverApp{
			cfg: &Config{
				SwitchStrategies: []SwitchStrategy{StrategyLatency, StrategyPriority},
			},
			state: []*NodeState{
				{Index: 0, Status: StatusHealthy, LastDuration: 50},
				{Index: 1, Status: StatusHealthy, LastDuration: 50},
			},
			activeIndex: 1,
		}
		// 延迟相同时，按 priority 决胜负，节点 0 (index 0) 优于节点 1
		dec := app.evaluateTarget()
		if dec.TargetIndex != 0 {
			t.Errorf("期望多级策略决胜负切换到节点 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("StabilityProtectsActive", func(t *testing.T) {
		app := &FailoverApp{
			cfg: &Config{
				SwitchStrategies: []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority},
				StabilityWindow:  30,
			},
			state: []*NodeState{
				// 节点 0 在过往发生过故障，恢复后当前稳定性为 2/3 (66.7%)
				{Index: 0, Status: StatusHealthy, LastDuration: 10, History: []bool{true, false, true}},
				// 节点 1 经历所有变更均保持正常，稳定性为 3/3 (100%)
				{Index: 1, Status: StatusHealthy, LastDuration: 50, History: []bool{true, true, true}},
			},
			activeIndex: 1,
		}

		// 虽然节点 0 延迟更低且列表靠前，但节点 1 历史稳定性更高，因此不发生切换
		dec := app.evaluateTarget()
		if dec.TargetIndex != 1 {
			t.Errorf("期望历史稳定性保护活跃节点 1，但切换到了 %d", dec.TargetIndex)
		}

		// 当节点 0 与节点 1 历史上均保持 100% 稳定时，进入下一级延迟比较，切换到更快的节点 0
		app.state[0].History = []bool{true, true, true}
		dec2 := app.evaluateTarget()
		if dec2.TargetIndex != 0 {
			t.Errorf("期望两者均稳定后按延迟切换到节点 0, 实际 %d", dec2.TargetIndex)
		}
	})
}

func TestEvaluateTarget_Balanced(t *testing.T) {
	newApp := func(activeIndex int, strategies []SwitchStrategy, states ...*NodeState) *FailoverApp {
		return &FailoverApp{
			cfg: &Config{
				SwitchStrategies: strategies,
				StabilityWindow:  10,
				StabilityPenalty: DefaultStabilityPenalty,
				BalancedMargin:   DefaultBalancedMargin,
			},
			state:       states,
			activeIndex: activeIndex,
		}
	}
	balancedOnly := []SwitchStrategy{StrategyBalanced}

	t.Run("活跃稳定节点切换到高速候选", func(t *testing.T) {
		// 高速候选评分: 40ms + 15ms * (1-96.7%) * 100 = 90ms <= 150ms * (1-10%) = 135ms
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 150, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 40, History: makeHistory(29, 1)},
		)
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望切换到高速候选 1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("高速节点劣化后回切稳定节点", func(t *testing.T) {
		// 高速候选劣化到 70%: 评分 40ms + 15ms * 30% * 100 = 490ms, 劣于稳定节点 150ms
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 150, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 40, History: makeHistory(7, 3)},
		)
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("高速节点劣化后活跃为稳定节点时应保持 0, 实际 %d", dec.TargetIndex)
		}
		app.activeIndex = 1
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("活跃高速节点劣化后应回切稳定节点 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("评分迟滞阈值", func(t *testing.T) {
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 90, History: makeHistory(10, 0)},
		)
		// 恰好等于迟滞边界 (100ms * (1-10%) = 90ms) 时允许切换
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望评分恰好等于迟滞边界时允许切换, 实际 %d", dec.TargetIndex)
		}
		// 改善 8% 仍在迟滞范围内, 保持活跃节点
		app.state[1].LastDuration = 92
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望候选仅改善 8%% 时保持活跃节点 0, 实际 %d", dec.TargetIndex)
		}
		// 改善 11% 超过迟滞阈值, 切换到候选
		app.state[1].LastDuration = 89
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望候选改善 11%% 时切换到候选 1, 实际 %d", dec.TargetIndex)
		}

		// 活跃节点为高延迟稳定节点, 候选略快但未达迟滞阈值时保持活跃
		appStableActive := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 150, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 140, History: makeHistory(10, 0)},
		)
		if dec := appStableActive.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望候选仅改善 6.7%% 时保持活跃稳定节点 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("迟滞仅作用于均衡裁决", func(t *testing.T) {
		app := newApp(0, []SwitchStrategy{StrategyStability, StrategyBalanced},
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 50, History: []bool{true, false}},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 48, History: []bool{true, true}},
		)
		app.cfg.StabilityPenalty = 0.01
		if app.balancedSwitchAllowed(app.state[1], app.state[0]) {
			t.Fatalf("测试前置条件不成立: 候选评分改善应低于迟滞阈值")
		}
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望稳定性裁决优先于均衡迟滞并切换到候选 1, 实际 %d", dec.TargetIndex)
		}

		// 稳定性平局时由 balanced 裁决, 此时应应用迟滞
		appEqualStability := newApp(0, []SwitchStrategy{StrategyStability, StrategyBalanced},
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: []bool{true, true}},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 92, History: []bool{true, true}},
		)
		if dec := appEqualStability.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望稳定性平局由 balanced 裁决且改善不足迟滞阈值时保持活跃节点 0, 实际 %d", dec.TargetIndex)
		}
		appEqualStability.state[1].LastDuration = 80
		if dec := appEqualStability.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望稳定性平局由 balanced 裁决且改善超过迟滞阈值时切换到候选 1, 实际 %d", dec.TargetIndex)
		}

		// latency 裁决优先于 balanced 时立即切换, 不受迟滞限制
		appLatency := newApp(0, []SwitchStrategy{StrategyLatency, StrategyBalanced},
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 92, History: makeHistory(10, 0)},
		)
		if dec := appLatency.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望 latency 裁决优先于均衡迟滞并切换到候选 1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("组合策略评分平局时由优先级立即裁决", func(t *testing.T) {
		app := newApp(1, []SwitchStrategy{StrategyBalanced, StrategyPriority},
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
		)
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望评分平局由 priority 裁决立即切换到索引更小的候选 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("组合策略先均衡后优先级", func(t *testing.T) {
		app := newApp(1, []SwitchStrategy{StrategyBalanced, StrategyPriority},
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 92, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
		)
		// 候选索引更小但评分仅改善 8%, 仍保持活跃节点
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望评分改善不足迟滞阈值时保持活跃节点 1, 实际 %d", dec.TargetIndex)
		}
		// 候选评分明显超过迟滞阈值, 切换到候选
		app.state[0].LastDuration = 80
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望评分明显超过迟滞阈值时切换到候选 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("默认惩罚按稳定性观测区间权衡", func(t *testing.T) {
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 450, History: []bool{true, true, true, true, true, true, true, false}},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 598, History: makeHistory(30, 0)},
		)
		// 早期单次失败 (87.5%): 450 + 15 * 12.5 = 637.5ms, 598 > 637.5 * 0.9, 保持活跃节点
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望早期单次失败时保持活跃节点 0, 实际 %d", dec.TargetIndex)
		}
		// 持续不稳定 (83.3%): 450 + 15 * 16.7 = 700ms, 598 <= 700 * 0.9, 切换到稳定节点
		app.state[0].History = makeHistory(25, 5)
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望稳定性明显下降时切换到稳定节点 1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("默认策略链应用迟滞并由后续策略裁决", func(t *testing.T) {
		strategies := append([]SwitchStrategy(nil), DefaultSwitchStrategies...)
		app := newApp(0, strategies,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 95, History: makeHistory(10, 0)},
		)
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望候选仅改善 5%% 时保持活跃节点 0, 实际 %d", dec.TargetIndex)
		}
		app.state[1].LastDuration = 90
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望候选改善 10%% 时切换到候选 1, 实际 %d", dec.TargetIndex)
		}

		// 评分相同时由 stability 裁决, 不受 balanced 迟滞限制
		appTie := newApp(1, strategies,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 300, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 150, History: makeHistory(9, 1)},
		)
		// 节点 0: 300ms + 0 = 300ms; 节点 1: 150ms + 15 * 10% = 300ms
		if dec := appTie.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望评分平局由 stability 裁决切换到节点 0, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("按配置的迟滞阈值裁决", func(t *testing.T) {
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 92, History: makeHistory(10, 0)},
		)
		app.cfg.BalancedMargin = 20
		if dec := app.evaluateTarget(); dec.TargetIndex != 0 {
			t.Errorf("期望 20%% 迟滞下候选改善 8%% 时保持活跃节点 0, 实际 %d", dec.TargetIndex)
		}
		app.state[1].LastDuration = 80
		if dec := app.evaluateTarget(); dec.TargetIndex != 1 {
			t.Errorf("期望 20%% 迟滞下候选改善 20%% 时切换到候选 1, 实际 %d", dec.TargetIndex)
		}
	})

	t.Run("活跃节点不健康时不受迟滞限制", func(t *testing.T) {
		app := newApp(0, balancedOnly,
			&NodeState{Index: 0, Status: StatusUnhealthy, LastDuration: 50, History: makeHistory(10, 0)},
			&NodeState{Index: 1, Status: StatusHealthy, LastDuration: 100, History: makeHistory(10, 0)},
			&NodeState{Index: 2, Status: StatusHealthy, LastDuration: 92, History: makeHistory(10, 0)},
		)
		if dec := app.evaluateTarget(); dec.TargetIndex != 2 {
			t.Errorf("活跃节点不健康时应直接选择评分最优的健康候选 2, 实际 %d", dec.TargetIndex)
		}
		for _, s := range app.state {
			s.Status = StatusUnhealthy
		}
		if dec := app.evaluateTarget(); dec.TargetIndex != -1 {
			t.Errorf("全部不健康期望返回 -1, 实际 %d", dec.TargetIndex)
		}
	})
}

func TestFormatNodeSuffix(t *testing.T) {
	appWithStability := &FailoverApp{
		cfg: &Config{
			SwitchStrategies: []SwitchStrategy{StrategyStability, StrategyLatency, StrategyPriority},
		},
	}
	nodeHealthy := &NodeState{
		Status:       StatusHealthy,
		LastDuration: 45,
		History:      []bool{true, true},
	}
	suffix := appWithStability.formatNodeSuffix(nodeHealthy)
	if suffix != "45ms (稳定性 100%)" {
		t.Errorf("期望 '45ms (稳定性 100%%)', 实际 %q", suffix)
	}

	appWithoutStability := &FailoverApp{
		cfg: &Config{
			SwitchStrategies: []SwitchStrategy{StrategyLatency, StrategyPriority},
		},
	}
	suffixNoStab := appWithoutStability.formatNodeSuffix(nodeHealthy)
	if suffixNoStab != "45ms" {
		t.Errorf("期望 '45ms', 实际 %q", suffixNoStab)
	}

	nodeUnhealthy := &NodeState{
		Status:    StatusUnhealthy,
		LastError: "请求超时",
	}
	suffixErr := appWithStability.formatNodeSuffix(nodeUnhealthy)
	if suffixErr != "请求超时" {
		t.Errorf("期望 '请求超时', 实际 %q", suffixErr)
	}
}

func TestFormatNodeSuffix_Balanced(t *testing.T) {
	app := &FailoverApp{
		cfg: &Config{
			SwitchStrategies: []SwitchStrategy{StrategyBalanced},
		},
	}
	node := &NodeState{
		Status:       StatusHealthy,
		LastDuration: 45,
		History:      makeHistory(9, 1),
	}
	// 评分: 45ms + 15ms * (1-90%) * 100 = 195ms
	if suffix := app.formatNodeSuffix(node); suffix != "45ms (稳定性 90%, 评分 195ms)" {
		t.Errorf("期望 '45ms (稳定性 90%%, 评分 195ms)', 实际 %q", suffix)
	}

	// 同时配置 stability 与 balanced 时只展示一份稳定性与评分, 非整数比例保留一位小数
	appBoth := &FailoverApp{
		cfg: &Config{
			SwitchStrategies: []SwitchStrategy{StrategyStability, StrategyBalanced},
		},
	}
	nodeThird := &NodeState{
		Status:       StatusHealthy,
		LastDuration: 30,
		History:      []bool{true, true, false}, // 66.7%
	}
	// 评分: 30ms + 15ms * (1-2/3) * 100 = 530ms
	if suffix := appBoth.formatNodeSuffix(nodeThird); suffix != "30ms (稳定性 66.7%, 评分 530ms)" {
		t.Errorf("期望 '30ms (稳定性 66.7%%, 评分 530ms)', 实际 %q", suffix)
	}

	// 展示延迟使用 LastDuration, 评分计算使用平滑延迟: 60ms + 15ms * 10% * 100 = 210ms
	node.ObserveLatency(60)
	if suffix := app.formatNodeSuffix(node); suffix != "45ms (稳定性 90%, 评分 210ms)" {
		t.Errorf("期望 '45ms (稳定性 90%%, 评分 210ms)', 实际 %q", suffix)
	}
}

func TestLoadConfig_SwitchModeAndWindow(t *testing.T) {
	content := `
switch_mode: "latency, priority"
stability_window: 50
cf:
  record_name: "test.example.com"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if cfg.SwitchMode != "latency,priority" {
		t.Errorf("期望 SwitchMode 为 latency,priority, 实际 %s", cfg.SwitchMode)
	}
	if len(cfg.SwitchStrategies) != 2 || cfg.SwitchStrategies[0] != StrategyLatency || cfg.SwitchStrategies[1] != StrategyPriority {
		t.Errorf("期望 SwitchStrategies 为 [latency, priority], 实际 %v", cfg.SwitchStrategies)
	}
	if cfg.StabilityWindow != 50 {
		t.Errorf("期望 StabilityWindow 为 50, 实际 %d", cfg.StabilityWindow)
	}
}

func TestLoadConfig_DefaultSwitchModeAndWindow(t *testing.T) {
	content := `
cf:
  record_name: "test.example.com"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if cfg.SwitchMode != DefaultSwitchMode {
		t.Errorf("期望默认 SwitchMode 为 %s, 实际 %s", DefaultSwitchMode, cfg.SwitchMode)
	}
	expectedStrategies := []SwitchStrategy{StrategyBalanced, StrategyStability, StrategyLatency, StrategyPriority}
	if len(cfg.SwitchStrategies) != len(expectedStrategies) {
		t.Fatalf("期望默认 SwitchStrategies 为 %v, 实际 %v", expectedStrategies, cfg.SwitchStrategies)
	}
	for i, strat := range expectedStrategies {
		if cfg.SwitchStrategies[i] != strat {
			t.Errorf("期望默认 SwitchStrategies[%d] 为 %s, 实际 %s", i, strat, cfg.SwitchStrategies[i])
		}
	}
	if cfg.StabilityWindow != DefaultStabilityWindow {
		t.Errorf("期望默认 StabilityWindow 为 %d, 实际 %d", DefaultStabilityWindow, cfg.StabilityWindow)
	}
}

func TestLoadConfig_DefaultProbeTimeout(t *testing.T) {
	content := `
cf:
  record_name: "test.example.com"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	cfg, err := loadConfig(writeTempConfigFile(t, content))
	if err != nil {
		t.Fatalf("loadConfig 失败: %v", err)
	}
	if cfg.ProbeTimeout != DefaultProbeTimeout {
		t.Errorf("期望默认 ProbeTimeout 为 %d, 实际 %d", DefaultProbeTimeout, cfg.ProbeTimeout)
	}
	if DefaultProbeTimeout != 8 {
		t.Errorf("期望默认探测超时为 8 秒, 实际 %d", DefaultProbeTimeout)
	}
}

func TestLoadConfig_InvalidSwitchMode(t *testing.T) {
	content := `
switch_mode: "latency,unknown_strategy"
cf:
  record_name: "test.example.com"
`
	path := writeTempConfigFile(t, content)
	_, err := loadConfig(path)
	if err == nil {
		t.Fatalf("期望非法 switch_mode 返回 error")
	}
}

func TestLoadConfig_SwitchModeYAMLList(t *testing.T) {
	content := `
switch_mode:
  - latency
  - priority
cf:
  record_name: "test.example.com"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	path := writeTempConfigFile(t, content)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig 解析 YAML 列表 switch_mode 失败: %v", err)
	}
	if cfg.SwitchMode != "latency,priority" {
		t.Errorf("期望 SwitchMode 为 latency,priority, 实际 %s", cfg.SwitchMode)
	}
	if len(cfg.SwitchStrategies) != 2 || cfg.SwitchStrategies[0] != StrategyLatency || cfg.SwitchStrategies[1] != StrategyPriority {
		t.Errorf("期望 SwitchStrategies 为 [latency, priority], 实际 %v", cfg.SwitchStrategies)
	}
}

func TestLoadConfig_BalancedSettings(t *testing.T) {
	base := `
cf:
  record_name: "test.example.com"
list:
  - detect: "https://node1.example.com"
    value: "target1.com"
`
	t.Run("解析配置字段", func(t *testing.T) {
		content := `
switch_mode: balanced,priority
stability_penalty: 3.5
balanced_margin: 20
` + base
		cfg, err := loadConfig(writeTempConfigFile(t, content))
		if err != nil {
			t.Fatalf("loadConfig 失败: %v", err)
		}
		if cfg.SwitchMode != "balanced,priority" {
			t.Errorf("期望 SwitchMode 为 balanced,priority, 实际 %s", cfg.SwitchMode)
		}
		if len(cfg.SwitchStrategies) != 2 || cfg.SwitchStrategies[0] != StrategyBalanced || cfg.SwitchStrategies[1] != StrategyPriority {
			t.Errorf("期望 SwitchStrategies 为 [balanced, priority], 实际 %v", cfg.SwitchStrategies)
		}
		if cfg.StabilityPenalty != 3.5 {
			t.Errorf("期望 StabilityPenalty 为 3.5, 实际 %v", cfg.StabilityPenalty)
		}
		if cfg.BalancedMargin != 20 {
			t.Errorf("期望 BalancedMargin 为 20, 实际 %v", cfg.BalancedMargin)
		}
	})

	defaults := []struct {
		name        string
		extra       string
		wantPenalty float64
		wantMargin  float64
	}{
		{name: "缺省值", wantPenalty: DefaultStabilityPenalty, wantMargin: DefaultBalancedMargin},
		{name: "稳定性惩罚为零回退默认", extra: "stability_penalty: 0\n", wantPenalty: DefaultStabilityPenalty, wantMargin: DefaultBalancedMargin},
		{name: "稳定性惩罚为负回退默认", extra: "stability_penalty: -1\n", wantPenalty: DefaultStabilityPenalty, wantMargin: DefaultBalancedMargin},
		{name: "迟滞阈值为零回退默认", extra: "balanced_margin: 0\n", wantPenalty: DefaultStabilityPenalty, wantMargin: DefaultBalancedMargin},
		{name: "迟滞阈值等于上限保持", extra: "balanced_margin: 90\n", wantPenalty: DefaultStabilityPenalty, wantMargin: 90},
		{name: "迟滞阈值超过上限截断", extra: "balanced_margin: 200\n", wantPenalty: DefaultStabilityPenalty, wantMargin: 90},
	}
	for _, tc := range defaults {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfig(writeTempConfigFile(t, tc.extra+base))
			if err != nil {
				t.Fatalf("loadConfig 失败: %v", err)
			}
			if cfg.StabilityPenalty != tc.wantPenalty {
				t.Errorf("期望 StabilityPenalty 为 %v, 实际 %v", tc.wantPenalty, cfg.StabilityPenalty)
			}
			if cfg.BalancedMargin != tc.wantMargin {
				t.Errorf("期望 BalancedMargin 为 %v, 实际 %v", tc.wantMargin, cfg.BalancedMargin)
			}
		})
	}
}

func TestFormatNodeSuffix_FloatingPrecision(t *testing.T) {
	app := &FailoverApp{
		cfg: &Config{
			SwitchStrategies: []SwitchStrategy{StrategyStability},
		},
	}

	// 11 次成功，9 次失败 => 11/20 = 55%
	// 在 IEEE 754 浮点下 11/20 * 100 会产生 55.00000000000001
	var history []bool
	for range 11 {
		history = append(history, true)
	}
	for range 9 {
		history = append(history, false)
	}
	node := &NodeState{
		Status:       StatusHealthy,
		LastDuration: 30,
		History:      history,
	}
	suffix := app.formatNodeSuffix(node)
	if suffix != "30ms (稳定性 55%)" {
		t.Errorf("期望 '30ms (稳定性 55%%)', 实际 %q", suffix)
	}
}

func TestHasStabilityStrategy_NilSafe(t *testing.T) {
	var nilApp *FailoverApp
	if nilApp.hasStabilityStrategy() {
		t.Errorf("nil app 期望返回 false")
	}

	appNoCfg := &FailoverApp{}
	if appNoCfg.hasStabilityStrategy() {
		t.Errorf("app with nil cfg 期望返回 false")
	}
}

func TestRunCycle_HistoryOnlyRecordedOnCandidateStatusChange(t *testing.T) {
	var node0Fail atomic.Bool
	node0Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if node0Fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer node0Server.Close()

	node1Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer node1Server.Close()

	cfServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(CFResponse{
			Success: true,
			Result: []DnsRecord{
				{ID: "rec-test", Name: "main.example.com", Content: "target1.com", Type: "CNAME"},
			},
		})
	}))
	defer cfServer.Close()

	cfg := &Config{
		LoopTime:         10,
		ProbeCount:       2,
		ProbeRetry:       1,
		ProbeTimeout:     2,
		StabilityWindow:  10,
		SwitchStrategies: []SwitchStrategy{StrategyStability, StrategyPriority}, // 使用 stability,priority 避免本机回环 0ms/1ms 时钟误差干扰
		SwitchMode:       "stability,priority",
		CF: CFConfig{
			ZoneID:     "zone-test",
			RecordName: "main.example.com",
			RecordType: "CNAME",
			APIToken:   "token",
		},
		List: []CandidateNode{
			{Detect: node0Server.URL, Value: "target0.com"},
			{Detect: node1Server.URL, Value: "target1.com"},
		},
	}

	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.cfBaseURL = cfServer.URL
	app.dnsRecordID = "rec-test"
	app.activeIndex = 0 // 假设初始指向节点 0

	// 1. 第 1 轮探测: 初始探测基线建立 (记录第 1 条测试结果)
	app.RunCycle()
	if len(app.state[0].History) != 1 || len(app.state[1].History) != 1 {
		t.Fatalf("初始探测后各节点期望 History 长度为 1, 实际 [0]=%d, [1]=%d",
			len(app.state[0].History), len(app.state[1].History))
	}
	if !app.state[0].History[0] || !app.state[1].History[0] {
		t.Fatalf("初始探测各节点期望为 true")
	}

	// 2. 第 2~3 轮探测: 正常例行探测，节点健康且无任何候选状态变更
	app.RunCycle()
	app.RunCycle()
	if len(app.state[0].History) != 1 || len(app.state[1].History) != 1 {
		t.Fatalf("无候选状态变更的常规探测中，History 长度应保持为 1 不得递增, 实际 [0]=%d, [1]=%d",
			len(app.state[0].History), len(app.state[1].History))
	}

	// 3. 节点 0 出现故障
	node0Fail.Store(true)

	// 失败第 1 次: probe_count=2，尚未达到阈值，节点 0 状态仍为健康，无变更
	app.RunCycle()
	if len(app.state[0].History) != 1 {
		t.Fatalf("节点 0 失败 1 次尚未翻转状态前，History 长度应保持为 1, 实际 %d", len(app.state[0].History))
	}

	// 失败第 2 次: 达到 probe_count=2，节点 0 翻转为 Unhealthy，触发候选状态变更并切换到节点 1
	app.RunCycle()
	if len(app.state[0].History) != 2 || len(app.state[1].History) != 2 {
		t.Fatalf("节点 0 状态翻转发生候选状态变更后，各节点 History 期望长度为 2, 实际 [0]=%d, [1]=%d",
			len(app.state[0].History), len(app.state[1].History))
	}
	if app.state[0].History[1] != false {
		t.Errorf("节点 0 在故障变更时刻的记录期望为 false")
	}
	if app.state[1].History[1] != true {
		t.Errorf("节点 1 在故障变更时刻的记录期望为 true")
	}
	if app.activeIndex != 1 {
		t.Errorf("期望切换到健康的活跃候选 1, 实际 %d", app.activeIndex)
	}

	// 4. 故障持续期间常规探测，状态保持不变，不递增记录
	app.RunCycle()
	app.RunCycle()
	if len(app.state[0].History) != 2 {
		t.Fatalf("节点 0 持续故障但状态未再度翻转时，History 长度应维持 2, 实际 %d", len(app.state[0].History))
	}

	// 5. 节点 0 恢复正常
	node0Fail.Store(false)

	// 成功第 1 次: probe_count=2，未达就绪阈值，状态仍为 Unhealthy，无变更
	app.RunCycle()
	if len(app.state[0].History) != 2 {
		t.Fatalf("节点 0 成功 1 次尚未恢复健康前，History 长度应维持 2, 实际 %d", len(app.state[0].History))
	}

	// 成功第 2 次: 节点 0 恢复为 StatusHealthy，触发节点状态翻转，写入变更时刻测试结果
	app.RunCycle()
	if len(app.state[0].History) != 3 || len(app.state[1].History) != 3 {
		t.Fatalf("节点 0 恢复健康发生候选状态变更后，History 长度期望为 3, 实际 [0]=%d, [1]=%d",
			len(app.state[0].History), len(app.state[1].History))
	}
	if app.state[0].History[2] != true {
		t.Errorf("节点 0 恢复时刻记录期望为 true")
	}

	// 节点 0 历史记录为 [true, false, true] => 2/3 = 66.7%
	// 节点 1 历史记录为 [true, true, true]   => 3/3 = 100%
	// 在 stability,priority 模式下，节点 1 历史稳定性更高，故保护活跃节点 1，不发生回切抢占
	if app.activeIndex != 1 {
		t.Errorf("刚恢复的节点 0 历史稳定性(66.7%%)劣于持续健康的节点 1(100%%)，期望继续保持活跃节点 1, 实际切到了 %d", app.activeIndex)
	}
}

func TestRunCycle_HistoryAndSmoothedLatency(t *testing.T) {
	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer probeServer.Close()

	cfg := &Config{
		LoopTime:         10,
		ProbeCount:       2,
		ProbeRetry:       1,
		ProbeTimeout:     2,
		StabilityWindow:  10,
		SwitchMode:       "priority",
		SwitchStrategies: []SwitchStrategy{StrategyPriority},
		List:             []CandidateNode{{Detect: probeServer.URL, Value: "target0.com"}},
	}
	app, err := NewFailoverApp(cfg)
	if err != nil {
		t.Fatalf("NewFailoverApp 失败: %v", err)
	}
	app.activeIndex = 0

	app.RunCycle()
	node := app.state[0]
	firstDuration := node.LastDuration
	if firstDuration < 15 {
		t.Fatalf("初始探测 LastDuration 期望 >= 15ms, 实际 %dms", firstDuration)
	}
	if !node.SmoothedLatencySet || node.SmoothedDuration != float64(firstDuration) {
		t.Fatalf("初始探测期望平滑延迟等于首个 LastDuration %d, 实际 smoothed=%v set=%v", firstDuration, node.SmoothedDuration, node.SmoothedLatencySet)
	}
	if len(node.History) != 1 {
		t.Fatalf("初始探测后 History 长度期望 1, 实际 %d", len(node.History))
	}
	firstSmoothed := node.SmoothedDuration

	app.RunCycle()
	if node.LastDuration < 15 {
		t.Errorf("第二轮探测 LastDuration 期望 >= 15ms, 实际 %dms", node.LastDuration)
	}
	expected := firstSmoothed*(1-latencyEWMAAlpha) + float64(node.LastDuration)*latencyEWMAAlpha
	if math.Abs(node.SmoothedDuration-expected) > 1e-6 {
		t.Errorf("第二轮探测期望平滑延迟约 %v, 实际 %v", expected, node.SmoothedDuration)
	}
	if len(node.History) != 1 {
		t.Errorf("常规探测后 History 长度期望保持 1, 实际 %d", len(node.History))
	}
	if app.activeIndex != 0 {
		t.Errorf("单节点期望保持活跃节点 0, 实际 %d", app.activeIndex)
	}
}

func TestBalancedConfig(t *testing.T) {
	t.Run("默认参数补齐", func(t *testing.T) {
		cfg := &Config{}
		app, err := NewFailoverApp(cfg)
		if err != nil {
			t.Fatalf("NewFailoverApp 失败: %v", err)
		}
		if cfg.StabilityPenalty != DefaultStabilityPenalty {
			t.Errorf("期望 StabilityPenalty 默认 %v, 实际 %v", DefaultStabilityPenalty, cfg.StabilityPenalty)
		}
		if cfg.BalancedMargin != DefaultBalancedMargin {
			t.Errorf("期望 BalancedMargin 默认 %v, 实际 %v", DefaultBalancedMargin, cfg.BalancedMargin)
		}
		if cfg.SwitchMode != DefaultSwitchMode || len(cfg.SwitchStrategies) != 4 ||
			cfg.SwitchStrategies[0] != StrategyBalanced || cfg.SwitchStrategies[1] != StrategyStability ||
			cfg.SwitchStrategies[2] != StrategyLatency || cfg.SwitchStrategies[3] != StrategyPriority {
			t.Errorf("期望默认 SwitchMode 为 %s 且 SwitchStrategies 为 [balanced, stability, latency, priority], 实际 mode=%s strategies=%v", DefaultSwitchMode, cfg.SwitchMode, cfg.SwitchStrategies)
		}
		if len(app.state) != 0 || app.activeIndex != -1 {
			t.Errorf("空候选列表期望 state 为空且 activeIndex=-1, 实际 state=%d activeIndex=%d", len(app.state), app.activeIndex)
		}
		if got := app.stabilityPenalty(); got != DefaultStabilityPenalty {
			t.Errorf("期望访问器 stabilityPenalty 返回默认值, 实际 %v", got)
		}
		if got := app.balancedMargin(); got != DefaultBalancedMargin/100 {
			t.Errorf("期望访问器 balancedMargin 返回默认值, 实际 %v", got)
		}
	})

	t.Run("直接构造配置的边界值", func(t *testing.T) {
		cfg := &Config{
			SwitchMode:       "balanced",
			StabilityPenalty: -1,
			BalancedMargin:   200,
		}
		app, err := NewFailoverApp(cfg)
		if err != nil {
			t.Fatalf("NewFailoverApp 失败: %v", err)
		}
		if cfg.SwitchMode != "balanced" || len(cfg.SwitchStrategies) != 1 || cfg.SwitchStrategies[0] != StrategyBalanced {
			t.Errorf("期望解析为 balanced 策略, 实际 SwitchMode=%q, SwitchStrategies=%v", cfg.SwitchMode, cfg.SwitchStrategies)
		}
		if cfg.StabilityPenalty != DefaultStabilityPenalty {
			t.Errorf("期望负惩罚回退默认 %v, 实际 %v", DefaultStabilityPenalty, cfg.StabilityPenalty)
		}
		if cfg.BalancedMargin != 90 {
			t.Errorf("期望迟滞阈值截断为 90, 实际 %v", cfg.BalancedMargin)
		}
		if got := app.balancedMargin(); got != 0.9 {
			t.Errorf("期望访问器 balancedMargin 返回 0.9, 实际 %v", got)
		}
	})
}

func TestBalancedAccessors(t *testing.T) {
	var nilApp *FailoverApp
	if got := nilApp.stabilityPenalty(); got != DefaultStabilityPenalty {
		t.Errorf("nil app stabilityPenalty 期望默认 %v, 实际 %v", DefaultStabilityPenalty, got)
	}
	if got := nilApp.balancedMargin(); got != DefaultBalancedMargin/100 {
		t.Errorf("nil app balancedMargin 期望默认 %v, 实际 %v", DefaultBalancedMargin/100, got)
	}

	appNoCfg := &FailoverApp{}
	if got := appNoCfg.stabilityPenalty(); got != DefaultStabilityPenalty {
		t.Errorf("nil cfg stabilityPenalty 期望默认 %v, 实际 %v", DefaultStabilityPenalty, got)
	}
	if got := appNoCfg.balancedMargin(); got != DefaultBalancedMargin/100 {
		t.Errorf("nil cfg balancedMargin 期望默认 %v, 实际 %v", DefaultBalancedMargin/100, got)
	}

	app := &FailoverApp{cfg: &Config{StabilityPenalty: 3.5, BalancedMargin: 20}}
	if got := app.stabilityPenalty(); got != 3.5 {
		t.Errorf("期望 stabilityPenalty 返回 3.5, 实际 %v", got)
	}
	if got := app.balancedMargin(); got != 0.2 {
		t.Errorf("期望 balancedMargin 返回 0.2, 实际 %v", got)
	}

	appEdge := &FailoverApp{cfg: &Config{StabilityPenalty: -1, BalancedMargin: 200}}
	if got := appEdge.stabilityPenalty(); got != DefaultStabilityPenalty {
		t.Errorf("负惩罚期望回退默认 %v, 实际 %v", DefaultStabilityPenalty, got)
	}
	if got := appEdge.balancedMargin(); got != 0.9 {
		t.Errorf("期望 balancedMargin 截断为 0.9, 实际 %v", got)
	}
}

func TestBalancedStrategyHelpers_NilSafe(t *testing.T) {
	var nilApp *FailoverApp
	if nilApp.hasBalancedStrategy() || nilApp.hasStrategy(StrategyBalanced) {
		t.Errorf("nil app 期望不包含 balanced 策略")
	}

	appNoCfg := &FailoverApp{}
	if appNoCfg.hasBalancedStrategy() || appNoCfg.hasStrategy(StrategyBalanced) {
		t.Errorf("app with nil cfg 期望不包含 balanced 策略")
	}

	app := &FailoverApp{cfg: &Config{SwitchStrategies: []SwitchStrategy{StrategyBalanced, StrategyPriority}}}
	if !app.hasBalancedStrategy() || !app.hasStrategy(StrategyBalanced) {
		t.Errorf("期望包含 balanced 策略")
	}
	if app.hasStabilityStrategy() {
		t.Errorf("未配置 stability 时 hasStabilityStrategy 期望返回 false")
	}
}
