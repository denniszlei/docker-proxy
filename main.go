package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// --- config ---

var (
	listenAddr        string
	tlsCert           string
	tlsKey            string
	daemonize         bool
	logFile           string
	upstreamProxyFlag string
	upstreamProxyURL  *url.URL
)

const (
	dockerHub            = "registry-1.docker.io"
	authURL              = "https://auth.docker.io"
	maxTokenCacheSize    = 1024
	tokenCleanupInterval = time.Minute
	maxRedirectHops      = 10
)

var routes = map[string]string{
	"quay":       "quay.io",
	"gcr":        "gcr.io",
	"k8s-gcr":    "k8s.gcr.io",
	"k8s":        "registry.k8s.io",
	"ghcr":       "ghcr.io",
	"cloudsmith": "docker.cloudsmith.io",
	"nvcr":       "nvcr.io",
}

var allowedUpstreams = buildAllowedUpstreams()

func buildAllowedUpstreams() map[string]string {
	m := map[string]string{
		"docker.io":            dockerHub,
		"registry-1.docker.io": dockerHub,
	}
	for _, v := range routes {
		m[v] = v
	}
	return m
}

var blockedUAs = []string{"netcraft"}

var errBlockedAddress = errors.New("blocked non-public address")

var blockedCIDRs = mustParseCIDRs(
	"0.0.0.0/8",       // "This" network
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // RFC 6598 CGNAT (Tailscale, etc.)
	"127.0.0.0/8",     // IPv4 loopback
	"169.254.0.0/16",  // Link-local / Cloud metadata
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved / Broadcast
	"::/128",          // IPv6 unspecified
	"::1/128",         // IPv6 loopback
	"64:ff9b::/96",    // NAT64
	"64:ff9b:1::/48",  // Local-use NAT64
	"100::/64",        // Discard-Only
	"2001::/32",       // Teredo
	"2001:db8::/32",   // Documentation
	"fc00::/7",        // Unique local (ULA)
	"fe80::/10",       // Link-local
	"ff00::/8",        // Multicast
)

func mustParseCIDRs(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// --- regex ---

var (
	v2ShortPathRegex = regexp.MustCompile(`^/v2/[^/]+/[^/]+/[^/]+$`)
	v2LibraryRegex   = regexp.MustCompile(`^/v2/library`)
	repoExtractRegex = regexp.MustCompile(`^/v2/(.+?)(?:/(manifests|blobs|tags)/)`)
	repoExtractList  = regexp.MustCompile(`^/v2/(.+?)/tags/list`)
)

// --- SSRF defense & http clients ---

func isBlockedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return true
	}
	for _, prefix := range blockedCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func safeDialControl(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid dial address: %w", err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid dial IP: %w", err)
	}
	if isBlockedIP(addr) {
		return errBlockedAddress
	}
	return nil
}

func parseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing proxy host in %q", raw)
	}
	return u, nil
}

func matchesNoProxy(host string) bool {
	noProxy := os.Getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = os.Getenv("no_proxy")
	}
	if noProxy == "" {
		return false
	}
	h := strings.ToLower(host)
	addr, addrErr := netip.ParseAddr(h)
	for _, entry := range strings.Split(noProxy, ",") {
		p := strings.TrimSpace(strings.ToLower(entry))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if prefix, err := netip.ParsePrefix(p); err == nil && addrErr == nil && prefix.Contains(addr.Unmap()) {
			return true
		}
		if pIP, err := netip.ParseAddr(p); err == nil && addrErr == nil && pIP.Unmap() == addr.Unmap() {
			return true
		}
		pNoPort := stripPortAndLower(p)
		if h == pNoPort {
			return true
		}
		if strings.HasPrefix(pNoPort, ".") && strings.HasSuffix(h, pNoPort) {
			return true
		}
		if !strings.HasPrefix(pNoPort, ".") && strings.HasSuffix(h, "."+pNoPort) {
			return true
		}
	}
	return false
}

func proxySelector(req *http.Request) (*url.URL, error) {
	if upstreamProxyURL != nil {
		if matchesNoProxy(req.URL.Hostname()) {
			return nil, nil
		}
		return upstreamProxyURL, nil
	}
	u, err := http.ProxyFromEnvironment(req)
	if err != nil || u != nil {
		return u, err
	}
	allProxy := os.Getenv("ALL_PROXY")
	if allProxy == "" {
		allProxy = os.Getenv("all_proxy")
	}
	if allProxy == "" || matchesNoProxy(req.URL.Hostname()) {
		return nil, nil
	}
	return parseProxyURL(allProxy)
}

func canonicalProxyAddr(u *url.URL) string {
	if u == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func isConfiguredProxyAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	norm := net.JoinHostPort(strings.ToLower(host), port)

	if upstreamProxyURL != nil && canonicalProxyAddr(upstreamProxyURL) == norm {
		return true
	}
	for _, envKey := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if val := os.Getenv(envKey); val != "" {
			if u, err := parseProxyURL(val); err == nil && canonicalProxyAddr(u) == norm {
				return true
			}
		}
	}
	return false
}

func newSafeTransport(responseHeaderTimeout time.Duration) *http.Transport {
	safeDialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   safeDialControl,
	}
	proxyDialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy: proxySelector,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if isConfiguredProxyAddr(addr) {
				return proxyDialer.DialContext(ctx, network, addr)
			}
			return safeDialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
}

var registryClient = &http.Client{
	Timeout:   300 * time.Second,
	Transport: newSafeTransport(60 * time.Second),
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var downloadClient = &http.Client{
	Timeout:   600 * time.Second,
	Transport: newSafeTransport(120 * time.Second),
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirectHops {
			return errors.New("stopped after too many redirects")
		}
		if err := validateExternalHTTPSURL(req.URL); err != nil {
			return err
		}
		stripSensitiveProxyHeaders(req.Header)
		return nil
	},
}

func validateExternalHTTPSURL(u *url.URL) error {
	if u == nil {
		return errors.New("empty URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("disallowed URL scheme: %s", u.Scheme)
	}
	if u.User != nil {
		return errors.New("URL userinfo is not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("missing URL host")
	}
	hostLower := strings.ToLower(host)
	if hostLower == "localhost" || strings.HasSuffix(hostLower, ".localhost") ||
		strings.HasSuffix(hostLower, ".local") || strings.HasSuffix(hostLower, ".internal") {
		return errBlockedAddress
	}
	if addr, err := netip.ParseAddr(host); err == nil && isBlockedIP(addr) {
		return errBlockedAddress
	}
	return nil
}

func resolveAndValidateRedirect(rawLocation string, base *url.URL) (string, error) {
	u, err := url.Parse(rawLocation)
	if err != nil {
		return "", fmt.Errorf("invalid redirect URL: %w", err)
	}
	if !u.IsAbs() {
		if base == nil {
			return "", errors.New("relative redirect without base URL")
		}
		u = base.ResolveReference(u)
	}
	if err := validateExternalHTTPSURL(u); err != nil {
		return "", err
	}
	return u.String(), nil
}

// --- token cache ---

type tokenEntry struct {
	token   string
	expires time.Time
}

var (
	tokenCacheMu sync.RWMutex
	tokenCache   = make(map[string]tokenEntry)
)

func getCachedToken(repo string) (string, bool) {
	tokenCacheMu.RLock()
	defer tokenCacheMu.RUnlock()
	if e, ok := tokenCache[repo]; ok && time.Now().Before(e.expires) {
		return e.token, true
	}
	return "", false
}

func setCachedToken(repo, token string, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	now := time.Now()
	tokenCacheMu.Lock()
	defer tokenCacheMu.Unlock()
	if len(tokenCache) >= maxTokenCacheSize {
		pruneTokenCacheLocked(now)
	}
	tokenCache[repo] = tokenEntry{token: token, expires: now.Add(ttl)}
}

func pruneTokenCacheLocked(now time.Time) {
	for k, e := range tokenCache {
		if !now.Before(e.expires) {
			delete(tokenCache, k)
		}
	}
	for len(tokenCache) >= maxTokenCacheSize {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, e := range tokenCache {
			if first || e.expires.Before(oldestExp) {
				oldestKey = k
				oldestExp = e.expires
				first = false
			}
		}
		if first {
			break
		}
		delete(tokenCache, oldestKey)
	}
}

func cleanupExpiredTokens() {
	now := time.Now()
	tokenCacheMu.Lock()
	defer tokenCacheMu.Unlock()
	for k, e := range tokenCache {
		if !now.Before(e.expires) {
			delete(tokenCache, k)
		}
	}
}

func startTokenCacheCleaner(ctx context.Context) {
	ticker := time.NewTicker(tokenCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupExpiredTokens()
		}
	}
}

// --- main ---

func main() {
	flag.StringVar(&listenAddr, "addr", ":5000", "监听地址")
	flag.StringVar(&tlsCert, "tls-cert", "", "TLS 证书路径")
	flag.StringVar(&tlsKey, "tls-key", "", "TLS 私钥路径")
	flag.BoolVar(&daemonize, "d", false, "后台守护进程模式")
	flag.StringVar(&logFile, "log", "docker-proxy.log", "日志文件路径")
	flag.StringVar(&upstreamProxyFlag, "proxy", "", "出站代理地址 (支持 http/https/socks5)")
	flag.Parse()

	if upstreamProxyFlag != "" {
		u, err := parseProxyURL(upstreamProxyFlag)
		if err != nil {
			log.Fatalf("代理地址配置无效: %v", err)
		}
		upstreamProxyURL = u
		log.Printf("已启用出站代理 (-proxy): %s", u.Redacted())
	} else {
		for _, envKey := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
			if val := os.Getenv(envKey); val != "" {
				if u, err := parseProxyURL(val); err == nil {
					log.Printf("已检测到出站代理环境变量 (%s): %s", envKey, u.Redacted())
				} else {
					log.Printf("警告: 出站代理环境变量 %s 格式无效: %v", envKey, err)
				}
				break
			}
		}
	}

	if daemonize {
		runDaemon()
		return
	}
	if os.Getenv("_DOCKER_PROXY_CHILD") == "1" {
		setupLogging()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go startTokenCacheCleaner(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleRequest)

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      600 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		log.Println("正在关闭...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("优雅关闭超时: %v", err)
			server.Close()
		}
	}()

	if tlsCert != "" && tlsKey != "" {
		log.Printf("Docker 代理已启动 (HTTPS) %s\n", listenAddr)
		if err := server.ListenAndServeTLS(tlsCert, tlsKey); err != http.ErrServerClosed {
			log.Fatalf("服务异常: %v", err)
		}
	} else {
		log.Printf("Docker 代理已启动 (HTTP) %s\n", listenAddr)
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatalf("服务异常: %v", err)
		}
	}
}

// --- daemon ---

func runDaemon() {
	var args []string
	for _, a := range os.Args[1:] {
		if a != "-d" {
			args = append(args, a)
		}
	}
	proc, err := os.StartProcess(os.Args[0], append([]string{os.Args[0]}, args...), &os.ProcAttr{
		Dir:   ".",
		Env:   append(os.Environ(), "_DOCKER_PROXY_CHILD=1"),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		log.Fatalf("启动守护进程失败: %v", err)
	}
	fmt.Printf("Docker 代理已在后台启动, PID: %d\n", proc.Pid)
	if f, err := os.Create("docker-proxy.pid"); err == nil {
		fmt.Fprintf(f, "%d\n", proc.Pid)
		f.Close()
	}
	os.Exit(0)
}

func setupLogging() {
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		log.Fatalf("无法打开日志文件: %v", err)
	}
	log.SetOutput(f)
	os.Stdout = f
	os.Stderr = f
}

// --- upstream resolution ---
// Strict whitelist routing: ns param > hubhost param > Host header prefix.

func stripPortAndLower(hostport string) string {
	host := strings.TrimSpace(strings.ToLower(hostport))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func resolveUpstream(r *http.Request) (hubHost string, isDockerHub bool, err error) {
	if ns := r.URL.Query().Get("ns"); ns != "" {
		host := stripPortAndLower(ns)
		if u, ok := allowedUpstreams[host]; ok {
			return u, u == dockerHub, nil
		}
		if u, ok := routes[host]; ok {
			return u, false, nil
		}
		return "", false, fmt.Errorf("disallowed ns upstream: %s", sanitizeLog(ns))
	}

	if hubhost := r.URL.Query().Get("hubhost"); hubhost != "" {
		host := stripPortAndLower(hubhost)
		if u, ok := allowedUpstreams[host]; ok {
			return u, u == dockerHub, nil
		}
		hostTop := strings.Split(host, ".")[0]
		if u, ok := routes[hostTop]; ok {
			return u, false, nil
		}
		return "", false, fmt.Errorf("disallowed hubhost upstream: %s", sanitizeLog(hubhost))
	}

	host := stripPortAndLower(r.Host)
	if u, ok := allowedUpstreams[host]; ok {
		return u, u == dockerHub, nil
	}
	hostTop := strings.Split(host, ".")[0]
	if u, ok := routes[hostTop]; ok {
		return u, false, nil
	}
	return dockerHub, true, nil
}

func isBlockedUA(ua string) bool {
	for _, b := range blockedUAs {
		if strings.Contains(ua, b) {
			return true
		}
	}
	return false
}

// --- main request router ---

func handleRequest(w http.ResponseWriter, r *http.Request) {
	log.Printf("[%s] %s %s%s", sanitizeLog(r.RemoteAddr), sanitizeLog(r.Method), sanitizeLog(r.URL.Path), sanitizeLog(qstr(r)))

	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,TRACE,DELETE,HEAD,OPTIONS")
		w.Header().Set("Access-Control-Max-Age", "1728000")
		w.WriteHeader(http.StatusOK)
		return
	}

	ua := strings.ToLower(r.Header.Get("User-Agent"))
	if isBlockedUA(ua) {
		serveNginxPage(w)
		return
	}

	hubHost, isDockerHub, err := resolveUpstream(r)
	if err != nil {
		log.Printf("拒绝非法上游请求: %v", err)
		http.Error(w, "forbidden upstream", http.StatusForbidden)
		return
	}

	path := r.URL.Path
	isBrowser := strings.Contains(ua, "mozilla")
	isV1Hub := strings.Contains(path, "/v1/search") || strings.Contains(path, "/v1/repositories")

	if isBrowser || isV1Hub {
		handleBrowser(w, r, hubHost, isDockerHub)
		return
	}

	switch {
	case path == "/v2/" || path == "/v2":
		handleV2Ping(w)
	case strings.HasPrefix(path, "/v2/"):
		handleV2(w, r, hubHost, isDockerHub)
	case path == "/token":
		handleToken(w, r)
	case path == "/health":
		handleHealth(w)
	default:
		proxyDirect(w, r, hubHost)
	}
}

// --- browser / search ---

func handleBrowser(w http.ResponseWriter, r *http.Request, hubHost string, isDockerHub bool) {
	path := r.URL.Path

	if path == "/" {
		if isDockerHub {
			serveSearchPage(w)
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintf(w, "Docker Registry Proxy → %s", hubHost)
		}
		return
	}

	if strings.HasPrefix(path, "/v1/") {
		proxyBrowser(w, r, "index.docker.io")
		return
	}

	if isDockerHub {
		if q := r.URL.Query().Get("q"); strings.Contains(q, "library/") && q != "library/" {
			vals := r.URL.Query()
			vals.Set("q", strings.Replace(q, "library/", "", 1))
			r.URL.RawQuery = vals.Encode()
		}
		proxyBrowser(w, r, "hub.docker.com")
		return
	}

	proxyBrowser(w, r, hubHost)
}

func proxyBrowser(w http.ResponseWriter, r *http.Request, host string) {
	target := fmt.Sprintf("https://%s%s", host, r.URL.Path)
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		log.Printf("构造浏览器代理请求失败: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	copyAllHeaders(req.Header, r.Header)
	stripSensitiveProxyHeaders(req.Header)
	req.Header.Set("Host", host)

	resp, err := downloadClient.Do(req)
	if err != nil {
		log.Printf("浏览器代理上游失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	flushResponse(w, resp)
}

// --- /health ---

func handleHealth(w http.ResponseWriter) {
	type checkResult struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		Status  string `json:"status"`
		Latency string `json:"latency"`
		Detail  string `json:"detail,omitempty"`
	}

	checks := []struct {
		name string
		url  string
	}{
		{"auth.docker.io", "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull"},
		{"registry-1.docker.io", "https://registry-1.docker.io/v2/"},
		{"hub.docker.com", "https://hub.docker.com/"},
	}

	var results []checkResult
	for _, c := range checks {
		start := time.Now()
		req, _ := http.NewRequest("GET", c.url, nil)
		req.Header.Set("User-Agent", "docker-proxy/health-check")
		resp, err := registryClient.Do(req)
		elapsed := time.Since(start)

		r := checkResult{
			Name:    c.name,
			URL:     c.url,
			Latency: elapsed.Round(time.Millisecond).String(),
		}
		if err != nil {
			log.Printf("健康检查失败 (%s): %v", c.name, err)
			r.Status = "FAIL"
			r.Detail = "unreachable"
		} else {
			resp.Body.Close()
			r.Status = fmt.Sprintf("HTTP %d", resp.StatusCode)
			if resp.StatusCode < 500 {
				r.Detail = "OK"
			}
		}
		results = append(results, r)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(map[string]any{
		"proxy":  "running",
		"time":   time.Now().Format(time.RFC3339),
		"listen": listenAddr,
		"checks": results,
	})
}

// --- /v2/ ping ---
// Returns 200 directly — proxy handles Docker Hub auth internally.

func handleV2Ping(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

// --- /token ---

func handleToken(w http.ResponseWriter, r *http.Request) {
	target := authURL + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		log.Printf("构造 token 请求失败: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Host", "auth.docker.io")
	copySelectHeaders(req.Header, r.Header)

	resp, err := registryClient.Do(req)
	if err != nil {
		log.Printf("token 代理失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	flushResponse(w, resp)
}

// --- /v2/<name>/... ---

var allowedAuthHosts = map[string]bool{
	"auth.docker.io":        true,
	"auth.quay.io":          true,
	"authn.nvidia.com":      true,
	"accounts.google.com":   true,
	"oauth2.googleapis.com": true,
}

func rewritePathPrefixUpstream(path string) (newPath, hubHost string, isDockerHub, matched bool) {
	trimmed := strings.TrimPrefix(path, "/v2/")
	if trimmed == path {
		return path, "", false, false
	}
	prefix, rest, ok := strings.Cut(trimmed, "/")
	if !ok || rest == "" || !strings.Contains(prefix, ".") {
		return path, "", false, false
	}
	u, exists := allowedUpstreams[strings.ToLower(prefix)]
	if !exists {
		return path, "", false, false
	}
	return "/v2/" + rest, u, u == dockerHub, true
}

func buildV2UpstreamRequest(r *http.Request, hubHost, path, rawQuery, authHeader string) (*http.Request, error) {
	target := fmt.Sprintf("https://%s%s", hubHost, path)
	if rawQuery != "" {
		target += "?" + rawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		return nil, err
	}

	copySelectHeaders(req.Header, r.Header)
	req.Header.Set("Host", hubHost)

	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if v := r.Header.Get("X-Amz-Content-Sha256"); v != "" {
		req.Header.Set("X-Amz-Content-Sha256", v)
	}
	return req, nil
}

func handleV2(w http.ResponseWriter, r *http.Request, hubHost string, isDockerHub bool) {
	path := r.URL.Path
	rawQuery := r.URL.RawQuery

	// 支持通过 IP/默认域名按路径前缀拉取多上游镜像，例如 /v2/ghcr.io/owner/app/manifests/latest
	if isDockerHub && r.URL.Query().Get("ns") == "" && r.URL.Query().Get("hubhost") == "" {
		if newPath, newHost, newIsHub, matched := rewritePathPrefixUpstream(path); matched {
			path = newPath
			hubHost = newHost
			isDockerHub = newIsHub
			log.Printf("路径前缀路由 (%s): %s -> %s", hubHost, sanitizeLog(r.URL.Path), sanitizeLog(path))
		}
	}

	// Worker 逻辑: 如果 query 不含 %2F 但整体含 %3A, 在第一个 %3A 后插入 library%2F
	if isDockerHub && !containsCI(rawQuery, "%2F") {
		fullURI := path
		if rawQuery != "" {
			fullURI += "?" + rawQuery
		}
		if containsCI(fullURI, "%3A") {
			if fixed := fixEncodedLibrary(fullURI); fixed != fullURI {
				if qi := strings.Index(fixed, "?"); qi != -1 {
					path = fixed[:qi]
					rawQuery = fixed[qi+1:]
				} else {
					path = fixed
					rawQuery = ""
				}
				log.Printf("编码修正: %s -> %s", sanitizeLog(r.URL.RequestURI()), sanitizeLog(fixed))
			}
		}
	}

	// Docker Hub 官方镜像自动补 library/ 前缀
	if isDockerHub && v2ShortPathRegex.MatchString(path) && !v2LibraryRegex.MatchString(path) {
		if parts := strings.SplitN(path, "/v2/", 2); len(parts) == 2 {
			path = "/v2/library/" + parts[1]
			log.Printf("补全 library/: %s -> %s", sanitizeLog(r.URL.Path), sanitizeLog(path))
		}
	}

	needsAuth := strings.Contains(path, "/manifests/") ||
		strings.Contains(path, "/blobs/") ||
		strings.Contains(path, "/tags/")

	repo := extractRepo(path)
	clientAuth := r.Header.Get("Authorization")
	authHeader := clientAuth
	if authHeader == "" && needsAuth && repo != "" {
		if isDockerHub {
			if token, err := getToken(repo); err != nil {
				log.Printf("获取 token 失败 (repo=%s): %v", sanitizeLog(repo), err)
			} else if token != "" {
				authHeader = "Bearer " + token
			}
		} else if token, ok := getCachedToken(hubHost + "|" + repo); ok {
			authHeader = "Bearer " + token
		}
	}

	req, err := buildV2UpstreamRequest(r, hubHost, path, rawQuery, authHeader)
	if err != nil {
		log.Printf("构造上游请求失败: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	resp, err := registryClient.Do(req)
	if err != nil {
		log.Printf("上游请求失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	// 非 Docker Hub 上游（如 ghcr.io / quay.io）返回 401 时，自动完成匿名 Bearer 换取并重试一次
	if resp.StatusCode == http.StatusUnauthorized && !isDockerHub && clientAuth == "" &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if realm, service, scope, ok := parseBearerChallenge(resp.Header.Get("WWW-Authenticate")); ok && isAllowedAuthRealm(realm, hubHost) {
			cacheKey := hubHost + "|" + repo
			if repo == "" {
				cacheKey = hubHost + "|scope:" + scope
			}
			if token, tokErr := fetchBearerToken(r.Context(), realm, service, scope, cacheKey); tokErr == nil && token != "" {
				resp.Body.Close()
				retryReq, reqErr := buildV2UpstreamRequest(r, hubHost, path, rawQuery, "Bearer "+token)
				if reqErr != nil {
					log.Printf("构造重试请求失败: %v", reqErr)
					http.Error(w, "internal server error", http.StatusInternalServerError)
					return
				}
				resp, err = registryClient.Do(retryReq)
				if err != nil {
					log.Printf("上游重试请求失败: %v", err)
					http.Error(w, "bad gateway", http.StatusBadGateway)
					return
				}
				req = retryReq
			} else if tokErr != nil {
				log.Printf("上游自动换取 token 失败 (host=%s): %v", sanitizeLog(hubHost), tokErr)
			}
		}
	}
	defer resp.Body.Close()

	if loc := resp.Header.Get("Location"); loc != "" && isRedirectCode(resp.StatusCode) {
		safeLoc, err := resolveAndValidateRedirect(loc, req.URL)
		if err != nil {
			log.Printf("拦截非法重定向 (%s): %v", sanitizeLog(loc), err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		log.Printf("跟随重定向: %s", sanitizeLog(safeLoc))
		handleCDNRedirect(w, r, safeLoc)
		return
	}

	if resp.StatusCode == http.StatusUnauthorized {
		log.Printf("上游 401 (host=%s, path=%s)", sanitizeLog(hubHost), sanitizeLog(path))
	}

	flushResponse(w, resp)
}

// --- CDN redirect (blob download) ---
// Strip sensitive headers, enforce HTTPS + safe dialer on redirects.

func handleCDNRedirect(w http.ResponseWriter, orig *http.Request, location string) {
	u, err := url.Parse(location)
	if err != nil {
		log.Printf("解析重定向 URL 失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	if err := validateExternalHTTPSURL(u); err != nil {
		log.Printf("拦截非法 CDN URL (%s): %v", sanitizeLog(location), err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	req, err := http.NewRequestWithContext(orig.Context(), orig.Method, u.String(), nil)
	if err != nil {
		log.Printf("构造 CDN 请求失败: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	copyAllHeaders(req.Header, orig.Header)
	stripSensitiveProxyHeaders(req.Header)

	resp, err := downloadClient.Do(req)
	if err != nil {
		log.Printf("CDN 下载失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "max-age=1500")
	w.Header().Del("Content-Security-Policy")
	w.Header().Del("Content-Security-Policy-Report-Only")
	w.Header().Del("Clear-Site-Data")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		log.Printf("CDN 响应写入失败: %v", err)
	}
}

// --- fallback proxy ---

func proxyDirect(w http.ResponseWriter, r *http.Request, hubHost string) {
	target := fmt.Sprintf("https://%s%s", hubHost, r.URL.Path)
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		log.Printf("构造直接代理请求失败: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	copySelectHeaders(req.Header, r.Header)
	req.Header.Set("Host", hubHost)
	if auth := r.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if v := r.Header.Get("X-Amz-Content-Sha256"); v != "" {
		req.Header.Set("X-Amz-Content-Sha256", v)
	}

	resp, err := registryClient.Do(req)
	if err != nil {
		log.Printf("直接代理上游失败: %v", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if loc := resp.Header.Get("Location"); loc != "" && isRedirectCode(resp.StatusCode) {
		safeLoc, err := resolveAndValidateRedirect(loc, req.URL)
		if err != nil {
			log.Printf("拦截直接代理非法重定向 (%s): %v", sanitizeLog(loc), err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		handleCDNRedirect(w, r, safeLoc)
		return
	}

	flushResponse(w, resp)
}

// --- token ---

func extractRepo(path string) string {
	if m := repoExtractRegex.FindStringSubmatch(path); len(m) > 1 {
		return m[1]
	}
	if m := repoExtractList.FindStringSubmatch(path); len(m) > 1 {
		return m[1]
	}
	return ""
}

var bearerParamRegex = regexp.MustCompile(`([a-zA-Z0-9_]+)="([^"]*)"`)

func parseBearerChallenge(header string) (realm, service, scope string, ok bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", "", "", false
	}
	for _, m := range bearerParamRegex.FindAllStringSubmatch(trimmed[7:], -1) {
		switch strings.ToLower(m[1]) {
		case "realm":
			realm = m[2]
		case "service":
			service = m[2]
		case "scope":
			scope = m[2]
		}
	}
	if realm == "" {
		return "", "", "", false
	}
	return realm, service, scope, true
}

func isAllowedAuthRealm(realm, hubHost string) bool {
	u, err := url.Parse(realm)
	if err != nil || validateExternalHTTPSURL(u) != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	hub := strings.ToLower(hubHost)
	return h == hub || strings.HasSuffix(h, "."+hub) || allowedAuthHosts[h]
}

func getToken(repo string) (string, error) {
	cacheKey := dockerHub + "|" + repo
	return fetchBearerToken(context.Background(), authURL+"/token", "registry.docker.io", "repository:"+repo+":pull", cacheKey)
}

func fetchBearerToken(ctx context.Context, realm, service, scope, cacheKey string) (string, error) {
	if cacheKey != "" {
		if t, ok := getCachedToken(cacheKey); ok {
			return t, nil
		}
	}

	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "docker-proxy/1.0")

	resp, err := registryClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("auth 请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("读取 token 失败: %w", err)
	}

	var result struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("解析 token 失败: %w", err)
	}
	tok := result.Token
	if tok == "" {
		tok = result.AccessToken
	}
	if tok == "" {
		return "", fmt.Errorf("token 为空 (status=%d)", resp.StatusCode)
	}

	ttl := time.Duration(result.ExpiresIn) * time.Second
	if ttl <= 0 || ttl > 300*time.Second {
		ttl = 250 * time.Second
	} else {
		ttl -= 30 * time.Second
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if cacheKey != "" {
		setCachedToken(cacheKey, tok, ttl)
		log.Printf("token 已缓存 (key=%s, ttl=%s)", sanitizeLog(cacheKey), ttl)
	}
	return tok, nil
}

// --- helpers ---

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func stripSensitiveProxyHeaders(h http.Header) {
	for _, k := range []string{
		"Authorization",
		"Proxy-Authorization",
		"Cookie",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Forwarded-Port",
		"X-Real-Ip",
		"Forwarded",
		"True-Client-Ip",
		"Cf-Connecting-Ip",
		"Connection",
		"Keep-Alive",
		"Proxy-Connection",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func copySelectHeaders(dst, src http.Header) {
	for _, k := range []string{
		"User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
		"Range", "Cache-Control", "If-None-Match", "If-Modified-Since",
	} {
		if vals := src.Values(k); len(vals) > 0 {
			dst.Del(k)
			for _, v := range vals {
				if v != "" {
					dst.Add(k, v)
				}
			}
		}
	}
}

func copyAllHeaders(dst, src http.Header) {
	for k, vv := range src {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func flushResponse(w http.ResponseWriter, resp *http.Response) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		log.Printf("响应写入失败: %v", err)
	}
}

func isRedirectCode(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}

// Worker 逻辑: 当 query 无 %2F 但 URL 有 %3A 时，在第一个 %3A 后面(且后面有 &)插入 library%2F
func fixEncodedLibrary(uri string) string {
	lower := strings.ToLower(uri)
	idx := strings.Index(lower, "%3a")
	if idx == -1 {
		return uri
	}
	rest := uri[idx+3:]
	if strings.Contains(rest, "&") {
		return uri[:idx+3] + "library%2F" + rest
	}
	return uri
}

func containsCI(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func qstr(r *http.Request) string {
	if r.URL.RawQuery != "" {
		return "?" + r.URL.RawQuery
	}
	return ""
}

func sanitizeLog(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// --- pages ---

func serveNginxPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `<!DOCTYPE html>
<html>
<head><title>Welcome to nginx!</title>
<style>body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif;}</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
<p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at <a href="http://nginx.com/">nginx.com</a>.</p>
<p><em>Thank you for using nginx.</em></p>
</body></html>`)
}

func serveSearchPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `<!DOCTYPE html>
<html>
<head>
	<title>Docker Hub 镜像搜索</title>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<style>
	:root {
		--primary-color: #0066ff;
		--primary-dark: #0052cc;
		--gradient-start: #1a90ff;
		--gradient-end: #003eb3;
		--text-color: #ffffff;
		--transition-time: 0.3s;
	}
	* { box-sizing: border-box; margin: 0; padding: 0; }
	body {
		font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
		display: flex; flex-direction: column; justify-content: center; align-items: center;
		min-height: 100vh; margin: 0;
		background: linear-gradient(135deg, var(--gradient-start) 0%, var(--gradient-end) 100%);
		padding: 20px; color: var(--text-color); overflow-x: hidden;
	}
	.container {
		text-align: center; width: 100%; max-width: 800px; padding: 20px; margin: 0 auto;
		display: flex; flex-direction: column; justify-content: center; min-height: 60vh;
		animation: fadeIn 0.8s ease-out;
	}
	@keyframes fadeIn { from { opacity: 0; transform: translateY(20px); } to { opacity: 1; transform: translateY(0); } }
	.logo { margin-bottom: 20px; animation: float 6s ease-in-out infinite; }
	@keyframes float { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-10px); } }
	.logo:hover { transform: scale(1.08) rotate(5deg); }
	.logo svg { filter: drop-shadow(0 5px 15px rgba(0,0,0,0.2)); }
	.title {
		color: var(--text-color); font-size: 2.3em; margin-bottom: 10px;
		text-shadow: 0 2px 10px rgba(0,0,0,0.2); font-weight: 700; letter-spacing: -0.5px;
	}
	.subtitle {
		color: rgba(255,255,255,0.9); font-size: 1.1em; margin-bottom: 25px;
		max-width: 600px; margin-left: auto; margin-right: auto; line-height: 1.4;
	}
	.search-container {
		display: flex; align-items: stretch; width: 100%; max-width: 600px; margin: 0 auto;
		height: 55px; box-shadow: 0 10px 25px rgba(0,0,0,0.15); border-radius: 12px; overflow: hidden;
	}
	#search-input {
		flex: 1; padding: 0 20px; font-size: 16px; border: none; outline: none;
		transition: all var(--transition-time) ease; height: 100%;
	}
	#search-input:focus { padding-left: 25px; }
	#search-button {
		width: 60px; background-color: var(--primary-color); border: none; cursor: pointer;
		transition: all var(--transition-time) ease; height: 100%;
		display: flex; align-items: center; justify-content: center;
	}
	#search-button svg { transition: transform 0.3s ease; stroke: white; }
	#search-button:hover { background-color: var(--primary-dark); }
	#search-button:hover svg { transform: translateX(2px); }
	.tips { color: rgba(255,255,255,0.8); margin-top: 20px; font-size: 0.9em; }
	@media (max-width: 768px) { .title { font-size: 2em; } .search-container { height: 50px; } }
	@media (max-width: 480px) { .title { font-size: 1.7em; } .search-container { height: 45px; } #search-button { width: 50px; } }
	</style>
</head>
<body>
	<div class="container">
		<div class="logo">
			<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 18" fill="#ffffff" width="110" height="85">
				<path d="M23.763 6.886c-.065-.053-.673-.512-1.954-.512-.32 0-.659.03-1.01.087-.248-1.703-1.651-2.533-1.716-2.57l-.345-.2-.227.328a4.596 4.596 0 0 0-.611 1.433c-.23.972-.09 1.884.403 2.666-.596.331-1.546.418-1.744.42H.752a.753.753 0 0 0-.75.749c-.007 1.456.233 2.864.692 4.07.545 1.43 1.355 2.483 2.409 3.13 1.181.725 3.104 1.14 5.276 1.14 1.016 0 2.03-.092 2.93-.266 1.417-.273 2.705-.742 3.826-1.391a10.497 10.497 0 0 0 2.61-2.14c1.252-1.42 1.998-3.005 2.553-4.408.075.003.148.005.221.005 1.371 0 2.215-.55 2.68-1.01.505-.5.685-.998.704-1.053L24 7.076l-.237-.19Z"></path>
				<path d="M2.216 8.075h2.119a.186.186 0 0 0 .185-.186V6a.186.186 0 0 0-.185-.186H2.216A.186.186 0 0 0 2.031 6v1.89c0 .103.083.186.185.186Zm2.92 0h2.118a.185.185 0 0 0 .185-.186V6a.185.185 0 0 0-.185-.186H5.136A.185.185 0 0 0 4.95 6v1.89c0 .103.083.186.186.186Zm2.964 0h2.118a.186.186 0 0 0 .185-.186V6a.186.186 0 0 0-.185-.186H8.1A.185.185 0 0 0 7.914 6v1.89c0 .103.083.186.186.186Zm2.928 0h2.119a.185.185 0 0 0 .185-.186V6a.185.185 0 0 0-.185-.186h-2.119a.186.186 0 0 0-.185.186v1.89c0 .103.083.186.185.186Zm-5.892-2.72h2.118a.185.185 0 0 0 .185-.186V3.28a.186.186 0 0 0-.185-.186H5.136a.186.186 0 0 0-.186.186v1.89c0 .103.083.186.186.186Zm2.964 0h2.118a.186.186 0 0 0 .185-.186V3.28a.186.186 0 0 0-.185-.186H8.1a.186.186 0 0 0-.186.186v1.89c0 .103.083.186.186.186Zm2.928 0h2.119a.185.185 0 0 0 .185-.186V3.28a.186.186 0 0 0-.185-.186h-2.119a.186.186 0 0 0-.185.186v1.89c0 .103.083.186.185.186Zm0-2.72h2.119a.186.186 0 0 0 .185-.186V.56a.185.185 0 0 0-.185-.186h-2.119a.186.186 0 0 0-.185.186v1.89c0 .103.083.186.185.186Zm2.955 5.44h2.118a.185.185 0 0 0 .186-.186V6a.185.185 0 0 0-.186-.186h-2.118a.185.185 0 0 0-.185.186v1.89c0 .103.083.186.185.186Z"></path>
			</svg>
		</div>
		<h1 class="title">Docker Hub 镜像搜索</h1>
		<p class="subtitle">快速查找、下载和部署 Docker 容器镜像</p>
		<div class="search-container">
			<input type="text" id="search-input" placeholder="输入关键词搜索镜像，如: nginx, mysql, redis...">
			<button id="search-button" title="搜索">
				<svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
					<path d="M13 5l7 7-7 7M5 5l7 7-7 7" stroke-linecap="round" stroke-linejoin="round"></path>
				</svg>
			</button>
		</div>
		<p class="tips">Docker Registry Proxy — 自建镜像代理服务</p>
	</div>
	<script>
	function performSearch() {
		const q = document.getElementById('search-input').value;
		if (q) window.location.href = '/search?q=' + encodeURIComponent(q);
	}
	document.getElementById('search-button').addEventListener('click', performSearch);
	document.getElementById('search-input').addEventListener('keypress', function(e) {
		if (e.key === 'Enter') performSearch();
	});
	window.addEventListener('load', function() { document.getElementById('search-input').focus(); });
	</script>
</body>
</html>`)
}
