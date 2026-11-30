package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestResolveUpstream(t *testing.T) {
	tests := []struct {
		name          string
		host          string
		target        string
		wantHost      string
		wantDockerHub bool
		wantErr       bool
	}{
		{
			name:          "default custom domain routes to docker hub",
			host:          "docker.mydomain.com",
			target:        "/v2/library/nginx/manifests/latest",
			wantHost:      dockerHub,
			wantDockerHub: true,
		},
		{
			name:          "tailscale ip host routes to docker hub",
			host:          "100.64.0.10:5000",
			target:        "/v2/",
			wantHost:      dockerHub,
			wantDockerHub: true,
		},
		{
			name:          "subdomain prefix routes to ghcr",
			host:          "ghcr.mydomain.com:5000",
			target:        "/v2/owner/app/manifests/latest",
			wantHost:      "ghcr.io",
			wantDockerHub: false,
		},
		{
			name:          "ns docker.io allowed",
			host:          "docker.mydomain.com",
			target:        "/v2/library/alpine/manifests/latest?ns=docker.io",
			wantHost:      dockerHub,
			wantDockerHub: true,
		},
		{
			name:          "ns exact upstream allowed",
			host:          "docker.mydomain.com",
			target:        "/v2/prometheus/prometheus/manifests/latest?ns=quay.io",
			wantHost:      "quay.io",
			wantDockerHub: false,
		},
		{
			name:          "ns short alias allowed",
			host:          "docker.mydomain.com",
			target:        "/v2/owner/repo/manifests/latest?ns=ghcr",
			wantHost:      "ghcr.io",
			wantDockerHub: false,
		},
		{
			name:          "ns k8s.gcr.io allowed",
			host:          "docker.mydomain.com",
			target:        "/v2/pause/manifests/3.9?ns=k8s.gcr.io",
			wantHost:      "k8s.gcr.io",
			wantDockerHub: false,
		},
		{
			name:    "ns arbitrary host blocked",
			host:    "docker.mydomain.com",
			target:  "/v2/test/manifests/latest?ns=evil.com",
			wantErr: true,
		},
		{
			name:    "ns loopback blocked",
			host:    "docker.mydomain.com",
			target:  "/v2/test/manifests/latest?ns=127.0.0.1:8080",
			wantErr: true,
		},
		{
			name:    "ns metadata ip blocked",
			host:    "docker.mydomain.com",
			target:  "/v2/test/manifests/latest?ns=169.254.169.254",
			wantErr: true,
		},
		{
			name:    "ns fake quay prefix blocked",
			host:    "docker.mydomain.com",
			target:  "/v2/test/manifests/latest?ns=quay.evil.com",
			wantErr: true,
		},
		{
			name:          "hubhost allowed upstream",
			host:          "docker.mydomain.com",
			target:        "/v2/?hubhost=ghcr.io",
			wantHost:      "ghcr.io",
			wantDockerHub: false,
		},
		{
			name:          "hubhost subdomain prefix allowed",
			host:          "docker.mydomain.com",
			target:        "/v2/?hubhost=k8s.mydomain.com",
			wantHost:      "registry.k8s.io",
			wantDockerHub: false,
		},
		{
			name:    "hubhost arbitrary host blocked",
			host:    "docker.mydomain.com",
			target:  "/v2/?hubhost=internal.corp",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Host = tc.host
			gotHost, gotDockerHub, err := resolveUpstream(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got host=%q isDockerHub=%v", gotHost, gotDockerHub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotHost != tc.wantHost || gotDockerHub != tc.wantDockerHub {
				t.Fatalf("got (%q, %v), want (%q, %v)", gotHost, gotDockerHub, tc.wantHost, tc.wantDockerHub)
			}
		})
	}
}

func TestIsBlockedIPAndDialControl(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"100.64.0.1",
		"100.127.255.254",
		"169.254.169.254",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"::",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"fc00::1",
		"fe80::1",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isBlockedIP(addr) {
			t.Errorf("expected %s to be blocked", s)
		}
		if err := safeDialControl("tcp", fmt.Sprintf("[%s]:443", s), nil); err == nil {
			t.Errorf("expected safeDialControl to reject %s", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"104.16.123.96",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isBlockedIP(addr) {
			t.Errorf("expected %s to be allowed", s)
		}
		if err := safeDialControl("tcp", fmt.Sprintf("[%s]:443", s), nil); err != nil {
			t.Errorf("expected safeDialControl to allow %s, got %v", s, err)
		}
	}
}

func TestResolveAndValidateRedirect(t *testing.T) {
	base, _ := url.Parse("https://registry-1.docker.io/v2/library/alpine/blobs/sha256:abc")

	allowedCases := []struct {
		loc  string
		want string
	}{
		{"https://production.cloudflare.docker.com/registry-v2/docker/registry/v2/blobs/sha256/abc", "https://production.cloudflare.docker.com/registry-v2/docker/registry/v2/blobs/sha256/abc"},
		{"/v2/other/path", "https://registry-1.docker.io/v2/other/path"},
	}
	for _, tc := range allowedCases {
		got, err := resolveAndValidateRedirect(tc.loc, base)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", tc.loc, err)
		}
		if got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}

	blockedCases := []string{
		"http://production.cloudflare.docker.com/blob",
		"http://169.254.169.254/latest/meta-data/",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1:8080/secret",
		"https://[::ffff:127.0.0.1]/secret",
		"https://100.64.0.5/internal",
		"https://localhost/admin",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://user:pass@cdn.example.com/blob",
		"file:///etc/passwd",
	}
	for _, loc := range blockedCases {
		if got, err := resolveAndValidateRedirect(loc, base); err == nil {
			t.Errorf("expected redirect %q to be blocked, got %q", loc, got)
		}
	}
}

func TestDownloadClientRedirectPolicy(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://cdn.example.com/blob", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=xyz")
	req.Header.Set("X-Forwarded-For", "100.64.0.2")

	prev, _ := http.NewRequest(http.MethodGet, "https://registry-1.docker.io/blob", nil)
	if err := downloadClient.CheckRedirect(req, []*http.Request{prev}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Header.Get("X-Forwarded-For") != "" {
		t.Fatalf("sensitive headers were not stripped on redirect: %v", req.Header)
	}

	httpReq, _ := http.NewRequest(http.MethodGet, "http://cdn.example.com/blob", nil)
	if err := downloadClient.CheckRedirect(httpReq, []*http.Request{prev}); err == nil {
		t.Fatal("expected http redirect to be rejected")
	}

	via := make([]*http.Request, maxRedirectHops)
	if err := downloadClient.CheckRedirect(req, via); err == nil {
		t.Fatal("expected > maxRedirectHops to be rejected")
	}
}

func TestTokenCacheEvictionAndCleanup(t *testing.T) {
	tokenCacheMu.Lock()
	tokenCache = make(map[string]tokenEntry)
	tokenCacheMu.Unlock()

	setCachedToken("repo/valid", "tok-valid", time.Minute)
	tokenCacheMu.Lock()
	tokenCache["repo/expired"] = tokenEntry{token: "tok-expired", expires: time.Now().Add(-time.Second)}
	tokenCacheMu.Unlock()

	if tok, ok := getCachedToken("repo/valid"); !ok || tok != "tok-valid" {
		t.Fatalf("expected valid token hit, got (%q, %v)", tok, ok)
	}
	if _, ok := getCachedToken("repo/expired"); ok {
		t.Fatal("expected expired token miss")
	}

	cleanupExpiredTokens()
	tokenCacheMu.RLock()
	_, expiredStillPresent := tokenCache["repo/expired"]
	tokenCacheMu.RUnlock()
	if expiredStillPresent {
		t.Fatal("expected cleanupExpiredTokens to remove expired entry")
	}

	// Verify bounded size enforcement.
	for i := 0; i < maxTokenCacheSize+50; i++ {
		setCachedToken(fmt.Sprintf("repo/%d", i), "tok", time.Minute+time.Duration(i)*time.Millisecond)
	}
	tokenCacheMu.RLock()
	size := len(tokenCache)
	tokenCacheMu.RUnlock()
	if size > maxTokenCacheSize {
		t.Fatalf("tokenCache exceeded max size: got %d, want <= %d", size, maxTokenCacheSize)
	}
}

func TestHandleRequestRejectsDisallowedUpstream(t *testing.T) {
	for _, target := range []string{
		"/v2/test/manifests/latest?ns=169.254.169.254",
		"/v2/test/manifests/latest?ns=evil.com",
		"/v2/?hubhost=127.0.0.1",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Host = "docker.mydomain.com"
		rr := httptest.NewRecorder()
		handleRequest(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s: got status %d, want %d", target, rr.Code, http.StatusForbidden)
		}
	}
}

func TestHandleV2RepoNamedTokenNotMisrouted(t *testing.T) {
	var hitPath string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"schemaVersion":2}`))
	}))
	defer srv.Close()

	origClient := registryClient
	registryClient = srv.Client()
	defer func() { registryClient = origClient }()

	// Point quay.io in allowedUpstreams? Instead test by hitting handleV2 directly or mocking host transport.
	// Here we verify handleRequest does NOT route /v2/org/token/manifests/latest to handleToken (which hits auth.docker.io).
	req := httptest.NewRequest(http.MethodGet, "/v2/org/token/manifests/latest?ns=ghcr.io", nil)
	req.Header.Set("Authorization", "Bearer user-ghcr-token")
	srvHost := strings.TrimPrefix(srv.URL, "https://")

	origTransport := srv.Client().Transport
	_ = origTransport
	// Re-route target host in test client transport to httptest server.
	testClient := srv.Client()
	baseRT := testClient.Transport
	testClient.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "auth.docker.io" {
			t.Fatalf("unexpected request to auth.docker.io for non-DockerHub upstream: %s", r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer user-ghcr-token" {
			t.Fatalf("client Authorization header was not preserved: %q", r.Header.Get("Authorization"))
		}
		cloned := r.Clone(r.Context())
		cloned.URL.Host = srvHost
		return baseRT.RoundTrip(cloned)
	})
	registryClient = testClient

	rr := httptest.NewRecorder()
	handleRequest(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("got status %d, want 200 (body=%q)", rr.Code, rr.Body.String())
	}
	if hitPath != "/v2/org/token/manifests/latest" {
		t.Fatalf("got upstream path %q, want /v2/org/token/manifests/latest", hitPath)
	}
}

func TestHandleCDNRedirectBlocksInternalAndLeaksNoDetails(t *testing.T) {
	orig := httptest.NewRequest(http.MethodGet, "/v2/library/alpine/blobs/sha256:123", nil)
	rr := httptest.NewRecorder()
	handleCDNRedirect(rr, orig, "http://169.254.169.254/latest/meta-data/")
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("got status %d, want 502", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "169.254.169.254") {
		t.Fatalf("error response leaked target IP: %q", rr.Body.String())
	}
}

func TestParseProxyURLAndSelector(t *testing.T) {
	origProxyURL := upstreamProxyURL
	defer func() { upstreamProxyURL = origProxyURL }()

	for _, raw := range []string{
		"http://192.168.1.2:7890",
		"https://proxy.example.com",
		"socks5://127.0.0.1:1080",
		"socks5h://user:pass@10.0.0.5:1080",
		"192.168.1.2:7890",
	} {
		if _, err := parseProxyURL(raw); err != nil {
			t.Errorf("expected %q to be valid proxy URL, got %v", raw, err)
		}
	}
	if _, err := parseProxyURL("ftp://127.0.0.1:21"); err == nil {
		t.Error("expected ftp proxy scheme to be rejected")
	}

	// Test ALL_PROXY fallback + NO_PROXY
	upstreamProxyURL = nil
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("ALL_PROXY", "socks5://192.168.1.2:1080")
	t.Setenv("NO_PROXY", "127.0.0.1,.internal.example")

	req, _ := http.NewRequest(http.MethodGet, "https://registry-1.docker.io/v2/", nil)
	got, err := proxySelector(req)
	if err != nil || got == nil || got.String() != "socks5://192.168.1.2:1080" {
		t.Fatalf("expected ALL_PROXY fallback, got (%v, %v)", got, err)
	}
	if !isConfiguredProxyAddr("192.168.1.2:1080") {
		t.Fatal("expected 192.168.1.2:1080 to be allowed as configured proxy addr")
	}
	if isConfiguredProxyAddr("192.168.1.99:1080") {
		t.Fatal("expected unconfigured LAN addr to be rejected")
	}

	// Test NO_PROXY exclusion
	noProxyReq, _ := http.NewRequest(http.MethodGet, "https://foo.internal.example/v2/", nil)
	if got, err := proxySelector(noProxyReq); err != nil || got != nil {
		t.Fatalf("expected NO_PROXY to skip proxy, got (%v, %v)", got, err)
	}

	// Test -proxy flag override
	u, _ := parseProxyURL("http://127.0.0.1:7890")
	upstreamProxyURL = u
	got, err = proxySelector(req)
	if err != nil || got == nil || got.String() != "http://127.0.0.1:7890" {
		t.Fatalf("expected -proxy override, got (%v, %v)", got, err)
	}
}

func TestSafeTransportAllowsDialingLocalProxyOnly(t *testing.T) {
	origProxyURL := upstreamProxyURL
	defer func() { upstreamProxyURL = origProxyURL }()

	var proxiedTarget string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			proxiedTarget = r.Host
			http.Error(w, "connect intercepted", http.StatusTeapot)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	u, err := parseProxyURL(proxySrv.URL)
	if err != nil {
		t.Fatalf("parseProxyURL failed: %v", err)
	}
	upstreamProxyURL = u

	client := &http.Client{Transport: newSafeTransport(5 * time.Second)}
	resp, err := client.Get("https://registry-1.docker.io/v2/")
	if err != nil {
		// CONNECT returned 418, which http.Transport treats as proxy error; verify proxy WAS dialed!
		if proxiedTarget == "" {
			t.Fatalf("expected local proxy to be dialed, got error: %v", err)
		}
		return
	}
	resp.Body.Close()
}

func TestRewritePathPrefixUpstream(t *testing.T) {
	tests := []struct {
		path      string
		wantMatch bool
		wantHost  string
		wantHub   bool
		wantPath  string
	}{
		{"/v2/ghcr.io/owner/app/manifests/latest", true, "ghcr.io", false, "/v2/owner/app/manifests/latest"},
		{"/v2/quay.io/prometheus/prometheus/blobs/sha256:abc", true, "quay.io", false, "/v2/prometheus/prometheus/blobs/sha256:abc"},
		{"/v2/registry.k8s.io/pause/manifests/3.9", true, "registry.k8s.io", false, "/v2/pause/manifests/3.9"},
		{"/v2/docker.io/nginx/manifests/latest", true, dockerHub, true, "/v2/nginx/manifests/latest"},
		{"/v2/evil.com/foo/manifests/latest", false, "", false, "/v2/evil.com/foo/manifests/latest"},
		{"/v2/library/nginx/manifests/latest", false, "", false, "/v2/library/nginx/manifests/latest"},
		{"/v2/ghcr/foo/manifests/latest", false, "", false, "/v2/ghcr/foo/manifests/latest"},
	}

	for _, tc := range tests {
		gotPath, gotHost, gotHub, gotMatch := rewritePathPrefixUpstream(tc.path)
		if gotMatch != tc.wantMatch || gotHost != tc.wantHost || gotHub != tc.wantHub || gotPath != tc.wantPath {
			t.Errorf("rewritePathPrefixUpstream(%q) = (%q, %q, %v, %v), want (%q, %q, %v, %v)",
				tc.path, gotPath, gotHost, gotHub, gotMatch, tc.wantPath, tc.wantHost, tc.wantHub, tc.wantMatch)
		}
	}
}

func TestParseBearerChallengeAndAllowedRealm(t *testing.T) {
	realm, service, scope, ok := parseBearerChallenge(`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:owner/app:pull"`)
	if !ok || realm != "https://ghcr.io/token" || service != "ghcr.io" || scope != "repository:owner/app:pull" {
		t.Fatalf("unexpected parse result: ok=%v realm=%q service=%q scope=%q", ok, realm, service, scope)
	}
	if !isAllowedAuthRealm(realm, "ghcr.io") {
		t.Fatal("expected https://ghcr.io/token to be allowed for ghcr.io")
	}
	if isAllowedAuthRealm("http://ghcr.io/token", "ghcr.io") {
		t.Fatal("expected non-HTTPS realm to be rejected")
	}
	if isAllowedAuthRealm("https://evil.com/token", "ghcr.io") {
		t.Fatal("expected untrusted realm host to be rejected")
	}
	if isAllowedAuthRealm("https://127.0.0.1/token", "ghcr.io") {
		t.Fatal("expected internal IP realm to be rejected")
	}
}

func TestHandleV2PathPrefixAndBearerAutoExchange(t *testing.T) {
	tokenCacheMu.Lock()
	tokenCache = make(map[string]tokenEntry)
	tokenCacheMu.Unlock()

	var tokenHits, manifestHits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits++
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"token":"ghcr-anon-tok","expires_in":300}`))
		case "/v2/owner/app/manifests/latest":
			manifestHits++
			if r.Header.Get("Authorization") != "Bearer ghcr-anon-tok" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:owner/app:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"schemaVersion":2}`))
		default:
			t.Fatalf("unexpected upstream path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	origClient := registryClient
	defer func() { registryClient = origClient }()

	srvHost := strings.TrimPrefix(srv.URL, "https://")
	testClient := srv.Client()
	baseRT := testClient.Transport
	testClient.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "ghcr.io" {
			t.Fatalf("expected upstream host ghcr.io, got %q", r.URL.Host)
		}
		cloned := r.Clone(r.Context())
		cloned.URL.Host = srvHost
		return baseRT.RoundTrip(cloned)
	})
	registryClient = testClient

	// 1st pull via IP host + path prefix: /v2/ghcr.io/owner/app/manifests/latest
	req1 := httptest.NewRequest(http.MethodGet, "/v2/ghcr.io/owner/app/manifests/latest", nil)
	req1.Host = "192.168.1.4:5000"
	rr1 := httptest.NewRecorder()
	handleRequest(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200 (body=%q)", rr1.Code, rr1.Body.String())
	}
	if tokenHits != 1 || manifestHits != 2 {
		t.Fatalf("expected tokenHits=1 manifestHits=2, got tokenHits=%d manifestHits=%d", tokenHits, manifestHits)
	}

	// 2nd pull should reuse cached token without hitting /token or getting 401
	req2 := httptest.NewRequest(http.MethodGet, "/v2/ghcr.io/owner/app/manifests/latest", nil)
	req2.Host = "192.168.1.4:5000"
	rr2 := httptest.NewRecorder()
	handleRequest(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("second request status = %d, want 200", rr2.Code)
	}
	if tokenHits != 1 || manifestHits != 3 {
		t.Fatalf("expected cached token reuse (tokenHits=1 manifestHits=3), got tokenHits=%d manifestHits=%d", tokenHits, manifestHits)
	}
}

func TestCopySelectHeadersPreservesMultiAccept(t *testing.T) {
	src := http.Header{}
	src.Add("Accept", "application/vnd.docker.distribution.manifest.v2+json")
	src.Add("Accept", "application/vnd.docker.distribution.manifest.list.v2+json")
	src.Add("Accept", "application/vnd.oci.image.manifest.v1+json")
	src.Add("Accept", "application/vnd.oci.image.index.v1+json")
	src.Set("User-Agent", "docker/27.0.0")

	dst := http.Header{}
	copySelectHeaders(dst, src)

	got := dst.Values("Accept")
	want := src.Values("Accept")
	if len(got) != len(want) {
		t.Fatalf("Accept values count = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Accept[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
