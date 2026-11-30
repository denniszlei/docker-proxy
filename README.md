# Docker Registry Proxy

自建 Docker Hub 镜像代理服务，部署在可访问 Docker Hub 的海外服务器上，解决国内无法直接拉取 Docker 镜像的问题。

## 功能

- 透明代理 Docker Hub（registry-1.docker.io）的所有 Registry V2 API 请求
- 内部自动处理 auth.docker.io 鉴权，Docker 客户端无需配置认证
- Token 缓存（带过期清理与容量上限），避免重复请求 auth.docker.io
- 上游白名单校验（`ns` / `hubhost`）与连接层防内网 SSRF 拦截
- 官方镜像自动补全 `library/` 前缀
- Blob 下载 CDN 重定向自动跟随（支持多跳）
- 支持多上游仓库路由（quay.io、gcr.io、ghcr.io、registry.k8s.io 等）
- 浏览器访问时展示 Docker Hub 镜像搜索页面
- 爬虫 UA 屏蔽 + nginx 伪装页
- `/health` 健康检查端点，诊断到上游的连通性
- 支持 TLS（HTTPS）与出站代理（`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` 或 `-proxy`）
- 支持后台守护进程模式运行
- 单文件编译，无外部依赖，静态链接

## 编译

需要 Go 1.21+。

```bash
# 本机编译
go build -o docker-proxy .

# 交叉编译 Linux x86-64（用于部署到服务器）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o docker-proxy-linux-amd64 .
```

## 部署

将编译好的二进制上传到海外服务器：

```bash
chmod +x docker-proxy-linux-amd64

# 前台运行（调试用）
./docker-proxy-linux-amd64 -addr :5000

# 后台运行
./docker-proxy-linux-amd64 -d -addr :5000

# 停止
kill $(cat docker-proxy.pid)
```

### 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-addr` | `:5000` | 监听地址 |
| `-tls-cert` | 空 | TLS 证书文件路径（留空则使用 HTTP） |
| `-tls-key` | 空 | TLS 私钥文件路径 |
| `-d` | `false` | 后台守护进程模式 |
| `-log` | `docker-proxy.log` | 日志文件路径（守护进程模式下生效） |
| `-proxy` | 空 | 出站代理地址（如 `http://192.168.1.2:7890` 或 `socks5://192.168.1.2:1080`，未设置时读取环境变量） |

### 使用 Docker 部署（支持 amd64 / arm64）

推送到 `main` 分支或 `v*` tag 后，GitHub Actions 会自动构建多架构镜像并推送至 `ghcr.io/denniszlei/docker-proxy`：

```bash
# 海外服务器直接部署（前置反代同网络时无需 -p）
docker run -d \
  --name docker-proxy \
  --restart unless-stopped \
  -p 127.0.0.1:5000:5000 \
  ghcr.io/denniszlei/docker-proxy:latest

# 国内内网部署 + 走本地/局域网代理（支持 http/https/socks5/socks5h）
docker run -d \
  --name docker-proxy \
  --restart unless-stopped \
  -p 5000:5000 \
  -e HTTP_PROXY=http://192.168.1.2:7890 \
  -e HTTPS_PROXY=http://192.168.1.2:7890 \
  ghcr.io/denniszlei/docker-proxy:latest
```

也可以通过 `ALL_PROXY` 环境变量或 `-proxy` 参数指定（例如 `socks5://192.168.1.2:1080`）。

也可以本地自行构建：

```bash
docker build -t docker-proxy:local .
docker run -d --name docker-proxy -p 127.0.0.1:5000:5000 docker-proxy:local
```

> 若反代与 `docker-proxy` 部署在同一 Docker 网络内，无需在 `docker-proxy` 上暴露 `-p` 端口，反代直接转发至 `docker-proxy:5000` 并透传原始 `Host` 头即可。

### 使用 systemd 管理（推荐）

创建 `/etc/systemd/system/docker-proxy.service`：

```ini
[Unit]
Description=Docker Registry Proxy
After=network.target

[Service]
Type=simple
ExecStart=/opt/docker-proxy/docker-proxy-linux-amd64 -addr :5000
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now docker-proxy
```

## Docker 客户端配置

### 方式一：配置 registry-mirrors（推荐）

编辑 Docker daemon 配置文件 `/etc/docker/daemon.json`：

```json
{
  "registry-mirrors": ["http://你的服务器IP:5000"],
  "insecure-registries": ["你的服务器IP:5000"]
}
```

重启 Docker：

```bash
sudo systemctl daemon-reload
sudo systemctl restart docker
```

验证配置生效：

```bash
docker info | grep -A 5 "Registry Mirrors"
```

之后正常使用 `docker pull` 即可自动走代理：

```bash
docker pull nginx
docker pull ubuntu:22.04
```

> 如果使用 HTTPS（配置了 TLS 证书），则不需要 `insecure-registries`。

### 方式二：直接指定代理地址拉取（Docker Hub 及 GHCR / Quay 等多仓库）

无需修改 `registry-mirrors`（使用 HTTP 时需将 `你的服务器IP:5000` 加入 `insecure-registries`），直接通过代理地址拉取：

```bash
# Docker Hub
docker pull 你的服务器IP:5000/library/nginx:latest
docker pull 你的服务器IP:5000/bitnami/redis:latest

# GHCR / Quay / K8s / GCR（路径第一段写上游域名，代理自动完成鉴权与路由）
docker pull 你的服务器IP:5000/ghcr.io/owner/app:latest
docker pull 你的服务器IP:5000/quay.io/prometheus/prometheus:latest
docker pull 你的服务器IP:5000/registry.k8s.io/pause:3.9
```

拉取后可用 `docker tag` 重命名：

```bash
docker tag 你的服务器IP:5000/library/nginx:latest nginx:latest
```

## 诊断

### 健康检查

访问 `/health` 端点检测代理到上游的连通性：

```bash
curl http://你的服务器IP:5000/health
```

返回示例：

```json
{
  "proxy": "running",
  "listen": ":5000",
  "checks": [
    {"name": "auth.docker.io", "status": "HTTP 200", "latency": "66ms", "detail": "OK"},
    {"name": "registry-1.docker.io", "status": "HTTP 401", "latency": "13ms", "detail": "OK"},
    {"name": "hub.docker.com", "status": "HTTP 200", "latency": "132ms", "detail": "OK"}
  ]
}
```

- `auth.docker.io` → HTTP 200 表示鉴权服务可达
- `registry-1.docker.io` → HTTP 401 表示 Registry 可达（未认证返回 401 是正常的）
- 任何一个显示 `FAIL` 说明服务器无法访问 Docker Hub

### V2 端点测试

```bash
curl http://你的服务器IP:5000/v2/
# 期望: {} （HTTP 200，带 Docker-Distribution-Api-Version 头）
```

### 手动测试镜像拉取

```bash
curl -s http://你的服务器IP:5000/v2/library/alpine/manifests/latest \
  -H "Accept: application/vnd.docker.distribution.manifest.v2+json" | head -20
```

## 支持的上游仓库

默认代理 Docker Hub。通过 `ns` 查询参数或域名前缀路由支持其他仓库：

| 前缀/参数 | 上游 |
|---|---|
| 默认 | registry-1.docker.io |
| `quay` | quay.io |
| `gcr` | gcr.io |
| `k8s-gcr` | k8s.gcr.io |
| `k8s` | registry.k8s.io |
| `ghcr` | ghcr.io |
| `cloudsmith` | docker.cloudsmith.io |
| `nvcr` | nvcr.io |

## 架构

```
Docker Client (国内)
    │
    │  docker pull nginx
    │
    ▼
Docker Proxy (海外 VPS :5000)
    │
    ├─→ auth.docker.io   (获取 token，带缓存)
    │
    ├─→ registry-1.docker.io  (拉取 manifest)
    │
    └─→ CDN / S3  (跟随重定向，下载 blob)
    │
    ▼
Docker Client 收到镜像数据
```

## License

MIT
