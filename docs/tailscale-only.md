# 只用 Tailscale 内网跑网关

`gembridge up` 默认用 `--tunnel auto`，会先开 Tailscale Funnel，Funnel 不可用时改走 cloudflared 临时隧道。两种方式都会把本机 8787 端口发布到公网，任何人都能连到 `/mcp`。OAuth 还在，但入口已经摆在公网上了。Power 模式下 shell 就是本机用户权限，入口暴露的代价比看着大。

下面的做法改启动方式，不动代码：关掉 Funnel，改用 `tailscale serve`，只对同一个 tailnet 开放。

## 做法

```bash
tailscale funnel off
tailscale serve --bg --https=443 http://127.0.0.1:8787
```

网关启动时加 `--tunnel none`，不要用默认的 auto：

```bash
gembridge up --workspace ~/muse --tunnel none
```

serve 的配置存在 tailscaled 的状态里，重启后还在。以后每次启动网关都照样加 `--tunnel none`。如果 serve 配置丢了，把上面那条 serve 命令再跑一遍。

## 检查

```bash
tailscale serve status
```

输出里应该显示 `(tailnet only)`，不能出现 Funnel on。公网连 `https://<主机名>.<tailnet>.ts.net/mcp` 应该连不上；同一 tailnet 里访问，没带 token 会返回 401，说明内网通了，鉴权还在。

## 为什么不用 auto

auto 在 Funnel 失效时会悄悄改走 cloudflared 公网隧道，启动时不会报错。只想走内网的话，显式传 `--tunnel none`，再用 serve 发布，公网入口就不存在了。
