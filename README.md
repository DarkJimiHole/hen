# hen

在 Telegram 里更换动态 IP 机器的 IP，并自动把 [easynftables](https://github.com/DarkJimiHole/easynftables) 中转机上的转发目标改成新 IP。

适合这样的机器：换 IP 的接口只能在机器自己的内网里调用（例如 HighEndNetwork 的 `100.100.101.101:8002/changeip`），换 IP 后 SSH 会断开。

- Telegram 里查询 IP、一键更换 IP
- 每 30 秒巡检一次，服务商自己换了 IP 也会自动同步并通知
- 新 IP 秒级推送到中转机，调用 `nf --set-dest-ip-by-remark` 更新转发规则
- 可选 Cloudflare DDNS
- IP 变化后自动恢复 wg 隧道，并重启指定的服务（例如 komari、哪吒探针，它们的长连接会卡在旧 IP 上）
- 安装像 [wg.sh](https://github.com/DarkJimiHole/wg) 一样傻瓜：自动检测 wg 组网，几乎不用填参数
- 只用 Python 标准库，不改动 easynftables、ippanelbot、ippanelreceiver

## 架构

```
            ┌──────────── C（公网 IP 固定，wg.sh 服务端）───────────┐
            │ hen Bot：Telegram、巡检、DDNS、通知中转机               │
            └──────┬──────────────────────────────┬──────────────────┘
               wg  │                              │ wg
     A（wg.sh 客户端）                       B（wg.sh 客户端）
     hen 落地 agent                          hen 中转 agent → nf → nftables
     → 100.100.101.101:8002/changeip
```

| 角色 | 装在哪 | 作用 |
|---|---|---|
| Bot | C：wg.sh 服务端 | Telegram 交互；每 30 秒问一次落地机的 IP；IP 变了就更新 DDNS、通知中转机 |
| 落地 agent | A：动态 IP 机器 | 通过服务商接口换 IP、查 IP |
| 中转 agent | B：easynftables 中转机 | 按备注把转发规则改成新 IP |

A 和 B 之间不需要互通，所有请求都由 C 发起。agent 只监听本机的 wg 隧道地址，只接受 C 的隧道 IP：WireGuard 保证这个地址只能来自 C 的密钥，所以不需要另外配置密钥。

## 安装

**1. 先用 wg.sh 组网**：C 安装服务端，A、B 分别安装客户端。

**2. 每台机器运行同一条命令，选择对应的角色：**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/DarkJimiHole/hen/main/hen.sh)
```

```
  1) 安装 Bot（C：wg.sh 服务端）
  2) 安装落地 agent（A：动态 IP 机器）
  3) 安装中转 agent（B：easynftables 中转机）
  4) 修改配置
  5) 更新
  6) 查看状态
  7) 查看日志
  8) 重启
  9) 卸载
```

| 角色 | 只需要回答 |
|---|---|
| Bot | Telegram Bot Token、允许的 chat ID；Cloudflare API Token 和 Zone ID（可跳过） |
| 落地 agent | 服务商（HighEndNetwork）、机器名、IP 变化后要重启的服务（自动检测 komari-agent、nezha-agent） |
| 中转 agent | 机器名 |

wg 接口、隧道地址、Bot 的地址、`nf` 路径都自动检测。

**3. 在 Telegram 里给 Bot 发 `/start`**，点「扫描机器」，再到「中转绑定」里给落地机选要同步的备注。

## Telegram 命令

```text
/start      打开主面板
/ip         查询每台落地机当前公网 IP
/change     选择落地机更换 IP
/relay      中转绑定
/relaydel 1 删除中转绑定
/ddns       Cloudflare DDNS
/ddnsdel 1  删除 DDNS 绑定
/scan       扫描 wg 内网里的落地机和中转机
/cancel     取消当前输入
/help       帮助
```

中转绑定按**备注**匹配：选好落地机后，Bot 会列出中转机上的转发规则，并标出当前正指向这台落地机的规则，点一下就绑定这个备注。同一备注的所有规则会一起更新。没有备注的规则不能绑定，请先在 `nf` 里设置备注。

## 管理命令

```bash
sudo hen                  # 菜单
sudo hen install bot      # 或 node / relay
sudo hen config           # 修改配置
sudo hen update           # 更新程序，配置和绑定保留
sudo hen update v0.1.0    # 更新到指定的标签或分支
sudo hen status
sudo hen logs
sudo hen restart
sudo hen uninstall
```

## 管理的文件

- 程序：`/opt/hen/hen.py`
- 管理命令：`/usr/local/bin/hen`
- 配置：`/etc/hen/hen.env`
- Bot 数据（机器列表、绑定）：`/var/lib/hen/state.json`
- systemd 服务：`hen.service`
- 系统用户：`hen`（Bot 用它运行；落地 agent 要执行 `wg set` 和 `systemctl restart`，中转 agent 要调用 `nf`，这两个以 root 运行）

## 注意

- **Bot 要用新的 Telegram Bot Token**，不要和 ippanelbot 共用：同一个 Token 只能有一个程序收消息。
- **easynftables 开了白名单时**，C 的请求会被拦截。安装中转 agent 时会检测，并提示把 C 的隧道 IP 加入手动白名单。
- agent 默认端口 TCP `18731`，只在 wg 接口上监听。本机开了 ufw 时，安装脚本会自动放行 C 的隧道 IP。
- 换 IP 期间落地机会断网约 30 秒。服务商的 NAT 会把已有的连接留在旧 IP 上，所以落地 agent 发现 IP 变化后（Bot 换的或服务商自己换的，每 10 秒检查一次）会把 wg 换到新的本地端口，并重启配置的服务。要修改重启的服务：`sudo hen config`。

## 服务商

目前内置：

| 服务商 | 查询 IP | 更换 IP |
|---|---|---|
| HighEndNetwork | `GET http://100.100.101.101:8002/getip` | `GET http://100.100.101.101:8002/changeip` |

`/changeip` 会阻塞约 33 秒，返回 `{"status":"success","action":"change_ip"}`，不含新 IP；新 IP 从 `/getip` 读取。添加类似的服务商只需在 `hen.py` 的 `PROVIDERS` 里加一项。

## License

Use at your own risk.
