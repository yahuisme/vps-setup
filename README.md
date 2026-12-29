# VPS 一键初始化设置脚本

版本：`v26.12.29`

只需转发端口？直接使用 [nftables IPv4 端口转发](#nftables-ipv4-端口转发)，无需初始化 VPS。

## VPS 初始化

适用于 Debian 10–13 或 Ubuntu 20.04 / 22.04 / 24.04 / 26.04 LTS 的 VPS 或虚拟机，不支持容器。请以 **root** 在交互终端运行，需 Bash 和 `curl`。

脚本安装基础工具，配置时间同步、BBR、Swap、DNS 和 SSH 防护。运行前请确认：

- **SSH**：改端口前先放行防火墙和安全组中的新端口。保留原连接，另开终端确认能通过新端口登录后再断开。若 SSH 由 `ssh.socket` 或 `sshd.socket` 监听，请自行配置端口。
- **DNS**：脚本会停用 systemd-resolved 并锁定 DNS。DHCP/VPN 无法自动更新 DNS，内网域名可能无法解析。
- **Swap**：总量与目标不符时会替换现有 Swap（含分区）。请先记录原布局。

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/install.sh && bash install.sh
```

核对配置摘要后再确认。使用 `--non-interactive` 会跳过确认，按默认值和指定参数执行完整初始化。

查看参数：`bash install.sh --help`。运行日志：`/var/log/vps-init-*.log`。

## nftables IPv4 端口转发

版本：`v26.12.29`

建议使用 Debian 11+ 或 Ubuntu 22.04 及更新的 LTS 版本。请以 **root** 运行，需 Bash、systemd、`curl`、`nftables`、`iproute2` 和 `flock`。

本机 IPv4 填 VPS 网卡上的地址。云公网 NAT 环境下，通常是内网地址，而非映射的公网地址。目标 IPv4 必须属于另一台主机。

```bash
curl -fsSLo nft-forward.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/nft-forward.sh && bash nft-forward.sh
```

按提示输入地址、端口和协议。默认转发 TCP 和 UDP；本机地址和入口端口相同的规则会被更新。添加规则会启用 IPv4 转发并设置开机加载，删除最后一条规则不会关闭转发。

转发规则不会替你放行端口。请在安全组和防火墙放行入口端口，并确认 `FORWARD` 链允许转发。

检查状态：`bash nft-forward.sh list`。查看参数：`bash nft-forward.sh --help`。

[隔离测试说明](tests/README.md)
