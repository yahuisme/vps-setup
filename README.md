# VPS 一键初始化设置脚本

版本：`v26.12.29`

本仓库提供两个独立脚本。只需端口转发时，直接使用 [nftables IPv4 端口转发](#nftables-ipv4-端口转发)，无需初始化 VPS。

## VPS 初始化

适用于 Debian 10–13 或 Ubuntu 20.04 / 22.04 / 24.04 / 26.04 LTS 的 VPS 或虚拟机，不支持容器。需 Bash、`curl` 和 **root** 权限。

脚本配置基础工具、时间同步、BBR、Swap、DNS 和 SSH 防护。运行前请检查：

- **SSH**：修改端口前先放行防火墙和安全组，保留原连接，确认新端口可以登录后再断开。
- **DNS**：默认停用 systemd-resolved 并锁定 DNS，阻止 DHCP/VPN 自动更新解析服务器，可能影响内网域名。
- **Swap**：总量与目标不符时会替换现有 Swap（含分区）。请先记录原布局。

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/install.sh && bash install.sh
```

查看参数：`bash install.sh --help`。运行日志：`/var/log/vps-init-*.log`。

重复运行时，已安装的基础包不会重复安装。若需安装其他组件或指定 `--upgrade`，仍会更新软件包列表。主机名未变时仍核对 `/etc/hosts`；Fail2ban 配置和运行策略均符合目标时不重启。

## nftables IPv4 端口转发

版本：`v26.12.29`

建议使用 Debian 11+ 或 Ubuntu 22.04 及更新的 LTS 版本。需要 **root** 权限、Bash、systemd、`curl`、`nftables` 和 `iproute2`。

添加转发规则会启用 IPv4 转发，默认同时转发 TCP 和 UDP，规则随系统启动加载。云公网 NAT 环境下，请填写 VPS 网卡上的 IPv4 地址，并在安全组和防火墙放行入口端口及所需的 `FORWARD` 流量。删除最后一条规则不会关闭 IPv4 转发。

```bash
curl -fsSLo nft-forward.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/nft-forward.sh && bash nft-forward.sh
```

- **管理**：执行 `bash nft-forward.sh --help` 查看命令。
- **检查**：执行 `bash nft-forward.sh list` 核对状态。若提示内核规则与保存配置不一致，或 IPv4 转发已关闭，先确认保存的规则正确。
- **恢复**：执行 `systemctl start vps-setup-nft-forward.service`，再用 `list` 复查。无需重启主防火墙。

[隔离测试说明](tests/README.md)
