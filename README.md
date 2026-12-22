# VPS 一键初始化设置脚本

版本：`v26.12.22`

## VPS 初始化

以 **root** 在 Debian 10–13 或 Ubuntu 20.04 / 22.04 / 24.04 / 26.04 LTS 的 VPS 或虚拟机运行（不支持容器），需 `curl`：

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/install.sh && bash install.sh
```

配置基础工具、时间同步、BBR、Swap、DNS 和 SSH 防护。默认锁定 DNS，阻止 DHCP/VPN 自动更新 DNS；Swap 总量不符时会替换现有 Swap（含分区）。修改 SSH 端口前先放行防火墙和安全组，并保留原连接。

重复运行时，基础包齐全则跳过基础包安装；其他组件需安装或指定 `--upgrade` 时仍会更新软件包列表。主机名相同时仍核对 `/etc/hosts`，Fail2ban 配置和运行策略均符合目标时不重启。

参数：`bash install.sh --help`。日志：`/var/log/vps-init-*.log`。

## nftables IPv4 端口转发

版本：`v26.12.18`

独立运行，建议 Debian 11+ 或 Ubuntu 22.04 及更新的 LTS 版本。需 systemd 和 `curl`、`nftables`、`iproute2`，以 **root** 运行：

```bash
curl -fsSLo nft-forward.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/nft-forward.sh && bash nft-forward.sh
```

启用 IPv4 转发，默认转发 TCP 和 UDP，规则开机自动加载。云公网 NAT 下填 VPS 网卡上的 IPv4；入口端口和 `FORWARD` 流量需自行放行。管理命令见 `bash nft-forward.sh --help`。

若内核规则与保存的配置不一致，或系统关闭了 IPv4 转发，`bash nft-forward.sh list` 会提示；运行 `systemctl start vps-setup-nft-forward.service` 恢复，无需重启主防火墙。
