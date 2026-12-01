# VPS 一键初始化设置脚本

版本：`v26.11.29`

## VPS 初始化

以 **root** 在 Debian 10–13 或 Ubuntu 20.04–26.04 LTS 的 VPS / 虚拟机运行，不支持容器：

```bash
apt-get update && apt-get install -y curl &&
  curl -fsSLo install.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/install.sh &&
  bash install.sh
```

安装基础工具并配置时间同步。主机名和 SSH 设置可留空保留；默认不改 SSH 密码登录开关、不升级或清理系统，重启需确认。

- **BBR**：支持时启用 `fq + bbr`；`--no-bbr` 改用 cubic，保留 qdisc。
- **Swap**：内存 ≤512 MiB 分配 512 MiB，513–1024 MiB 分配 1024 MiB，其余分配 2048 MiB。总量不符时用 `/swapfile` 替换现有 Swap（含分区）；`--swap 0` 停用全部 Swap 并移除启动条目及脚本使用的 `/swapfile`。
- **DNS**：使用 `1.1.1.1`、`8.8.8.8`；有 IPv6 时追加 `2606:4700:4700::1111`、`2606:4700:4700::8888`。锁定 `/etc/resolv.conf`、保留 `search/options`，停用 systemd-resolved。可能影响云内网解析；原配置备份在 `/etc/resolv.conf.backup.*`，手动修改前先执行 `chattr -i /etc/resolv.conf`。
- **Fail2ban**：按实际 SSH 端口配置，5 分钟内失败 3 次永久封禁；不能确认端口时不修改。`--no-fail2ban` 跳过配置，不停止已有服务。

`bash install.sh --help` 查看参数；`--non-interactive` 跳过提问，未指定的设置仍按默认值执行。改 SSH 端口前先放行防火墙和安全组，保留原连接并另开连接验证；活动的 SSH socket 端口须由管理员配置。

日志位于 `/var/log/vps-init-*.log`。BBR、Swap、DNS、SSH 和 Fail2ban 失败或中断时尝试恢复当前步骤，不撤销已完成的步骤。请勿并发运行；恢复不完整时保留报出的备份。

## nftables IPv4 端口转发

[`nft-forward.sh`](nft-forward.sh) 独立运行，不随初始化执行。建议 Debian 11+ 或 Ubuntu 22.04 LTS 及更新的 LTS 版本，需 systemd。以 **root** 运行：

```bash
apt-get update && apt-get install -y curl nftables iproute2 &&
  curl -fsSLo nft-forward.sh https://raw.githubusercontent.com/yahuisme/vps-setup/main/nft-forward.sh &&
  bash nft-forward.sh
```

按提示填写本机网卡 IPv4、入口端口、目标 IPv4 和目标端口。云公网 NAT 下填 VPS 网卡地址，不填映射的公网 IP。默认转发 TCP 和 UDP；相同本机地址和入口端口会更新原规则。

```bash
bash nft-forward.sh list
bash nft-forward.sh remove 192.0.2.10 8443  # 换成实际本机地址和入口端口
bash nft-forward.sh --help                 # 查看 add 等命令
```

规则开机自动加载，不覆盖现有防火墙。请选空闲端口、放行云安全组和 `FORWARD` 流量；目标看到的是 VPS 出口地址。添加规则会启用 IPv4 转发，删除不会改动该开关；若其他防火墙清除了规则，可运行 `systemctl start vps-setup-nft-forward.service` 恢复。
