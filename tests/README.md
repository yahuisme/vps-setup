# 隔离维护测试

不要在业务 VPS 上运行测试，也不要直接运行或加载 `install.sh`（包括 `--help`）。测试只提取审读过的函数，将系统路径重定向到私有临时目录，模拟软件包、服务、内核参数、Swap、密码和文件属性操作。`sshd` 和 `fail2ban-client` 仅解析测试配置，不启动服务或执行封禁。

依赖：Bash、Python 3、ShellCheck，以及系统已有的 `openssh-server`、`fail2ban` 配置解析器。

以下命令依赖维护机的 `/opt/test-tools`，不是系统自带命令。先将 `TMPDIR` 设为私有可写目录的绝对路径并导出，再从仓库根目录执行：

```bash
/opt/test-tools/bin/run-bounded-test /opt/test-tools/run-in-repo "$PWD" \
  bash -ec '
    for file in install.sh nft-forward.sh tests/bbr-transaction.sh; do bash -n "$file"; done
    shellcheck -S warning install.sh nft-forward.sh tests/bbr-transaction.sh
    python3 tests/test_nft_forward_list.py
    python3 tests/regression.py
    python3 tests/test_transactions.py
    bash tests/bbr-transaction.sh
  '
```

确认所有测试共享同一个受限的 systemd slice（内存上限不超过 4 GiB，禁用 Swap），最多并行两个任务。

- `regression.py`：CLI/主流程/前置校验、主机名与 hosts、时区/时间同步/软件包、BBR 键匹配、Swap、DNS、真实 SSH/Fail2ban 解析及故障回滚；可追加 `Regression.test_name` 只跑受影响测试。
- `test_transactions.py`：真实 INT/TERM、操作完成后返回失败、Swap 分配中断清理、重复禁用、优先级/discard 与部分失败恢复；可追加 `Transactions.test_name`。可选 `TRANSACTION_EVIDENCE` 保留该次私有 fixture 及标准输出、错误输出和退出状态，目录不可跨测试身份复用。
- `bbr-transaction.sh`：精确键接管、所有 procps 配置目录、符号链接去重、字节保留、重复执行及各阶段故障恢复。发布后若文件被外部修改或替换，验证回滚保留现场及备份。
- `fail2ban-runtime.py`：根据合并配置的解析结果模拟运行状态查询，不连接守护进程。

`nft-forward.py` 需 root、`nftables`、`iproute2`、`util-linux` 和 `systemd-analyze`。它在断网的独立网络命名空间内验证 TCP/UDP 实际收发、SNAT 范围、重复添加时保留计数器、配置偏差修复、重载与失败回滚；也验证 `list` 能检测规则数量不变的配置偏差。配置写入私有 `$TMPDIR`，模拟 `systemctl` 调用，不验证真实开机加载：

```bash
/opt/test-tools/bin/run-bounded-test unshare --net /opt/test-tools/run-in-repo "$PWD" python3 tests/nft-forward.py
```

`test_nft_forward_list.py` 用提取的函数模拟查询，验证查询失败提示、重复添加时只修复偏差，不操作真实网络。

这些结果不等于在真实 VPS 上完成初始化，也不证明重启、DHCP 更新、真实防火墙封禁或断电恢复。已匹配源码/依赖身份的通过证据可复用；只补跑变更影响、失败或缺失的检查。
