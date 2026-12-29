# 无线采集上线与故障处理

先在一台 AC 上用只读账号试运行。通过采集、重启、回放和恢复验收后再扩大范围。设备变更使用独立授权和单独的验收流程。

## 发布前检查

| 环节 | 命令或操作 | 通过条件 |
| --- | --- | --- |
| 独立构建 | `GOWORK=off make check`、`GOWORK=off make build` | 固定 go.mod，规范、依赖、漏洞、竞态、模拟会话和 CLI 契约检查通过 |
| 故障演练 | `GOWORK=off make stability` | 三轮随机顺序竞态测试通过，记录三个规模基准的耗时和分配量 |
| 解析 | `GOWORK=off make fuzz`、`GOWORK=off make corpus WIRELESS_CORPUS=/private/path` | 覆盖现场固件和功能组合。快照保存在仓库之外，只带走汇总。逐台检查 8 个维度、诊断和巡检。小幅计数漂移另计，查明原因后再判断适用场景。缺目录或空语料不能视为通过 |
| 现场验收 | 核对下方清单，记录版本、范围、负载、间隔、失败原因和恢复时间 | 有可回退的二进制、配置和一致备份。故障后采集恢复，回放不越权，未发生重复变更 |

`make stability` 使用合成数据。调度器在虚拟时间中跨越 48 小时，另测真实子进程收到 SIGTERM 后的退出行为。趋势聚合和单日漫游基准使用内存输入。另有 SQLite 回放基准覆盖回执校验、H3C 解码和两窗统计。现场仍需测量并发写库、日志读写、网络和设备响应的开销。

## 构建与验包

从验收通过的提交构建候选包。命令只读取指定 Git 提交，忽略工作区中未提交的文件。示例使用候选版本号。若提交已有对应正式标签，可传入标签名作为版本和 `--ref`。

```sh
version=v0.26.0-rc.1  # 示例，替换为本次候选版本
python3 scripts/package.py "$version" --ref HEAD
(cd "dist/$version" && shasum -a 256 -c SHA256SUMS)
```

工具在 `dist/<版本>` 只生成 macOS arm64 和 Linux amd64 两个压缩包及校验清单。核对构建输出中的提交 ID。解压后以 `./wireless --version` 确认实际版本。构建不会自动推送、发布或安装。保留上一版二进制及校验清单。

## 服务与存储

1. 先准备专用用户 `netops`、已核对的主机密钥文件和[设置](../examples/wireless.yml)。在实际生效的 SSH 配置中指定 `host_key_policy: strict` 和可读的 `known_hosts`。使用共享环境时核对环境文件中的 SSH 设置及清单。凭据文件 `/var/lib/gatework/environments/lab/secrets/devices.env` 归服务用户所有，权限 0600。确认没有旧进程变量覆盖它。
2. [systemd 示例](../examples/wireless-watch.service)使用 `GATEWORK_HOME=/var/lib/gatework` 与 `GATEWORK_ENVIRONMENT=lab`。先以服务账户初始化私有根目录，在 `environments/lab/config/environment.yml` 设置 `inventory`、`env_file: ../secrets/devices.env` 和 SSH 主机信任。数据库位于 `environments/lab/data/environment.sqlite`。
3. 切换前停止旧版写入者并完成未决操作的人工复核。旧版证据只读保留，新版使用独立目录并重新采集。确认服务沙箱允许写入当前 Gatework 根。个人 MCP 与受控部署必须各自使用独立根目录。
4. 同一范围只运行一个采集实例。进程内的终端采样和全量采集串行，其他进程或主机上的调度任务仍可能重叠。使用可信的本地文件系统，留出 SQLite 临时文件、采集和备份空间。位置日志的 `history_days` 不限制环境库、事件和变更日志的大小。

在 macOS 上可用 [launchd 样例](../examples/com.gatework.wireless-watch.plist)。用同一账户初始化环境，可以在根配置开启轮转文件日志。

在目标 Linux 主机核对单元、设置与采集范围。下面以示例路径和清单 ID 为例，CLI 以服务用户运行。先确认没有固定快照或旧环境变量影响结果。

```sh
systemd-analyze verify /etc/systemd/system/wireless-watch.service
export GATEWORK_HOME=/var/lib/gatework GATEWORK_ENVIRONMENT=lab
settings="$GATEWORK_HOME/environments/lab/config/wireless.yml"
wireless settings validate "$settings"
wireless collect --settings "$settings" --select id=ac1 --dry-run
wireless status --settings "$settings" --offline --json
```

首次采集前，`status` 可返回退出码 1 和 `status: partial`。此时应能看到所选设备，`recorded_at` 为空。自动化需分别检查退出码和标准输出中的 JSON。采集后仍为空时，核对环境、数据根与采集回执。

## 只读试运行

确认清单、授权和设备指纹后，先在已批准的时段运行有限轮次。下面第一条会连接设备。启用长期服务前，也要把服务清单或启动参数限制在同一试点内。不要让试运行命令与服务并行。

```sh
wireless watch --settings "$settings" --env-file /var/lib/gatework/environments/lab/secrets/devices.env --select id=ac1 --rounds 3 --json
wireless status --settings "$settings" --offline --json
wireless trend --settings "$settings" --group-by site --select id=ac1 --json
```

- 默认立即采样，再按 30 分钟间隔检查终端。单轮预算是间隔的两倍。可选 `watch.sweep` 全量采集的 `watch.sweep_timeout` 默认 30 分钟，两类预算都包含排队。只有现场批准后才启用全量采集。核对时区和设备并发限制。
- 建议覆盖至少两个完整的 24 小时窗口和业务高峰。每轮比较成功数与计划数，检查各 AC 的观测时间、实际间隔、CPU、常驻内存、磁盘增量及 AC 登录负载。对比采集前后的设备压力。若高峰持续超过采样预算，先缩小范围或调长间隔。
- 同时查询站点、SSID、AP，按[指标口径](operations-roadmap.md)抽查同批射频、站点映射、跨窗口和断点。只有终端采样时，AP 组与射频经常缺测。趋势退出 1 时看 `result.incomplete`、两期的 `reasons` 和样本数，不能将空值补零。
- 在测试环境演练单 AC 超时、存储不可写、通知失败、正常停止和重启。恢复后检查下一轮与新历史都可见，核对停止耗时小于单元的 `TimeoutStopSec`。有未解释的数据缺口、资源持续增长或恢复失败时暂停扩容。

## 值班判断

| 信号 | 处理 |
| --- | --- |
| 服务仍存活，数据变旧 | 对照服务标准错误和 `status --offline --json` 的 `result.controllers[].recorded_at`、`refresh` 与 `result.last_runs`。建议连续两个计划周期没有新终端数据就告警。按设备限制访问时不展示全局作业和日志日期 |
| 部分 AC 失败，或全部 AC 完成但作业失败 | 核对分母、失败码和环境库写入。出现 `storage_failed` 时先查空间、权限和目录布局，避免以旧数据判定正常 |
| 采集成功但历史或通知出错 | 检查标准错误、日志目录与通知接收端。历史写入失败时，最近作业记录本身可能过期。监控不能只依赖同一条通知链路 |
| 有限轮次结束 | JSON 的 `rounds`、`failed` 只计终端轮次，另看 `sweeps`、`failed_sweeps`、`history_errors`、`event_errors`，后四项为零时可省略。有失败时退出 1。持续模式会继续调度，收到中断时退出 130 |
| 位置日志不完整 | 追加时仅回收有长度上限且未换行的残尾。已换行但解析失败的行会报错。停止写入，保留原件，核查损坏范围并从可信副本恢复 |

## 变更与回退

- 每台 AC 只设一个权威变更日志目录。独立副本之间没有互斥保证。相同计划摘要只能获得一次写入机会。开始执行后，即使预检查失败，也不能靠重新提交同一摘要重试。成功后重复提交只做只读核对。需要再次操作时刷新证据，生成新计划并重新审阅完整摘要。
- 升级前的计划如果没有一次性执行记录，只可审阅或在身份可复核时验证。禁止手工补建或清空 `plans/claims`。动态 Netdisco 目标必须在线重新获取成员，离线、仅缓存、清单冲突或授权变化时停止。旧记录缺少来源时也可能需要人工核对。
- 退出 4 时冻结该目标的后续变更，保留原执行 ID、步骤日志和前后证据。经授权后运行 `wireless change --verify "$EXECUTION_ID"` 并指定原设置与环境。该命令会读设备，不能证明的步骤交人工核查。禁止自动重发。保存配置必须纳入原计划确认。
- 回退前停止服务和共享库的其他写入者，保存当前现场。对 SQLite 使用一致备份，或关闭所有连接后完整备份目录及其伴随文件。配置、快照、位置日志、计划、执行记录和步骤日志一并核对，自定义路径另行纳入。先在隔离目录验证恢复后的只读查询，再恢复采集。旧版采集程序回退期间禁用写操作，不能用旧备份覆盖已消耗的授权或重放变更。
