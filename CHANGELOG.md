# Changelog

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循语义化版本。

## [Unreleased]

## v0.17.0（2026-12-25）

- `auth --vlan` 改用 `github.com/gatework/netops/set` 的不可变集合。零值过滤器也保留未上报授权 VLAN 的会话。

## v0.16.2（2026-12-04）

- 无线采集回执按维度记录解析结果。单台控制器缺档或仅有失败尝试时，状态表和 JSON 仍列出该控制器及已知失败原因。

## v0.16.1（2026-12-04）

- 受管 MCP 的无线采集与监听可锁定本次预约的控制器管理地址；监听的每轮采集持续按该范围选择设备。

## v0.16.0（2026-12-04）

- AP 查询按同一顺序与数量限制生成文本、JSON 和 MCP 结果。设置导入交接保留源文件。CLI 与 MCP 使用共享工件和结构化失败契约。

## v0.15.0（2026-12-03）

- 操作目录发布各动作的结构化输入和结果，支持按环境回放、预览、导出和有限轮次采集。终端处置继续由操作员复核计划并确认。
- Go 调用方可按采集 ID 核对同一终端的多个 AP 候选、客户端维度覆盖、接入及授权 VLAN。漫游查询保留各控制器返回的轨迹和时间证据。

## v0.14.1（2026-12-03）

- `wireless block list` 默认使用已保存的配置，缺少证据的控制器列为未知。`--live` 实时核对，`--snapshot ID` 按固定快照回放。
- 帮助与使用文档明确终端查询默认读取本地证据，并给出单次实时刷新和显式采集的示例。

## v0.14.0（2026-12-03）

- 控制器采集与 health --collect 的规则结果关联同一个采集 ID，离线查询可复核该批证据。
- 公开终端、无线健康和控制器的操作目录，设备输出使用 .txt。

## v0.13.0（2026-12-03）

- 采集支持通过 --dry-run 预览范围，并通过 --output 指定输出位置。

## v0.12.0（2026-12-03）

- `change --plan --action kick|block|unblock` 生成计划，`--show` 审阅，`--apply` 通过完整摘要确认，`--verify` 按执行编号复核。
- `collect --max-age` 按设备身份、完整性和时间决定是否复用，采集回执逐台列出本次结果。
- `block list --offline` 可用已保存的配置核对静态黑名单，区分确认不存在的条目和缺少证据的控制器。
- 本地控制器条目可按站点、角色、型号和标签筛选。固定快照按导入清单核验所读取的回显，漫游轨迹校验控制器声明的记录总数。

## v0.11.0（2026-12-02）

- 采集按本次控制器回显判断完整性，保留已解析终端，标记条目缺失。离线认证查询按所需控制器与命令读取固定证据。
- 统一环境目录、命令帮助和变更确认，保留裸 IP、MAC 和账号的快速定位入口。

## v0.10.0（2026-12-02）

- 设置中的默认快照用于日常查询，`--live` 和缓存管理命令可直接选择实时设备或活动缓存。
- `summary` 汇总时若有选中的控制器缺少回显，会保留可用数据、报告覆盖范围并返回退出码 1。
- 缓存导入后按快照 ID 查询终端、AP 和漫游记录。处置计划绑定控制器与终端，分步记录封禁与踢线的执行、回读结果。

## v0.9.2（2026-12-02）

- 更新 NetOps v0.17.0 与 Net Connector v0.16.2。无线端点查询继续按维度复用回显并区分实际使用的数据和本轮尝试。

## v0.9.1（2026-12-02）

- 更新 Net Connector v0.16.1，统一环境查询及设备连接所用的配置校验版本。

## v0.9.0（2026-12-01）

- 无线查询按设备及业务维度读取所需回显。固定快照按选择范围回放，当前会话与历史轨迹沿用各自的采集时间。

## v0.8.0（2026-12-01）

- 环境缓存支持按设备选择器导入、预演和查看状态。固定快照按所选控制器读取；缓存命中时复用已加载的回显。

- --select 支持 NetOps 清单选择器，--controller 与 -c 继续可用。--snapshot 直接读取固定历史数据；要更新环境缓存，请使用 cache import，可加 --dry-run 预演。

## v0.6.1（2026-12-01）

- 修正帮助和 README 中的发现阈值退出码为 3。

## v0.6.0（2026-12-01）

- 无线查询的业务数据在 `.result`，缓存观测信息在 `.freshness`。
- 普通 JSON 查询使用 `--json` 或 `--format json`，脚本从 `.result` 取数。设置路径由 `.path` 迁移至 `.result.path`。
- 与其他运维工具共享中文帮助、补全、凭据文件和终端契约。

## v0.5.0（2026-12-01）

- 新增共享设置命令。默认数据目录兼容旧布局，设置文件内的相对路径按来源解析，状态查询支持 JSON。

## [0.4.1] - 2026-11-30

- macOS 和 Linux 前台 watch 抑制回车回显，退出时恢复终端。动作确认可中断，JSON 计划与执行结果使用独立的单文档输出。
- NetOps v0.7.0, Net Connector v0.13.0.

## [0.4.0] - 2026-11-30

- 统一运行设置与版本查询，保留旧参数。离线模式禁止设备连接与 Netdisco 发现。
- 查询无匹配时 JSON 和文本均返回 1。计数参数拒绝负数。
- 更新 Net Connector v0.12.1 与 NetOps v0.5.4。

## [0.3.1] - 2026-11-30

- 更新 Net Connector 到 v0.12.0。

## [0.3.0] - 2026-11-30

- 缓存命令支持 JSON；新增 `--cache-dir`，保留 `--cache`。查询报告无快照控制器的采集状态。
- 更新 NetOps v0.5.3、Net Connector v0.11.0、Expect v0.4.1。

### Changed

- `wireless watch` 改用 netops `job` 调度：
  - 启动时立即采集一轮，之后按 `watch.interval`（或 `--interval`）执行；上一轮未结束不会开始下一轮，错过的时间点不补跑。
  - 可选 `watch.sweep`（cron 或 `@every`）按计划采集全部维度。
  - 每轮运行记入 `<数据目录>/runs`，`wireless status` 显示各作业上次运行的时间与结果。

### Added

- 运维事件：采集失败（`collect.failed`）与作业失败（`job.failed`）写入 `<数据目录>/events.jsonl`；可配置 `watch.events.webhook`，按 `min_severity` 过滤，使用 `$WIRELESS_WEBHOOK_SECRET` 做 HMAC 签名推送。
- 共享运维内核更新至 netops v0.5.1。

### Fixed

- `collect` 与 `status` 表格中的成功、未执行、已取消状态此前显示为空白。

## [0.2.1] - 2026-11-21

- 更新设备会话依赖至 net-connector v0.10.3，更新共享运维内核至 netops v0.4.0。

## [0.2.0] - 2026-11-20

### Changed

- 升级到 netops v0.3.0，默认配置改为 `~/.gatework/wireless.yml`。旧配置及同目录的 `.env` 可迁至 `~/.gatework/`，也可通过 `WIRELESS_CONFIG` 指定原配置。

## [0.1.1] - 2026-11-20

- 无线认证会话的 VLAN 过滤改用 `netops/set`。

## [0.1.0] - 2026-11-20

- 设备会话改由 net-connector v0.10.0 `connector` 提供（替代已删除的 netops `connect`）；`internal/bootstrap.Config.Dialer` 返回 `ops.Dialer` 端口，CLI 不再接触传输。
- SSH 改为 x/crypto/ssh 进程内实现（`~/.ssh/config` 的 ProxyCommand 不再生效，跳板机用 `ssh.jump_host`）；会话后的 `screen-length disable` 由 h3c 驱动发送。
- Netdisco 平台识别改为注入 net-connector `vendors.Builtin()`（netops `inventory.Classifier`）；解码并发改用 errgroup，终端位置日志改用 netops `store/disk`。

### Changed（迁移到 netops）

- 依赖由 go-netops v0.4.2 + parser v0.2.2 改为 netops（ADR：netops/docs/adr/0001-netops-kernel.md）。
- 删除 `adapter/snapshot`、`adapter/netconnector` 与 `internal/workflow` 中的通用逻辑，改用 netops `store/snapshot`、`connect`、`ops.Collect`/`ops.Refresh`/`ops.Deploy`；终端位置记录移到 `adapter/sightings`（数据目录不变）。
- `Capture`/`Output`/`RefreshStatus` 改用 netops `capture.Capture` 与 `cache.Status`；目标控制器改用 `device.Device`，`-c` 选择器支持 `role=`、`site=` 等完整语法。
- 动作改为 netops `change.Plan`：已生效的动作记为"无需变更"而不是失败；计划与审批信封、执行记录、审计写入 netops `store/journal`；黑名单动作带回滚命令。
- 巡检规则参数改为类型化声明；策略中类型不符的参数覆盖直接报错。
- `netdisco` 配置改为 netops `inventory.NetdiscoConfig`（选择字段并入 `netdisco` 段，`cache_ttl` 写成时长如 `72h`）；不再支持单独的 `inventory` 段。
- 不再写 `summary.json`（无读取方）。

### Added（第三轮）

- 本地缓存：`--snapshot` 只读导入，之后默认使用缓存；按维度设置有效期，过期自动刷新；刷新失败回退缓存、失败退避、按控制器加锁；新鲜度横幅，JSON 输出改为 `{freshness, result}`。
- `wireless status`；`wireless cache refresh|import|prune`；`--offline`、`--cache`、`--limit`、`--verbose`；watch 的 systemd 与 launchd 示例。
- 冲突模式分类（多 MAC 抢 IP / 两 MAC 互抢 / 偶发），识别非本网常用网段，按 OUI 找出同批设备。
- 粘滞判定的 `roaming.area_pattern`（按楼层或区域判断附近 AP），以及轨迹中"曾在更好的 AP 上关联"这一证据。
- Idle AP 区分"疑似从未上线或已拆除"，并附隧道断开原因。
- 中文帮助模板与命令分组；拼写提示；`-c` 未匹配时列出可选控制器；错误信息中文化。
- health 默认按规则汇总，加 `--detail`、`--fail-on`；终端面板默认只显示异常项，并对长行折行。

### Changed（第三轮）

- `Capture.Merge` 改为按命令取较新的回显，失败不再覆盖已有回显。
- `--snapshot` 的含义从"快照目录即数据源"改为"只读导入来源"；默认数据目录改为 `~/.local/share/wireless/cache`。
- JSON 输出中的空列表一律为 `[]`。

### Added

- 链路质量算法（quality）：五因子评分、短板约束、主因判定（弱信号、拥塞、干扰、底噪、老旧终端、省电、速率异常）。
- 漫游分析（roam）：粘滞判定（证据置信度、覆盖空洞区分）、射频策略冲突检查、轨迹事件提取与乒乓判定。
- 射频策略解析：ap-group/ap-model/radio 与 wlan ap 覆盖、RRM 开关、模板 BTM。
- 终端关联轨迹日志与 `wireless watch`；`display wlan mobility roam-track` 解析（`--live`）。
- `wireless rf`、`wireless roam`、不写子命令的直接查询；client 全景首行结论与评分。
- 目标解析 Resolve；全网封堵（默认全部 AC，在线处先封再踢）、`--file` 批量、`--all`、黑名单一致性检查；kick 按 IP/账号自动定位 AC。
- MAC 输入兼容全角、空格、0x 前缀与 `*` 通配。
- health 新规则：sticky_clients、poor_quality_share、cochannel_density、band_imbalance、policy_conflict、pingpong。

### Changed

- diagnose 的信号分级改为 quality 评分；`thresholds` 只保留 echo_loss、recent_reboot、dhcp_grace，新增 `quality`、`roaming`、`history_days` 配置。
- 噪声底只接受 -110…-60 dBm；射频 Down 时利用率不计。
- coverage_hole 仅在同组无其他在线 AP 时报出。

- 厂商无关的无线领域模型、跨控制器 Index 与多义 Query。
- H3C Comware V7 解析：终端、AP/射频、BSS、802.1X/MAC 会话、IP 冲突、block-mac、认证相关配置。
- 分层诊断（diagnose）与基于 go-netops assess 的全局巡检（health）。
- 动作计划：踢下线、静态黑名单增删，经 go-netops apply 执行与回读校验。
- 快照目录读写（sha256 校验、整目录原子替换、按命令合并）与 net-connector 在线采集。
- 命令行：collect、find、client、ap、auth、conflicts、summary、health、kick、block。
