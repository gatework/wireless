# Changelog

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循语义化版本。

## [Unreleased]

## v0.29.0（2026-12-28）

- 仅在显式实时采集单个 `configuration` 维度时，对瞬时连接失败的控制器自动补采一次。原有结果保留首轮数据，新增的 `retry` 保存补采批次，`effective_summary` 按设备汇总两轮结果。设备写入策略不变。
- 私有环境库在采集事务中保存配置对象、来源和解析状态。支持离线重建索引。旧批次可重新发现已核验的配置声明，原始回执状态保持不变。检查查询遇到并发提交时整页重读。
- 升级至 netparse v0.6.0，区分 H3C 授权和认证例外。修复独立防粘滞参数的继承、默认认证方案和 PSK+MAC+Portal 双认证链的解析。
- Go 调用方请使用具名字段初始化 `ServiceTemplate`、`Domain` 和 `RadiusScheme`，并处理新增接入方式 `AccessPSKMACPortal`。详见[配置采集与私有索引](docs/configuration-index.md)。

## v0.28.0（2026-12-27）

- 增加五项按设备授权的只读查询，发现 AP、服务配置并对照 AP 清单、射频与 BSS 运行事实。加入合成工单、契约示例及 CI 回放。
- 改进 H3C 射频继承、绑定 VLAN、认证链、管理状态和截断表复用。隔离失效侧证。修复会话跨页丢失冲突、旧配置推断认证、缺信道或无效射频缩小统计分母的问题。六项健康规则采用 v3 策略指纹，同频与频段负载两项采用 v4，升级后重新建立比较基线。
- CLI 与 MCP 迁移步骤、未支持字段及灰度验收见[方法论](docs/assurance-methodology.md)。

## v0.27.0（2026-12-27）

- 按控制器及能力校验采集范围、真实失败和回退来源。身份冲突不能被筛选条件掩盖，保留最后可信读数及独立有效表。
- 支持带版本的当前读数续页。分页版本失效时重新查询，历史复核固定批次。详见 docs/collection-lifecycle.md。

## v0.26.0（2026-12-27）

- 升级 NetOps v2.7.0，统一当前视图与固定批次的身份核验。身份冲突时保留失败回执，禁止以冲突数据确认位置或恢复。
- `wireless.model` 新增控制器概览和七个精确或阈值筛选条件。先筛选再分页，继续操作保留同一批次、控制器和筛选条件。覆盖表给出各维度缺口。
- 调用方升级时请同步更新 NetOps CLI、MCP 的操作目录、参数和授权校验。个人和托管 MCP 的 11 个实时查询都要求非空 `select`。原生 CLI 仍沿用现有选择规则。
- `ap --weak` 在列表模式筛选有弱信号终端的 AP，详情按 AP 实例归属。缺测保留有效行并返回部分结果。未知射频状态与 Down、未知许可余量与实测零分开。新增导出结构字段后，Go 调用方应使用具名字段初始化 `AccessPoint`、`Radio` 和 `APCapacity`。
- 身份不一致、过期证据、重复关联和缺测不能生成确定的位置、移动或恢复。按控制器索引 MAC 和冲突历史，减少查询、评分及模型分页产生的分配。

[审查、验证与上线边界](docs/atomic-review.md)

## v0.25.0（2026-12-27）

- 新增 `inspect.Reader` 与 13 项按授权设备裁剪的批次查询。原生 CLI、统一 CLI 和 MCP 复用[同一份数据契约](docs/inspect.md)。风险重算与历史决策复验分开，缺证时不判恢复。
- 收紧 AP 硬件、射频、配置、授权会话、采样时钟及跨控制器证据校验。受影响的规则更新策略摘要，参见[迁移说明](docs/migration-v2.md#巡检规则升级与历史比较)。
- 优化终端分页、邻近 AP、关联及历史回放。修正采集冲突、时间断点及重复身份造成的错误归属。
- 终端变更拟案拒绝控制器身份冲突的关联或认证证据。预检、执行后读回和独立复核均拒绝身份不符的响应。只读复核每次连接前重新核对当前清单与调用方授权，撤权后保留已完成的步骤。
- 保留原始 IP 的全部候选及查询范围。补充逐症状证据、认证时间、风险比例、AP 与射频下钻。历史比较核对每张必要表的时间、AP 硬件与跨设备证据。
- 固定 netparse v0.5.0，区分频段配置与数字射频。矛盾读数保留未知，漫游缺口之后按新的连续段判定。执行与读回均重新核实授权。

## v0.24.0（2026-12-27）

- 可同时选择多台控制器和八种采集能力中的多项。普通查询只读，显式刷新只更新选中范围。按原始采样时间计算复用和趋势，点查结果不能代表整表。
- 分别返回数据库提交、缓存、漫游和导出状态。迟到批次出现控制器身份异常时，保留有效采样并报告异常。
- 脚本请分开使用 `--select` 和 `--all`。`collect` 及其预览结果升级到 v3，`watch` 与 `cache.refresh` 升级到 v2。

[采集契约和迁移说明](docs/collection-lifecycle.md)

## v0.23.0（2026-12-27）

- 统一控制器配置、凭据、缓存和诊断路径。定位、漫游、事件和作业分开保存，重建缓存保留持久历史。
- 受审处置在环境内保存计划、尝试和回执。文件位置变化不放宽设备写入或保存复核要求。

**目录切换要求**：默认根为 `~/.gatework`，可通过 `GATEWORK_HOME` 选择全新绝对路径。先停止旧写入者并保留只读副本。用新版 NetOps CLI 执行 `netops settings migrate --from-config DIR --dry-run --json` 预览配置。重新部署凭据并重建缓存，旧记录只用原工具查看。参阅[布局和迁移步骤](https://github.com/gatework/netops/blob/v2.4.0/docs/layout-v3.md)。

## v0.22.0（2026-12-26）

- 常用查询、采集、巡检与终端变更使用版本化结果。联机、预览和复核各有独立操作 ID。JSON watch 必须指定正数轮次。
- MCP 普通查询按请求裁剪名称和账号，固定批次模型保持原字段限制。跨域定位与路径通过设备内 AP 关联键对照。
- 认证关联核对终端、地址、采样时间和服务射频。保留异常地址、重复身份和利用率未知的状态。漫游回放使用选定设备的可靠批次，缺测、离线或多重关联会切断推断。
- 封禁和解封的运行态、保存应答、启动配置验证独立记录。H3C 仅应答保存时整单退出 4。保留原计划已审且重新核实身份的关联踢线。
- 迁移到 NetOps v2、Net-connector 和 Netparse 新接口。私有数据根按 `v2` 隔离。升级前请阅读[迁移说明](docs/migration-v2.md)。
- SSH 按字段继承网络档案。支持缓存复用的采集延迟加载设备凭据。多阶段查询保留身份、预算和命令回执。
- `cache refresh` 发布环境批次，离线查询可见更新。状态包含最近尝试时间。历史回放在数据库中限定设备范围，时间线指出缺失控制器。
- 查询证据完整时零匹配返回成功和类型明确的空结果。部分缺测与整体不可用分别报告 `partial` 和 `failed`。巡检文本及 JSON 使用相同阈值。
- 设备写入仅经人工 CLI。增加工单、变更窗口和请求级控制器上限，发送前复核账号与范围。丢失汇总时从步骤日志恢复保存回执。

## v0.21.0（2026-12-26）

- 最低 Go 版本升至 1.27，CI 使用 Go 1.27.x。
- 发布包仅提供 macOS arm64 和 Linux amd64 版本。

## v0.20.1（2026-12-26）

- 升级至 netops v1.2.1，修复并发首次打开同一环境库时，SQLite 切换 WAL 模式可能导致写入失败的问题。保留已有数据格式，无需迁移。

## v0.20.0（2026-12-26）

- 新增只读操作 `wireless.reproject`。指定 `collection_id` 和 `device_key`，从 H3C 控制器原始回执分页重建终端绑定或 AP，返回解析器版本和证据引用，不改写历史批次。
- 重建结果省略用户名、SSID、AP 名称与命令原文。模型查询和重建操作统一把未识别的 AP 状态显示为 `unknown`。
- Comware WLAN 配置解析响应请求取消。Portal 指令缺少参数时保留证据缺口，避免误判为未启用认证。
- 发布包提供 macOS arm64、Linux amd64 和 Linux arm64 版本。

## v0.19.0（2026-12-26）

- 核对控制器覆盖、会话归属、AP 和射频的唯一性。冲突或采集不完整时保留证据缺口。
- 按控制器分别核验主查询、射频和漫游补充证据。单条可选命令被拒绝时保留已确认的结果。

- 按完整 MAC 和时窗回放关联、认证、VLAN、地址冲突及漫游。提供固定采集批次的关联查询和单终端诊断接口。
- `health --collect` 保存对象级巡检证据，变更计划保存逐步影响和可逆性。共享层在执行期间复核授权。
- 切换到 netops v1 的计划、日志和会话录制接口，移除过渡构建标签及覆盖文件。Comware 无线配置语法由 netparse 统一解析。

## v0.18.0（2026-12-25）

- 受管会话在逐条写入和保存前复查当前权限。复核须有本次执行的确认及回读证据，原执行证据丢失时标为待复核。
- 查询 AP 射频前复用驱动只读策略，避免单条可选命令被拒时连带阻断漫游查询。修正 IP 冲突双方相同或终端表缺失时的误判。
- 新增从环境库到趋势报告的 48 小时回放基准，覆盖交错发布、取消恢复、损坏回显和时间边界。私有语料校验新增终端诊断和设备巡检。
- 计划摘要在首次执行时绑定执行 ID。已成功的计划再次提交只读核对，缺少一次性执行记录的旧计划须重新规划。执行及复核动态目标前在线核实 Netdisco 清单。
- watch 按所选 AC 总数报告完整性，记录环境库、作业历史和事件投递故障。新增 `watch.sweep_timeout`，默认 30 分钟。修正受限授权下 status 可能显示范围外设备和全局作业摘要的问题。
- 位置日志在追加时修复未完成的末行，拒绝公开可读的文件。漫游轨迹改为流式分析，趋势评分复用诊断模型。H3C 回读遇到混杂、截断或矛盾证据时停止推断。
- 新增 `make stability` 和[上线与故障处理说明](docs/production.md)。systemd 示例使用独立状态目录，已有部署升级时应保留原有共享数据根和变更记录。
- 修复亚毫秒间隔采集时旧成功记录覆盖最新失败、公开导出漏选最新站点的问题。
- 新增只读 `trend` 命令与 `wireless.trend` 操作，比较两个等长窗口的容量、弱覆盖、链路质量、拥塞与漫游。可按 AC 和 AP 组映射站点。
- 处置复用最终授权范围。同一 MAC 跨 AC 重复、身份矛盾或证据不完整时停止推断。完整 MAC 可预封堵，在线状态未知时不踢线。执行结果待复核时保留退出码 4。
- watch 的采样与全量巡检串行调度。位置记录按行读取，查询不跨选择范围或固定快照拼接轨迹。按设备身份及维度回放，避免终端采样遮蔽认证与 AP 证据。
- 修正 H3C 拒绝回显、表计数、上下文、时区与射频缺测判断，优化冲突关联和巡检。SSID 概览增加 6 GHz 与有效 RSSI 样本数。
- 设置导入校验与实际加载共用约束，未知模型字段、非法数值和冲突站点映射报错。认证和冲突查询无结果时，JSON 与文本统一退出 1。
- 无线快照解码支持取消。新增 `h3c.Vendor.DecodeContext`，保留 `Decode`。取消后不再把中断的解码结果加入索引。
- 新增 `MAC.LocallyAdministered`。旧方法 `Randomized` 已弃用，返回值不变。诊断提示区分本地管理地址和可能的随机 MAC，保留原有诊断代码。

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
