# 无线对象查询与 AI 数据字典

配置发现支持在保留历史回执状态的前提下重新解析。遇到其他任务并发写库时会整页重读。适用条件见[配置索引与旧批次](configuration-index.md)。

[输入与输出 JSON Schema](inspect-schema.json) · [真实 CLI 输出样例（合成数据）](inspect-example.json) · [23 组托管 MCP 请求与响应](inspect-mcp.json) · [Go 类型](../inspect/types.go) · [可运行样例](../inspect/example_test.go) · [三轮复核](inspection-review.md)

## 采集覆盖与主备关系

这两项操作使用顶层命令，共用 `inspect` 的只读授权、分页与结果结构。两者都接受 `limit` 和 `offset`，不会自动补采。

| 操作 | 可选过滤 | 一行表示 | 关键字段 |
| --- | --- | --- | --- |
| `wireless.coverage` | `device_key` | 一台可见 AC | `dimensions[]` 按固定顺序列出每个维度的 `state`、`ttl_seconds`、`expires_at` 和可用时的 `record` |
| `wireless.redundancy` | `collection_id` | 当前授权范围内一批 AP 的登记关系 | `selected`、`members`、`complete`、`historical`、`stale`、观测窗口、关系计数和 `samples` |

`coverage` 区分 `missing`（没有尝试）、`failed`（无可用记录）、`fresh`、`stale_evidence`、`future_evidence` 和 `missing_freshness`。读 `record.attempt_id/attempt_at/status` 核实尝试，读 `collection_id/observed_at/observed_source` 核实可用观测。回退看 `fallback`，复用看来源。有效期从原始观测计算，回退和过期可能同时成立。各维度之间不能直接拼成同批快照。

`redundancy` 默认在最近 32 份可见摘要中核验至多 3 个范围匹配的候选。指定批次只核验该批。只有 `complete=true` 才解释计数，`historical` 或 `stale` 时只说明当时情况。对账关系为 `observations = objects + paired + shared_idle`，`objects = paired + shared_idle + 2 × role_conflicts + master_only + backup_only + unknown`。同角色冲突按对计数，清单保留双方。共同登记需要同组已核实的运行配对。单侧可见无法证明设备理应有对端。样本下钻沿用 `scope.collection_id` 与样本 `object` 的设备键和 AP 键，调用 `wireless.ap.peers`。

## 值班时直接查 AP

```sh
wireless inspect ap list
wireless inspect ap list --inventory-only
wireless inspect ap list --select id=ac1 --limit 10
wireless inspect controller list
```

一次已保存的采集有一个批次号（`collection_id`）。独立 CLI 省略 `--collection-id` 时，先在当前环境和授权范围内查看所需表的可用观测。所有选中控制器都指向同一批次且没有回退时，直接读取该批次。若选批后可读取的控制器发生变化，即使台数相同也会停止并返回 `collection_changed`，请重新执行原查询。AP 清单按 AP 表选批次。终端数只使用该批次内可核对的终端表。列表给出批次号、观测时间和缺口，翻页和查看首条 AP 射频的命令都固定同一批次。查询不会连接控制器。

- **只核对 AP 清单时**，可加 `--inventory-only` 跳过终端计数。如果缺口只影响终端数，普通列表保留警告与退出码 1，并给出同批次、同条件的清单命令。清单查询通过也不能据此推断 AP 下没有终端。
- **需要选批次时**，根据观测时间、控制器数量和回退提示复制一条命令。每条命令只重放一批，手工指定的批次不可用时不会改读其他批次。单机查询可用 `--select` 缩小范围。核对主备时保留两侧，将目标机传给 `--ac`。
- **需要自己找编号时**，运行 `wireless inspect controller list`。按控制器和表名找到序号，再看表下对应的完整批次号。星号表示最近尝试缺证，指向较早的观测。没有可用批次时，先用 `wireless status` 核对本地采集情况。
- **需要完整键时**，用 `wireless inspect controller list --verbose` 取设备键，用 `wireless inspect ap list --verbose` 取 AP 键。独立 CLI 的 `--ac` 和 `--ap` 也接受列表中显示的 12 位短键。
- **脚本需要稳定复核时**，显式传 `--json --collection-id "$BATCH"`。独立 CLI 自动选择后也能从 `result.scope.collection_id` 读取实际编号。读到部分数据时返回 `partial` 和退出码 1。Go 操作、`netops evidence` 和 MCP 的固定批次请求仍需提供 `collection_id`，巡检复验仍需两次已保存的巡检。

### 自动选批停止时怎样继续

例如两台控制器各自补采过，运行 `wireless inspect ap list --ap-id 10 --inventory-only --json` 时没有唯一批次可用。CLI 退出 1，标准输出仍只有一份 JSON。先判断 `status=failed`、`result=null` 和 `issues[0].code=insufficient_evidence`。这次尚未执行 AP 查询，不能将其解释成零台 AP。

| 字段 | 如何处理 |
| --- | --- |
| `issues[0].field`、`reason` | 选批看 `collection_id`，复验看 `before` 或 `after`。用稳定的原因代码分流，例如 `multiple_collections`、`incomplete_coverage`、`observation_incomplete`，不要解析中文提示 |
| `evidence[0]` | 选批时是本次 `collection.resolve` 的候选页，复验时是 `assessment.list` 最近两轮的元数据。按 `scope`、`rows`、`gaps` 核对时间、范围和缺口。无法读取发现页时 `evidence=[]` |
| `next_actions[]` | 本地 CLI 返回 `effect=read` 和可复制的 `command`。候选命令固定批次，保留原对象、筛选、分页和 JSON 输出。只有核对范围与时间后才可选择历史批次，不要循环执行所有建议 |

只看本地采集情况可运行 `wireless inspect controller list`。选定控制器时沿用设备键和环境。漫游历史无法表达原设备范围时省略这条指引。MCP 和原生操作只返回经授权的 `operation` 与 `arguments`，不接受本地 shell 命令。

### 从一个目标继续查

示例中的编号和地址请换成清单中的实际值。以下是独立 CLI 的简写。

| 工作 | 命令 |
| --- | --- |
| 核对一台控制器 | `wireless inspect controller get 198.51.100.1` |
| 按编号查 AP | `wireless inspect ap get 10` |
| 编号重合，限定控制器 | `wireless inspect ap get 10 --ac 198.51.100.1` |
| 按 AP 地址查射频 | `wireless inspect radio list --ap 192.0.2.21` |
| 查该 AP 上的弱信号终端 | `wireless inspect client list --ap 192.0.2.21 --weak` |
| 查看终端所有候选关联 | `wireless inspect client associations 192.0.2.10` |
| 定位终端问题 | `wireless inspect client diagnose 192.0.2.10` |
| 查认证会话 | `wireless inspect auth sessions 0200-5e10-0001` |
| 核对指定 BSSID 的服务配置 | `wireless inspect service check 0200-5e20-0011 --ac 198.51.100.1` |

需要单台控制器的命令在授权和筛选后只剩一台时自动使用它。否则用 `--ac` 指定管理 IP 或设备短键。AP 简写按所选批次的运行清单匹配，先核对主备关系，再计算全部候选数。单台控制器范围保留该机的原始观测。出现重号时列出至多 10 条可复制命令，显示数量不影响唯一性判断。缺表、未命中或无法确认唯一目标时退出 1。定位过程不自动切换批次。

对象定位停止时，JSON 的 `issues[0].field` 为 `device_key` 或 `ap_key`。重号看 `ambiguous_controller` 或 `ambiguous_ap`，只按 `evidence[0].rows` 中的完整对象键区分候选。错误页不附带候选地址、设备名称或 AP 状态。AP 表不完整时，命令只引导核对同批清单，不能用部分候选推断唯一命中。

`--device-key`、`--ap-key` 继续接收完整键。同一目标只用一种写法。仅在配置中登记的 AP 可用 `inspect config aps --verbose` 找到完整键，再用 `inspect ap check --ap-key` 对账。使用 AP 名查询当前本地证据时可用 `wireless ap AP-1F-01 --offline`。

独立运行的两条命令各自选择批次。需要复核同次采集时，请复制详情页下方已固定完整批次和对象键的命令。表格表示本次可核实的事实，完整证据、原因代码和观测引用见 `--json`。

## AI 从工单开始查询

知道批次时直接使用该批次。不知道批次时，按工单指定 `operation` 短名称。下面第一条命令返回候选，第二条命令使用推荐行的 `collection_id`。有多个候选、缺少必要维度、回退、未来时间或要求实采却只有复用时，不自动选择。

```sh
wireless inspect collection resolve --operation ap.list --json
wireless inspect ap list --collection-id "$BATCH" --ap-id 3 --inventory-only --json
wireless inspect ap peers --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --json
wireless inspect collection resolve --operation risk.summary --rule wireless.ap_not_running --json
wireless inspect risk summary --collection-id "$RISK_BATCH" --rule wireless.ap_not_running --confirmation needs_verification --json
wireless inspect collection resolve --operation risk.list --rule wireless.duplicate_mac --json
wireless inspect risk list --collection-id "$CLIENT_BATCH" --rule wireless.duplicate_mac --json
```

- 每个候选的 `devices` 统计有相关观测的控制器，`complete_devices` 统计该批次拥有全部必要维度的控制器。范围总数在 `scope.devices`。即使维度齐全，若发生回退或不符合实采条件，`recommended` 仍为假。根据 `reasons`、`missing_dimensions` 和 `scope.required_dimensions` 核对情况。没有候选时查看 `controller.list` 中对应维度的尝试。
- 发现只读授权观测索引和批次成员元数据。`first_observed_at` 与 `last_observed_at` 表示观测时间范围，推荐批次仍需在后续读取时核验回执、解码和时差。AP 查询按 AP 表选批，终端数来自同批可核对的终端表。全量风险检查覆盖八个维度，只查一条规则时可将同一个 `rule` 传给发现和风险查询。
- `operation=ap.peers` 的 `device_key` 指定待核对的一端。选批仍检查全部可见控制器的 AP 表，只给出目标端可用的候选。即使推荐了批次，仍要从 `relation` 判断是否找到了对端。
- `wireless.duplicate_mac` 按 `clients` 选批。跨控制器覆盖 `fleet_clients` 由同批全部成员的实采终端表推导，至少需要两台控制器，最早和最晚的观测时间相差不超过 30 分钟。限定单机或只有部分成员可见时，`fleet_scope_required` 表示无法判重，不能推断重复数为零。
- `wireless.pingpong` 需要连续漫游历史。遇到 `roaming_history_required` 时停止选择单个批次，仅在能保持原授权和筛选范围时改查漫游历史。
- 完整 IP 与编号同时指定时，AP 必须同时满足两个条件。仅定位对象可传 `inventory_only=true`，`clients=null` 表示未计算。按编号或地址查询的 `unique` 依据全部候选和 AP 证据计算。请用 `object.device_key` 和 `object.ap_key` 下钻，不能拿编号或 IP 直接充当对象键。
- `ap.peers` 以所给控制器和 AP 键为主体，只在同一批次且当前与归档均获授权的设备中核对对端。`paired` 表示已核实主备，`shared_idle` 表示共同空闲登记，`role_conflict` 表示角色冲突，`unverified` 表示证据不足。此时 `peer=null`，不能区分对端不可见与没有对端。`included` 表示该行是否计入同授权范围的全局 AP 清单，不能据此确定整机角色。

## 先定位，再核实

1. 用 `wireless.controller.list` 读取可见的控制器。查看目标维度的 `collection_id`、`observed_at`、`attempt_id` 和 `fallback`。失败的最近尝试与可用观测可能来自不同批次。
2. 选择一个批次。通过 `controller.get` 查看覆盖，用 `ap.list` 获取 `object.ap_key`。把同一个 `collection_id` 和 `device_key` 传给射频和 BSS 查询。不要把不同批次的几张表拼成同一时刻的状态。
3. 用完整 IP 或单播 MAC 调用 `client.associations`，保留所有候选。若唯一，再调用 `client.diagnose`。用 `auth.sessions` 核实终端 MAC 与两个 VLAN。IP 可能被重用，分页后的第一行不能证明唯一。
4. 查看当前策略对固定观测的判断，用 `risk.list`。人工复验可以直接用 `wireless inspect risk compare`。AI 和脚本要固定证据时，用 `assessment.list` 找到两个批次，再调 `risk.compare`。普通采集不会自动生成巡检结论。

### 离线运行

在 wireless 源码目录执行。第一个样例在临时环境库中写入仓库自带的合成 AP 观测，验证两条射频记录中第一条编号为 1，利用率为 82%。第二个用例核对 CLI JSON 与操作注册表返回的同一结果，包含 70% 的实际策略阈值。第三个验证四种复验状态。均无需设备、凭据或现场数据。

```sh
go test -count=1 -v ./inspect -run '^ExampleReader_Radios$'
go test -count=1 -v ./operator -run '^TestInspection(CLIAndRegistry|Transitions)$'
```

已配置的环境可从以下命令开始。`BATCH`、`AC`、`AP` 和 `BEFORE`、`AFTER` 取自上一步结果。末两行分别演示原生 CLI 和统一 CLI。

```sh
wireless inspect controller list --environment lab --json
wireless inspect controller get --environment lab --collection-id "$BATCH" --device-key "$AC" --json
wireless inspect ap list --environment lab --collection-id "$BATCH" --device-key "$AC" --limit 10 --json
wireless inspect radio list --environment lab --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --json
wireless inspect client associations --environment lab --collection-id "$BATCH" --target 192.0.2.10 --json
wireless inspect assessment list --environment lab --json
wireless inspect risk compare --environment lab
wireless inspect risk compare --environment lab --before "$BEFORE" --after "$AFTER" --rule wireless.radio_busy --json
netops evidence wireless.risk.compare --environment lab --before "$BEFORE" --after "$AFTER" --rule wireless.radio_busy --json
```

托管 MCP 已绑定环境。`tools/call` 使用下划线工具名，`next_actions` 和统一分派使用点号操作 ID。个人 stdio 可以按输入 Schema 指定 `environment`。示例的 `BATCH` 需换成授权批次。配对示例按操作 ID 索引，`request` 为请求，`structuredContent` 取自成功响应中的 `result.structuredContent`。测试数据来自本地合成控制器，运行时须重新发现批次、设备和对象键。

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wireless_radio_list","arguments":{"collection_id":"BATCH","limit":10}}}
```

### 配置发现与差异

```sh
wireless inspect config aps --environment lab --collection-id "$BATCH" --device-key "$AC" --json
wireless inspect ap check --environment lab --collection-id "$BATCH" --device-key "$AC" --json
wireless inspect config services --environment lab --collection-id "$BATCH" --device-key "$AC" --json
wireless inspect radio check --environment lab --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --radio-id 1 --json
wireless inspect service check --environment lab --collection-id "$BATCH" --device-key "$AC" --target "$BSSID" --json
```

五项查询从固定原始输出重解码，不联网。配置值和运行值分别保留。射频带宽按 MHz、功率上限按 dBm、时间间隔按秒。射频字段来源有 `group_band`、`group_model` 和 `ap`。服务 VLAN 来源有 `template`、`group_band`、`group_radio` 和 `ap_radio`。配置链的 `configured` 不表示在线可用。

AP 对账先取配置声明、组成员和运行表的并集，再筛选和分页。两表完整且时间可比时，`presence` 可为 `both`、`configuration_only` 或 `runtime_only`。仅配置中出现表示本次运行清单未观测到，不能推断离线。只有运行表明确报告才显示 `Run` 或 `Idle`。证据不可比时为 `unknown`，独立可信的布尔值仍展示，缺表一侧为 `null`。组或型号未声明时没有期望值，已声明却缺观测时返回缺口。以 `ap_key` 限定单台 AP 后，只有唯一、运行中、无缺口且无差异的匹配才会建议继续核对射频。

逐项核对 `checks[].rule` 与 `verdict`。相符为 `match`，不符为 `mismatch`，条件不适用为 `not_applicable`，证据不足为 `unknown`。后者返回缺口、`partial` 及退出码 1。检查结果完整时即使有差异，命令仍返回 `ok` 和 0。缺口、范围和补证规则见[方法论](assurance-methodology.md)。

### 操作与字段

全域 `ap.list`、`client.list`、`client.associations` 和 `client.diagnose` 只在授权范围内核对同批主备，先归并再分页。主备佐证会追加到 `observations` 与 `evidence_refs`。传入 `device_key` 可核对该台控制器的原始观测。详情见[主备归并规则](tunnel-review.md)。

同一台控制器的完整终端表出现重复 MAC 时，`client.list` 和 `client.associations` 会保留有回执的观测，并返回 `ambiguous_clients` 缺口。此时 `client.diagnose` 不作唯一关联判断。精确 IP 列表只显示目标地址，其他地址上的同 MAC 竞争记录仍会阻止错误归并。

操作 ID 均带 `wireless.` 前缀。原生入口把后面的点号换成空格，参数名中的下划线换成连字符。所有操作支持 `limit` 和 `offset`。表中“批次”指 `collection_id`，“设备”指 `device_key`，“AP”指 `ap_key`，“射频”指正整数 `radio_id`。

| 操作 | 必填 | 可选筛选 | `rows[]` 的 Go 类型和语义 |
|---|---|---|---|
| `collection.resolve` | `operation` | 设备、风险查询专用的 `rule` | `CollectionChoice`，按必要维度选批。只使用唯一推荐的批次 |
| `controller.list` | 无 | 设备、`mgmt_ip` | `Controller` 的 `address` 和 `dimensions[]`，设备未采集时仍可发现 |
| `controller.get` | 批次、设备 | 无 | `Controller` 的 `access_points`、`clients`、`capacity` 和 `licenses_remaining` 均按个数计 |
| `ap.peers` | 批次、设备、AP | 无 | `APPeer`，核对每条隧道报告的角色、另一端和是否计入全局 |
| `ap.list` | 批次 | 设备、`ap_id`、`ap_ip`、`inventory_only` | `AccessPoint` 的 `ap_id`、`address`、`state`、`radios`、`clients`，终端计数需两表时间及身份相符 |
| `ap.get` | 批次、设备、AP | 无 | 同一 AP 投影。查不到时禁止推断 AP 已下线 |
| `radio.list` | 批次 | 设备、AP、射频 | `Radio` 的 `up`、`band`、`channel`、`bandwidth_mhz`、`usage_percent`、`noise_floor_dbm`，分别为开关、频段、信道编号、MHz、百分比及 dBm |
| `bss.list` | 批次 | 设备、AP、射频 | `BSS` 的 `bssid` 与 `vlan`，不返回 SSID |
| `config.aps` | 批次、设备 | 无 | `ConfiguredAP` 返回声明与组成员的并集。`group_key` 是控制器内的组键，`declared` 表示有 AP 自身视图，`local_radio_ids` 只列本机声明的编号 |
| `ap.check` | 批次、设备 | AP | `APDeployment` 的 `configured`、`observed`、`presence`、`capwap`、两个组键和 `ap.group`、`ap.model` 检查。不返回 AP 名或型号原文 |
| `config.services` | 批次、设备 | 无 | `ConfiguredService` 的 `object.object_key` 供关联。`facts` 只含启用、VLAN、接入方式、认证链状态与端点计数 |
| `radio.check` | 批次、设备、AP | 射频 | `CheckedRadio` 包含 `observed`、显式 `admin_up`、`configured.policy`、`configured.sources` 和 `checks` |
| `service.check` | 批次、设备、完整 BSSID `target` | 无 | `CheckedService` 通过 `service_key` 关联配置行。仅比较 SSID，不导出其内容 |
| `client.list` | 批次 | 设备、AP、射频、`target`、`weak` | `Client` 的 `ipv4`、`ipv6`、`bssid`、`vlan`、`access`、`signal_above_noise_db`。信号值是相对噪声的 dB。`weak` 仅保留已测且低于 `weak_below_db` 的记录 |
| `client.associations` | 批次、`target` | 设备 | `Client`，按全部候选计算 `unique`，IP 命中时一并给出相同 MAC 的其他候选 |
| `client.diagnose` | 批次、`target` | 设备 | `Diagnosis` 保留 `association`。`unique_in_scope` 仅在可见范围内成立。`model_id` 标识诊断参数。`findings[]` 的 `layer/level/code` 用于分层呈现，`basis=inferred` 表示推断 |
| `auth.sessions` | 批次 | 设备、完整单播 MAC `target` | `AuthSession` 的 `authenticator`、`initial_vlan`、`authorized_vlan` 分别为认证方式、初始 VLAN 和授权 VLAN。会话与接入独立观测 |
| `assessment.list` | 无 | 设备 | `Assessment` 的 `collection_id`、`devices`，按巡检批次时间倒序，仅统计有结论的授权成员，另附观测时间、结论覆盖和策略摘要 |
| `risk.summary` | 批次 | 设备、AP、`rule`、`severity`、`confirmation` | `RiskGroup`，先筛选，按规则、级别、核实状态和策略汇总，再分页 |
| `risk.list` | 批次 | 设备、AP、`rule`、`severity`、`confirmation` | `Finding`，按本次配置重算。`basis=reassessed`，不改写保存的历史 |
| `risk.compare` | `before`、`after` | 设备、`rule` | `Transition`，直接比较保存的前后决策，`before` 或 `after` 可为 null |

查询目标仅接受完整 IP 或单播 MAC。禁止用名称、账号、网段、带区域的地址或 MAC 片段作目标。`rule` 是完整规则 ID，例如 `wireless.radio_busy`。`severity` 精确匹配 `info/low/medium/high/critical`。

### 一份契约，三种消费方式

`docs/inspect-schema.json` 按操作 ID 索引。取该操作的 `inputSchema`、`managedInputSchema` 分别校验个人和托管输入，使用对应的 `outputSchema` 或 `managedOutputSchema` 校验结果文档。`make inspect-schema` 从 Go 类型和操作声明重新生成，测试检验文件漂移。MCP 读取 `structuredContent`，CLI 读取 JSON，Go 使用 `inspect.Reader` 和 `inspect.Page[T]`。所有适配器共用 `result` 对应的类型。调用方须先处理 MCP 错误或 Go error，再解析业务状态。

| 字段 | 类型与消费规则 |
|---|---|
| `schema`、`operation`、`result_version`、`request_id` | 外层文档为 `gatework.operation.v2`。按操作 ID 和结果版本解码。本文中的 `assessment.list`、`redundancy` 用版本 2，其余对象查询用版本 1。请求 ID 仅用于追踪，不作对象键 |
| `status`、`issues[].code` | `ok` 表示查询完成，仍须检查风险行。`partial` 表示存在缺口，原生 CLI 退出 1，并输出可用结果。`result=null` 表示没有可交付的页面 |
| `evidence[]`、`next_actions[]` | 观测 ID 数组和可选后续只读调用。后者包含 `operation` 和 `arguments`，每次重新授权。禁止自动扩大选择范围 |
| `result.scope` | `environment`、固定批次或前后两个批次、已应用的筛选条件、`authorized_only` 和可见设备数 `devices`。比较时设备数为两边可见键的并集 |
| `result.rows/total/offset/limit/next_offset` | 按授权和筛选后再分页，默认 50，范围 1 到 100。`total` 包含未返回的行。只在 `next_offset` 存在时保留原条件续读。发现列表可随新采集更新 |
| `object` | `kind` 和 `device_key` 必备。`ap_key` 为控制器内 AP 名称的稳定摘要，硬件更换时可能不变。`radio_id` 在 AP 内解释。`mac` 是终端 MAC。`object_key` 为私有对象路径的摘要，复验时包含已知硬件身份。不要从摘要推断设备名称 |
| `observations[]`、`evidence_refs[]` | 用 `observation_id` 连接行和观测。每项包含批次、设备、`dimension`、`status`，有证据时保留 `observed_at`、`source` 和 `identity`。时间为原观测时间，JSON 使用 RFC 3339。身份不可核实时不得宣称已匹配 |
| `evidence_issues[]` | 缺口的 `code`、已知的 `dimension`、受影响字段或结论 `affected_fields` 和影响 `effect`。多候选为 `ambiguous`，缺证为 `unknown`，尚不能确认的关系为 `unconfirmed`。`retryable` 仅提示重新取得观测可能有用，不能授权联网 |
| `gaps[]` | 缺失或不完整维度为 `incomplete_*`，解析警告为 `decode_warning_*`。`ambiguous_association` 需要消除多重身份，`collection_changed` 需重试整页，`collection_unavailable` 需在当前授权内重新发现批次。`fleet_scope_required` 表示跨控制器证据不足，`not_assessed_*` 表示相应规则未有效评估 |
| `parameters[]`、`measurement` | 参数给出 `name/value/unit`，包含生效的默认值和覆盖值。直接比较量提供 `value/operator/threshold/unit`，例如 82 `gte` 70 `percent`。`lt/gt/gte` 分别为小于、大于、大于等于。射频繁忙、许可证余量和 Echo 丢包提供直接度量。覆盖不足、质量差、频段失衡、5 GHz 同频密集另给出整数 `numerator` 和 `denominator`，实际百分比为前者除以后者乘 100。粘滞终端、近期冲突地址、下线射频、策略冲突 AP 和 2.4 GHz 重叠射频按个数计。没有数值判断时返回 null |
| `policy_id`、`state/reason` | 前者冻结重算策略。复验采用保存的对象、规则、策略和原采样时间。`pass→fail` 为 `new`，`fail→fail` 为 `persistent`，`fail→pass` 为 `resolved`。两次均通过时省略。策略变动、观测缺口、范围变化、时间倒置、对象或硬件变化等为 `incomparable`。每侧保留 `status/severity/observed_at/observation_id` 中可核实的字段 |

数值 `null` 代表缺测，实测 0 保留为 0。缺失可选字段表示没有可用值。空行、未评估、未采集、证据歧义和对象消失都不足以证明健康。联合判断按原始时间核对，终端与关联表以及跨控制器终端观测的时间差上限为 30 分钟。跨控制器重复 MAC 检查至少需要两台控制器、覆盖整批且时间相符的独立观测。

### 认证和诊断

- `AuthSession.observed_at` 是会话表采样时间，`online_since` 来自设备时钟，未报告时为 null。`association_time_verified` 仅表示与终端表的时间可比性。两份可信观测相隔不超过 30 分钟为 true，超时为 false，缺可信时间为 null。
- `session_status` 在会话行表示与同控制器终端的关联，在诊断行表示终端与会话的关联。`unique`、`absent`、`conflict`、`ambiguous`、`unverified` 分别表示唯一、确认不存在、已知字段冲突、多候选和无法核实。即使没有关联也保留实际观察到的会话。
- `association_reason` 可为 `client_evidence_unavailable`、`unverified_source`、`observation_time_mismatch`、`association_unobserved`、`association_conflict`、`ambiguous_association` 或 `authenticator_unknown`。
- `missing_evidence` 同时出现在诊断和单个症状中。引用症状时只引用它自己的 `evidence_refs`。`possible_cause` 是可选推断，`suggested_operation` 是建议核查的操作 ID，调用参数需另按 Schema 确认。可直接执行的只读建议位于 `next_actions`，Go 类型为 [NextAction](../inspect/next_action.go)。
- `layer` 取 `association/radio/auth/address/control/ap`，`level` 取 `ok/info/warn/fail`。症状 `code` 见[稳定枚举](../diagnose/messages.go)。原因包括[链路质量因素](../quality/score.go)、`authentication_session_missing`、`authorization_vlan_mismatch`、`authorization_vlan_override`、`address_assignment_failure`、`address_conflict`、`access_blocked`、`sticky_client`、`coverage_gap`、`control_link_loss`、`recent_ap_restart`、`roaming_policy`。调用方应保留未识别代码。

### 风险范围与复验

`confirmation=observed` 代表已观测到规则条件，业务影响和根因仍需核实。`needs_verification` 保留原告警与级别，包括没有历史佐证的未运行 AP。汇总的 `count` 按相同条件的明细行计数。`total` 是分组数。单组返回的后续操作保留该组与原对象筛选。

`assessment.list` 中 `outcomes` 为已保存的决策记录数，`linked_outcomes` 仅统计可关联到同批、同设备、同一成功命令和相同时间的有效 pass/fail 记录。时间范围来自关联记录。`policy_ids` 只列已知规则的合法策略摘要。少于两批时无法复验。即使两批都有记录，仍要使用 `risk.compare` 核实范围、硬件、时序、策略和证据。

`scope.devices` 是当前筛选和授权范围的控制器数，包含尚无结论的新设备。`rows[].devices` 是当批确有已保存结论的可见控制器数。版本 2 新增 `linked_devices`，按具备有效关联观测的设备键去重。只有这些键与当前范围的控制器键集合完全相同，`linked_scope_complete` 才为真。同一台控制器的多条记录不能抵消另一台的缺测。

`assessment.list` 首页同时展示最近两轮时，两轮都须满足 `linked_scope_complete=true`，且后批首次观测晚于前批末次观测，才会建议带固定 `before` 与 `after` 的 `risk.compare`。不跳过最近的失败轮次，也不从后续页推荐旧组合。成功列出巡检仍可返回 `ok`，无法推荐时查看 `issues[].code`。

| 原因代码 | 后续核对 |
| --- | --- |
| `assessment_pair_required` | 少于两次有效的已保存巡检。普通采集不产生巡检基线 |
| `assessment_pair_page_required` | 重新读取首页，`limit` 至少为 2 |
| `after_assessment_unlinked`、`before_assessment_unlinked` | 后一轮或前一轮没有可关联观测的通过或异常结论 |
| `assessment_scope_incomplete` | 核对两轮的所选控制器、实际有结论的控制器和具备有效观测的控制器 |
| `assessment_time_overlap` | 两轮时间重叠、顺序倒置或缺时间，不能证明后续状态 |

`wireless inspect risk compare` 与 `netops wireless inspect risk compare` 可在首页同时省略两个 ID。没有合格组合时退出码为 1。只填一个 ID 或不带 ID 请求正偏移量均为参数错误。自动选择成功后，结果和续页命令均固定前后批次。Go 查询、`netops evidence` 和 MCP 仍要求显式提供 `before`、`after`。指定批次缺失时只建议核对同一设备范围的巡检清单，不切换到其他批次。清单建议不能代替逐规则、逐对象的复验。

`wireless health --dry-run --all --json` 复用 `wireless.collect.preview` 的结果契约。默认预览八个维度，复用时限为零。预览不连接设备、不读取凭据、不保存基线。指定选择器时用 `--select` 代替 `--all`。没有匹配目标或动态清单尚未解析完时按证据不完整处理。

按 AP 筛选时，`radio_down` 展开到受影响的射频，`policy_conflict` 展开到受影响的 AP。支持的规则由 [AppliesToAP](../health/details.go) 列出。显式组合控制器、终端或组级规则与 AP 会被拒绝。无法确认 AP 的观测为 `ap_unobserved`，规则不适用为 `not_applicable_*`。未测的在线射频会导致 `not_assessed_wireless.radio_busy`，别的 AP 有实测值也不能补足该缺口。单次巡检没有漫游轨迹，`roaming_history_required` 提示改用已授权的只读 `wireless.roam` 检查连续历史。

每次复验核对每台相关设备的每张必要表。没有严格更新时返回 `not_newer`，可选证据覆盖变化为 `evidence_changed`。同名 AP 至少需要一个相同的 MAC 或序列号，其他可见标识也必须一致。`hardware_changed`、`hardware_unverified`、`object_unobserved` 均应保留原风险待复核。历史决策不补算实测数值。

核对 AP 硬件时排除占位序列号，拒绝组播 MAC、同一 AC 内重复的硬件标识和型号冲突。AP 表须完整且没有解析提示。某轮缺少 MAC 或序列号时，另一轮提供的标识不能在前一轮由同一控制器上的其他 AP 占用。此核对双向执行。对于 `wireless.ap_not_running`，一轮按序列号登记而另一轮已有 MAC 时，只有控制器、AP 名、有效唯一序列号都一致，且两侧各有独立核实的规则结论，才对齐该对象。比较保留告警侧的 `object_key`，不修改保存的批次。两轮策略、时间和所有必要证据仍须满足比较条件。

### 集成和权限

Go 嵌入方为每次请求提供当前可信清单 `Reader.Devices`、环境数据库路径和环境名，多用户服务必须提供 `Authorize`。诊断及弱信号筛选传入有效的 `Models`，风险重算还需 `Inspector`。授权同时检查当前清单和批次归档身份。设备键不是授权凭据。普通结果含管理地址和终端 IP、MAC，请按运维数据保护，禁止外发原始回显、账号、标签、SSID、序列号和配置。

新增操作只读本地已保存的证据，不自动联网。显式定向补采遵守[采集权限及范围](collection-lifecycle.md)。需要复验时由有权限的操作员在前后分别执行 `wireless health --environment lab --select site=hq --collect --json`，保留两次 `collection_id`。AI 可拟案和按执行 ID 只读复核。踢线、封禁、解封及保存步骤仅由人工 CLI 处理。详见[变更与迁移](migration-v2.md)。

`inspect.ValidateQuery` 和 Reader 都拒绝未消费的非零筛选条件。选中同一 IP 的多个候选时，翻页和诊断保留原 IP。使用本地 `--select`、`--exclude`、`--settings` 或 `--no-settings` 时，按 `next_offset` 在原命令上续页，无法表达相同范围时不会生成自动跟随建议。托管端每次调用重新授权。不要仅凭建议存在推断权限。


### 契约升级

已有固定批次参数和授权语义保留。使用严格 JSON 解码或受审访问指纹的工具，应同步更新操作目录、输入输出 Schema 和示例。Go 调用方请使用具名字段构造 `Query`、`Scope`、`Page`、`Finding`、`Assessment` 等公开类型。`Scope` 增加维度切片，整体比较请改用逐字段比较，维度使用 `slices.Equal`。原始 `gaps` 和外层 `issues` 保留。新版读取会将有解析提示的终端表对应的计数留空，避免把无法核实的数量当为零。
