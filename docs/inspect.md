# 无线对象查询与 AI 数据字典

配置发现支持在保留历史回执状态的前提下重新解析。遇到其他任务并发写库时会整页重读。适用条件见[配置索引与旧批次](configuration-index.md)。

[输入与输出 JSON Schema](inspect-schema.json) · [真实 CLI 输出样例（合成数据）](inspect-example.json) · [18 组托管 MCP 请求与响应](inspect-mcp.json) · [Go 类型](../inspect/types.go) · [可运行样例](../inspect/example_test.go) · [三轮复核](inspection-review.md)

## 先定位，再核实

1. 用 `wireless.controller.list` 读取可见的控制器。查看目标维度的 `collection_id`、`observed_at`、`attempt_id` 和 `fallback`。失败的最近尝试与可用观测可能来自不同批次。
2. 选择一个批次。通过 `controller.get` 查看覆盖，用 `ap.list` 获取 `object.ap_key`。把同一个 `collection_id` 和 `device_key` 传给射频和 BSS 查询。不要把不同批次的几张表拼成同一时刻的状态。
3. 用完整 IP 或单播 MAC 调用 `client.associations`，保留所有候选。若唯一，再调用 `client.diagnose`。用 `auth.sessions` 核实终端 MAC 与两个 VLAN。IP 可能被重用，分页后的第一行不能证明唯一。
4. 查看当前策略对固定观测的判断，用 `risk.list`。复核两次已经保存的巡检，用 `assessment.list` 找到两个批次，再调 `risk.compare`。普通采集不会自动生成巡检结论。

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

操作 ID 均带 `wireless.` 前缀。原生入口把后面的点号换成空格，参数名中的下划线换成连字符。所有操作支持 `limit` 和 `offset`。表中“批次”指 `collection_id`，“设备”指 `device_key`，“AP”指 `ap_key`，“射频”指正整数 `radio_id`。

| 操作 | 必填 | 可选筛选 | `rows[]` 的 Go 类型和语义 |
|---|---|---|---|
| `controller.list` | 无 | 设备 | `Controller` 的 `address` 和 `dimensions[]`，设备未采集时仍可发现 |
| `controller.get` | 批次、设备 | 无 | `Controller` 的 `access_points`、`clients`、`capacity` 和 `licenses_remaining` 均按个数计 |
| `ap.list` | 批次 | 设备 | `AccessPoint` 的 `ap_id`、`address`、`state`、`radios`、`clients`，终端计数需两表时间及身份相符 |
| `ap.get` | 批次、设备、AP | 无 | 同一 AP 投影。查不到时禁止推断 AP 已下线 |
| `radio.list` | 批次 | 设备、AP、射频 | `Radio` 的 `up`、`band`、`channel`、`bandwidth_mhz`、`usage_percent`、`noise_floor_dbm`，分别为开关、频段、信道编号、MHz、百分比及 dBm |
| `bss.list` | 批次 | 设备、AP、射频 | `BSS` 的 `bssid` 与 `vlan`，不返回 SSID |
| `config.aps` | 批次、设备 | 无 | `ConfiguredAP` 返回声明与组成员的并集。`group_key` 是控制器内的组键，`declared` 表示有 AP 自身视图，`local_radio_ids` 只列本机声明的编号 |
| `ap.check` | 批次、设备 | AP | `APDeployment` 的 `configured`、`observed`、`presence`、`capwap`、两个组键和 `ap.group`、`ap.model` 检查。不返回 AP 名或型号原文 |
| `config.services` | 批次、设备 | 无 | `ConfiguredService` 的 `object.object_key` 供关联。`facts` 只含启用、VLAN、接入方式、认证链状态与端点计数 |
| `radio.check` | 批次、设备、AP | 射频 | `CheckedRadio` 包含 `observed`、显式 `admin_up`、`configured.policy`、`configured.sources` 和 `checks` |
| `service.check` | 批次、设备、完整 BSSID `target` | 无 | `CheckedService` 通过 `service_key` 关联配置行。仅比较 SSID，不导出其内容 |
| `client.list` | 批次 | 设备、AP、射频、`target`、`weak` | `Client` 的 `ipv4`、`ipv6`、`bssid`、`vlan`、`access`、`signal_above_noise_db`。信号值是相对噪声的 dB。`weak` 仅保留已测且低于 `weak_below_db` 的记录 |
| `client.associations` | 批次、`target` | 设备 | `Client`，IP 命中时一并给出相同 MAC 的其他候选 |
| `client.diagnose` | 批次、`target` | 设备 | `Diagnosis` 保留 `association`。`unique_in_scope` 仅在可见范围内成立。`model_id` 标识诊断参数。`findings[]` 的 `layer/level/code` 用于分层呈现，`basis=inferred` 表示推断 |
| `auth.sessions` | 批次 | 设备、完整单播 MAC `target` | `AuthSession` 的 `authenticator`、`initial_vlan`、`authorized_vlan` 分别为认证方式、初始 VLAN 和授权 VLAN。会话与接入独立观测 |
| `assessment.list` | 无 | 设备 | `Assessment` 的 `collection_id`、`devices`，按巡检批次时间倒序，仅统计有结论的授权成员 |
| `risk.list` | 批次 | 设备、AP、`rule`、`severity` | `Finding`，按本次配置重算。`basis=reassessed`，不改写保存的历史 |
| `risk.compare` | `before`、`after` | 设备、`rule` | `Transition`，直接比较保存的前后决策，`before` 或 `after` 可为 null |

查询目标仅接受完整 IP 或单播 MAC。禁止用名称、账号、网段、带区域的地址或 MAC 片段作目标。`rule` 是完整规则 ID，例如 `wireless.radio_busy`。`severity` 精确匹配 `info/low/medium/high/critical`。

### 一份契约，三种消费方式

`docs/inspect-schema.json` 按操作 ID 索引。取该操作的 `inputSchema`、`managedInputSchema` 分别校验个人和托管输入，使用对应的 `outputSchema` 或 `managedOutputSchema` 校验结果文档。`make inspect-schema` 从 Go 类型和操作声明重新生成，测试检验文件漂移。MCP 读取 `structuredContent`，CLI 读取 JSON，Go 使用 `inspect.Reader` 和 `inspect.Page[T]`。所有适配器共用 `result` 对应的类型。调用方须先处理 MCP 错误或 Go error，再解析业务状态。

| 字段 | 类型与消费规则 |
|---|---|
| `schema`、`operation`、`result_version`、`request_id` | 外层文档为 `gatework.operation.v2`。用操作 ID 和 `result_version=1` 选择业务结构。请求 ID 仅用于追踪，不作对象键 |
| `status`、`issues[].code` | `ok` 表示查询完成，仍须检查风险行。`partial` 表示存在缺口，原生 CLI 退出 1，并输出可用结果。`result=null` 表示没有可交付的页面 |
| `evidence[]`、`next_actions[]` | 观测 ID 数组和可选后续只读调用。后者包含 `operation` 和 `arguments`，每次重新授权。禁止自动扩大选择范围 |
| `result.scope` | `environment`、固定批次或前后两个批次、已应用的筛选条件、`authorized_only` 和可见设备数 `devices`。比较时设备数为两边可见键的并集 |
| `result.rows/total/offset/limit/next_offset` | 按授权和筛选后再分页，默认 50，范围 1 到 100。`total` 包含未返回的行。只在 `next_offset` 存在时保留原条件续读。发现列表可随新采集更新 |
| `object` | `kind` 和 `device_key` 必备。`ap_key` 为控制器内 AP 名称的稳定摘要，硬件更换时可能不变。`radio_id` 在 AP 内解释。`mac` 是终端 MAC。`object_key` 为私有对象路径的摘要，复验时包含已知硬件身份。不要从摘要推断设备名称 |
| `observations[]`、`evidence_refs[]` | 用 `observation_id` 连接行和观测。每项包含批次、设备、`dimension`、`status`，有证据时保留 `observed_at`、`source` 和 `identity`。时间为原观测时间，JSON 使用 RFC 3339。身份不可核实时不得宣称已匹配 |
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

按 AP 筛选时，`radio_down` 展开到受影响的射频，`policy_conflict` 展开到受影响的 AP。支持的规则由 [AppliesToAP](../health/details.go) 列出。显式组合控制器、终端或组级规则与 AP 会被拒绝。无法确认 AP 的观测为 `ap_unobserved`，规则不适用为 `not_applicable_*`。未测的在线射频会导致 `not_assessed_wireless.radio_busy`，别的 AP 有实测值也不能补足该缺口。单次巡检没有漫游轨迹，`roaming_history_required` 提示改用已授权的只读 `wireless.roam` 检查连续历史。

每次复验核对每台相关设备的每张必要表。没有严格更新时返回 `not_newer`，可选证据覆盖变化为 `evidence_changed`。同名 AP 至少需要一个相同的 MAC 或序列号，其他可见标识也必须一致。`hardware_changed`、`hardware_unverified`、`object_unobserved` 均应保留原风险待复核。历史决策不补算实测数值。

### 集成和权限

Go 嵌入方为每次请求提供当前可信清单 `Reader.Devices`、环境数据库路径和环境名，多用户服务必须提供 `Authorize`。诊断及弱信号筛选传入有效的 `Models`，风险重算还需 `Inspector`。授权同时检查当前清单和批次归档身份。设备键不是授权凭据。普通结果含管理地址和终端 IP、MAC，请按运维数据保护，禁止外发原始回显、账号、标签、SSID、序列号和配置。

新增操作只读本地已保存的证据，不自动联网。显式定向补采遵守[采集权限及范围](collection-lifecycle.md)。需要复验时由有权限的操作员在前后分别执行 `wireless health --environment lab --select site=hq --collect --json`，保留两次 `collection_id`。AI 可拟案和按执行 ID 只读复核。踢线、封禁、解封及保存步骤仅由人工 CLI 处理。详见[变更与迁移](migration-v2.md)。

`inspect.ValidateQuery` 和 Reader 都拒绝未消费的非零筛选条件。选中同一 IP 的多个候选时，翻页和诊断保留原 IP。使用本地 `--select`、`--exclude`、`--settings` 或 `--no-settings` 时，按 `next_offset` 在原命令上续页，无法表达相同范围时不会生成自动跟随建议。托管端每次调用重新授权。不要仅凭建议存在推断权限。
