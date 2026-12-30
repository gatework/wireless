# 无线 MCP 能力与证据边界

已知管理 IP 时从 `wireless_controller_list` 取设备键。已知要查的对象时从 `wireless_collection_resolve` 选择固定批次。23 项设备范围查询使用独立的输入白名单，结果含授权范围、行、观测和缺口。详见[数据字典与可运行样例](inspect.md)及[JSON Schema](inspect-schema.json)。

有全环境读取授权时，定位某个终端还可直接用 `wireless.find` 或 `wireless.client`。需要把终端、AP、射频和认证表交给另一个程序关联时，先选定批次与控制器，再分表读取 `wireless.model`。一次回放只读本地私有环境库。没有数据时会返回缺口，补采需要单独授权。

## 交接班巡检

使用 `wireless_shift_review` 提示或直接调用 `wireless_patrol`。从统一入口开始时调用 `netops_patrol`，传入 `{"module":"wireless"}`。这些操作仅回放本地记录。

- 先读 `result.reports[].coverage`。比较 `latest.id` 与报告的 `after`，按 `members / selected` 说明本次评估范围。可选的 `reference` 仅保证授权范围内同批 AP 清单完整。其 `checks` 为另一批次的历史复核，保留独立的时间、规则和数量。
- `result.needs_verification` 是 `result.failures` 的子集。单条看 `confirmation`，变化同时检查报告的 `comparable` 与该条 `change`。不要将两批的数量相加。缺少常规回执或证据过期时不能报告恢复。
- 用 `next_actions` 或具体结果的 `next_action` 取原生操作 ID 和参数。仅在当前授权下复查。例如 `wireless.risk.list` 对应 `wireless_risk_list`，从明细行取完整设备键与 AP 键，再按该批次调用 `wireless_ap_peers`。HTTP 已绑定环境，个人 stdio 保留环境参数。若没有获准的建议，保留缺口，不补造参数、不自动采集。

`wireless_patrol` 接受 `{"focus":"ap"}` 和 `{"focus":"redundancy"}`，总览同时给 `"module":"wireless"`。聚焦只筛选相关明细，`failures`、`needs_verification` 与退出状态仍覆盖本批全范围。`reports[].breakdown` 是本批观察计数，不能与规则命中相加。AP 条目中的 `assessment.kind` 可能是 `suspected_offline`、`flapping`、`long_idle`、`shared_registration` 或 `needs_verification`。它不改变 `confirmation`。

查询时效用 `wireless_coverage`，查询主备清单用 `wireless_redundancy`。两者可无参数调用，无需先解析批次。固定回放时仅后者接受 `collection_id`。按授权检查 `complete`、`historical` 和 `stale` 后再解释样本。参见[字段与计数](inspect.md)。

## 设备范围内的工单

下面两次调用演示只有一个可用批次时的 AP 定位。第二次使用第一步 `result.rows[]` 中 `recommended=true` 的完整批次号。已指定控制器时，两次都传同一 `device_key`。已明确批次时可跳过发现。

```json
{"name":"wireless_collection_resolve","arguments":{"operation":"ap.list"}}
```

```json
{"name":"wireless_ap_list","arguments":{"collection_id":"wireless-synthetic","ap_id":3,"inventory_only":true}}
```

`total` 覆盖全部匹配项。`unique=false` 时报告候选或影响定位的缺口，不能自行选第一行。只有一行时也要核对唯一性。需要终端数时用 `wireless_ap_get`，使用同批次返回的完整 `device_key` 和 `ap_key`。解析提示影响 `clients` 时单列说明，不能据此否定已观测的 AP 运行状态。

| 运维问题 | 按顺序读取 | 能判断的范围 |
| --- | --- | --- |
| 两台控制器是否重复登记 | `ap.list` → `ap.peers` | 对端、角色冲突及全局计数依据，仅限可见的同批设备 |
| 同一终端是否同时出现在多台 AC | `collection.resolve` 传 `operation=risk.list` 和 `rule=wireless.duplicate_mac` → `risk.list` 带同一规则和推荐批次 | 需要同批全部成员的实采终端表。不要限定单台 AC。遇到 `fleet_scope_required` 时说明缺证，保留设备授权范围 |
| 剩余 AP 许可 | `controller.get` 或 `risk.list` 加 `wireless.license_low` | 核对 `capacity` 和 `licenses_remaining`，空值不当作零 |
| 弱信号与繁忙射频 | `client.list` 加 `weak=true` → 同批、同设备、同 AP 和射频的 `radio.list` | 核对观测时间与测量值，高负载本身不能证明用户受影响 |
| 配置与运行偏差 | `ap.check` → `radio.check`，`bss.list` → `service.check` | 分开核对型号、分组、有效信道和已广播服务。缺少 BSSID 时不能把模板配置当作实际广播 |
| 认证成功但未见接入 | `client.associations` → `auth.sessions` | 完整 MAC 未命中时仍可查独立会话。空页、无记录和缺失观测分开解释 |
| 多个终端争用 IP | `client.associations` → `client.diagnose`，必要时查 `risk.list` 的 `wireless.ip_conflict_recent` | 同一 IP 的候选与控制器记录的冲突事件分别核实 |
| 值班时核对 AP 未运行 | `collection.resolve` 传 `operation=risk.summary` 和 `rule=wireless.ap_not_running` → `risk.summary` 带同一规则 → `risk.list` | `needs_verification` 仍属于原级别的告警。按组的计数不能解释为独立事故数 |
| 复验与历史 | `assessment.list` → `risk.compare` | 同一授权范围至少两次已保存巡检才能复验。若缺证或历史不可比，不能确认恢复 |

使用单批接口无法确定反复掉线的持续时长、漫游轨迹或跨批配置漂移。已有全环境授权时可在相应历史窗口查 `timeline`、`roam`、`trend`，先核对采样间隔和历史覆盖。判断配置变化要固定两个批次，核对可比对象、配置来源与观测时间。设备级读取遇到证据不足时留待核实，不回退到更宽权限。

## 配置发现与运行核对

参考[最小采集范围与操作边界](assurance-methodology.md)。先从同批次的 `wireless_radio_list` 和 `wireless_bss_list` 取得 AP 键、射频编号及完整 BSSID。单台控制器使用 `wireless_config_aps` 和 `wireless_config_services` 发现配置，用 `wireless_ap_check` 对账登记、运行、分组与型号。只出现在配置里的 AP 不能判定离线。通过 `wireless_radio_check` 和 `wireless_service_check` 定位差异。`status` 只描述证据完整度，逐个读取 `checks[].verdict` 和 `reason`。只读提示词不能依赖补采权限。

## 常用查询的字段授权

先用 MAC 或 IP 定位。stdio 和 HTTP 默认保留 MAC、IP、设备身份、AP 编号、射频、VLAN、观测时间和缺测原因，省略账号、SSID、AP 名、认证域、设备扩展字段及原始命令。HTTP 的服务权限上限和调用者都必须允许 Wireless 环境级 `sensitive_read`，并在该次调用显式传 `include_sensitive: true`，才可使用账号、SSID、AP 名筛选或从工件读取变更目标。权限不会延续到下一次请求。工件本身还需要服务的共享目录读取权限。个人 stdio 入口不提供名称授权。

```jsonl
{"name":"wireless_find","arguments":{"target":"02:00:5e:10:00:01","select":["id=ac1"]}}
{"name":"wireless_auth","arguments":{"method":"dot1x","user":"alice","include_sensitive":true}}
```

`netops.locate`、`netops.diagnose` 和 `netops.path` 在完成关联后返回设备内的 AP 关联键。固定批次表与重投影维持独立字段清单。它们不接受名称授权参数。

MCP 的 11 个 `*_live` 操作须传非空 `select`，例如 `["id=ac1"]`。终端 MAC 只限定查询对象。请求缺少控制器选择条件会被拒绝。批量采集和巡检留给已授权的运维人员，`watch` 需显式限定范围，在 MCP 缺省一轮。HTTP 直接返回完成结果，stdio 返回后台作业 ID，通过 `netops_watch_status` 查看进度。命令行 JSON 要显式指定正数 `--rounds`。变更只允许规划、查看、人工交接和获授权的只读复核。保存应答与启动配置核验分开，`startup_verified=false` 且缺启动证据时保留 `needs_review`，不得重发。具体处置见[迁移说明](migration-v2.md)。

## 从批次定位终端

下列请求是 MCP 初始化完成后发往模块入口 `/mcp/wireless` 的 `tools/call` 参数。示例来自合成环境 `lab`。使用自己的数据时，依次取上一个结果的 `result.collections[].collection_id`、`result.members[].device_key`。第二页传入 `result.next_offset`，沿用同一设备、批次与表。

```jsonl
{"name":"wireless_collections","arguments":{"limit":1}}
{"name":"wireless_members","arguments":{"collection_id":"wireless-lab"}}
{"name":"wireless_model","arguments":{"collection_id":"wireless-lab","device_key":"8ac93860533c21ffea5109bbc49a91bc1b536cb891810a0f470ebf1d3f0766b3","table":"clients","limit":1}}
{"name":"wireless_model","arguments":{"collection_id":"wireless-lab","device_key":"8ac93860533c21ffea5109bbc49a91bc1b536cb891810a0f470ebf1d3f0766b3","table":"dot1x_sessions","limit":1}}
```

该样例首个终端为 `02:00:5e:10:00:01`，AP ID 为 3，接入 VLAN 为 100，认证授权 VLAN 为 120。终端表的采样时间为 `2025-01-01T00:00:02Z`，802.1X 会话表早两秒。两个 `observation_id` 应分别保留。VLAN 差异提供排查线索，需要结合采样时间与现场策略判断。

统一入口 `/mcp` 可用 `netops_operation_search` 检索 `wireless.model`，再经 `netops_operation_read` 传入 `{"operation":"wireless.model","arguments":{...}}`。HTTP 固定环境。当前配套服务对批次查询要求环境级读取权限，对 `refresh` 要求环境级采集权限并按清单解析选择器。本地 Go 调用方使用 `operator.Operations()` 保留完整 CLI 结果，个人 MCP 必须使用 `operator.AssistantOperations()`。模块入口使用下划线工具名，原生操作 ID 使用点号。

- `collections` 按完成时间排序，缺失时使用开始时间。翻页将 `next_before` 传给 `before`。批次排序无法说明每条证据的新旧。
- `members`、`model` 分页从 `offset=0` 起，三个查询均默认 `limit=50`，允许 1–100。批次 ID 与导入快照 ID 分属不同目录。
- `refresh` 显式选定控制器，例如 `{"select":["id=ac1"]}`，可另传 `exclude` 和 `dimension` 数组。它发起新采集并返回已发布的批次 ID。核对状态及失败成员后再读取。需要允许按年龄复用时使用 `collect`。
- `model` 必填字符串 `collection_id`、`device_key`。结果含 `observations`、`rows`、`total` 与分页信息。行内 `observation_id`、`observed_at`、`source` 归属该表原始命令。优先核对行来源和时间，成员总体来源可能不同。

## 单步查询与排障

先用 `wireless_current` 看每个维度最近一次尝试和实际证据的来源。当前视图可能包含多个批次。需要复核结论时，依次取 `wireless_collections` 和 `wireless_members` 的标识，固定一对 `collection_id` 和 `device_key`。先检查 `coverage` 各行的 `status`、`gaps` 和采样时间，再读取关注的表。

下列每一行都是同一次 `wireless_model` 查询的增量参数。调用前补入上文两个标识，`AP_KEY` 替换为已返回的 64 位小写十六进制键。

```jsonl
{"table":"controller"}
{"table":"aps","ap_state":"Idle"}
{"table":"clients","mac":"0200-5e10-0001","ip":"192.0.2.10"}
{"table":"dot1x_sessions","mac":"0200-5e10-0001"}
{"table":"aps","ap_key":"AP_KEY"}
{"table":"radios","ap_key":"AP_KEY","radio_id":1,"min_usage_percent":70}
{"table":"clients","ap_key":"AP_KEY","rssi_below":20}
{"table":"ip_conflicts","ip":"192.0.2.11"}
```

- 筛选先取交集，随后分页。`total` 统计已核实的匹配行。使用 `next_actions` 继续，手工翻页须保留所有选择条件和证据标识。筛选后零行只表示没有已确认的匹配，`partial` 时还要报告哪些字段无法判断。
- `mac` 接受完整非零单播地址。终端、认证会话、阻止列表按终端 MAC 查询，AP 和射频按 AP MAC 查询，BSS 按 BSSID 查询，冲突可匹配任一端。`ip` 只接受单个无区域标识的 IPv4 或 IPv6 地址，适用于终端、认证会话、AP 和冲突。
- `ap_key` 用于终端、AP、射频、会话和 BSS。在同一控制器内按 AP 名派生，设备更换后可能复用。跨观测关联须核对 AP 编号、时间和身份冲突。`radio_id` 用于这些表中含射频编号的四类记录，单独使用时可命中不同 AP。
- `ap_state` 仅适用于 `aps`，取 `Run`、`Idle` 或 `unknown`。`min_usage_percent` 仅适用于 `radios`，允许 0 到 100，包含边界，未测值不匹配。`rssi_below` 仅适用于 `clients`，允许 1 到 255，匹配严格低于阈值的正值。H3C 的原始信号读数与 dBm 分开。示例阈值用于初筛，不能直接判定故障。
- 缺失或错误的筛选条件组合会返回参数错误。状态未知的射频省略 `radio_up`，未测的利用率省略 `usage_percent`，实测零保留。规则跳过、关联有歧义、控制器缺失时都应报告证据缺口，禁止自动发起处置。
- 只有明确需要新观测且具有采集授权时，先预览范围，再用 `wireless_refresh` 传 `{"select":["id=ac1"],"dimension":["clients","access_points"]}`，保留新批次并重新校验。不要将新旧表拼成一次观测。

## 模型覆盖

| `table` | 结构与关联条件 |
| --- | --- |
| `controller` | 单个 AP 表的 `ap_count` 及 `controller` 统计对象。包含运行、闲置和状态未知的 AP 数量，各射频状态数量，实测数、峰值和可核实的许可余量。整机健康须另查巡检结果 |
| `clients`（默认） | 终端 MAC、IP、接入方式、VLAN、RSSI、信道和 AP、射频编号 |
| `aps` | AP 标识、编号、运行状态及可用地址，未识别状态为 `unknown` |
| `radios` | 同一 AP 表的射频编号、状态、频段、信道和有效利用率。缺少利用率不能当成零 |
| `dot1x_sessions`、`mac_sessions` | 按认证方式分表，返回 MAC、IP、AP 关联键、射频、初始与授权 VLAN |
| `bss` | 仅含 AP 关联键、射频 ID、BSSID 和 VLAN |
| `ip_conflicts` | IP 和前后两个终端的 MAC，时间为表的采样时间 |
| `blocked_macs` | 客户端安全策略阻止的 MAC，静态黑名单需使用 `block.list` |
| `configuration` | 仅含模板、认证域及 AP 数量 |
| `coverage` | 依次列出终端、802.1X、MAC、AP、BSS、IP 冲突、阻止列表、配置八个维度的状态、可用计数和证据。射频与 AP 共用一次观测 |

在同一控制器内用 `ap_key` 关联 AP，用 `ap_key` 与 `radio_id` 关联射频。按 MAC 匹配会话时还要核对时间和关联位置。模型仅支持 `h3c_wireless` 全表命令。终端定点查询、缺失或重复回执、时间或摘要异常、失败回退证据都不能证明全表完整。重复终端 MAC、重复 AP 名等导致 `ambiguous_identity`。控制器打印时有轻微计数漂移会保留可用行并报告 `decode_warning`。较大偏差停止返回该表。只在未筛选、结果完整且 `total=0` 时认定采样表为空。

模型不输出账号、认证域、SSID、AP 名、序列号、自由文本、凭据或命令原文。返回的 IP 和 MAC 仍属于运维数据。静态黑名单走 `block.list`。配置表只返回计数，历史漫游走 `roam` 或 `timeline`。跨控制器移动及长期变化应结合专用查询和明确时间窗核实。

## 模型表回归

在模块目录执行 `go test ./operator -run TestModel`。测试使用合成批次调用本地、个人和绑定环境的注册表，核对表、筛选范围和敏感信息过滤。

| 表 | 关键断言 |
| --- | --- |
| `controller` | 2 台 AP，1 台 Run，1 台 Idle，2 个实测射频，峰值 82% |
| `clients` | 翻页后终端 MAC 改变，客户端 VLAN 独立于授权 VLAN |
| `aps` | 控制器内的 AP 键与终端关联键一致 |
| `radios` | 首个射频 ID 为 1 |
| `dot1x_sessions` | 授权 VLAN 为 120，会话有单独的观测 ID 和时间 |
| `mac_sessions` | 认证类型为 MAC |
| `bss` | 仅含 AP 关联键、射频 ID、BSSID 和 VLAN |
| `ip_conflicts` | IP 和前后两个终端的 MAC，时间为表的采样时间 |
| `blocked_macs` | 客户端安全策略阻止的 MAC，静态黑名单需使用 `block.list` |
| `configuration` | 仅含模板、认证域及 AP 数量 |
| `coverage` | 正常终端表有完整覆盖。另用 `TestModelCoverageDoesNotInventAbsence` 验证不完整维度 |

关联诊断按同一控制器、MAC、认证方式及双方都已知的 AP、SSID、BSSID、射频信息核实会话。候选不唯一、身份冲突或时间相差超过 30 分钟时，不能根据该会话判断 VLAN 冲突。重复 AP 名与射频 ID 也不能用于唯一定位。发布失败设备时保留失败码，公开位置和跨域投影剔除带区域标识的地址及未指定地址。

## 操作清单

`operator.OperationsForEnvironment` 中的 71 项按 HTTP 权限分组。服务端撤下实际安装快照的 `cache.import`，保留预览，完整服务目录有 70 项。表中省略 `wireless.` 前缀，具体目录还受授权和服务配置限制。

| 权限 | 操作 |
| --- | --- |
| `read`（按设备裁剪） | `collection.resolve`、`ap.peers`、`risk.summary`、`controller.list`、`controller.get`、`ap.list`、`ap.get`、`ap.check`、`radio.list`、`bss.list`、`config.aps`、`config.services`、`radio.check`、`service.check`、`client.list`、`client.associations`、`client.diagnose`、`auth.sessions`、`assessment.list`、`risk.list`、`risk.compare` |
| `read`（整个环境） | `current`、`collections`、`members`、`model`、`reproject`、`lookup`、`find`、`client`、`ap`、`auth`、`block.list`、`conflicts`、`rf`、`roam`、`summary`、`health`、`timeline`、`trend`、`status`、`cache.status`、`snapshot.list`、`collect.preview` |
| `sensitive_read` | `cache.import.preview`、`change.show`、`settings.import.preview`、`settings.show`、`settings.validate`、`snapshot.show` |
| `online_read` | `lookup.live`、`find.live`、`client.live`、`ap.live`、`auth.live`、`block.list.live`、`conflicts.live`、`rf.live`、`roam.live`、`summary.live`、`health.live` |
| `collect` | `refresh`、`collect`、`health.collect`、`cache.refresh`、`cache.import` |
| `watch+collect` | `watch` |
| `plan`、`verify` | 分别对应 `change.plan`、`change.verify` |
| `operator_cli` | `cache.prune`、`change.apply`、`settings.import`，返回人工操作指引 |

运行 `go test -count=1 -v -run '^TestModel' ./operator` 可用临时环境库复现样例。测试直接调用原生注册表，核对分页、字段限制、授权、取消、计数与独立证据，不连接控制器。默认只开放只读查询。在线采集、计划和只读复核分别授权，实际设备写入仅由人工 CLI 执行。绑定环境的目录也不注册变更执行回调。
