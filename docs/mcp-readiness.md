# 无线 MCP 能力与证据边界

定位某个终端可直接用 `wireless.find` 或 `wireless.client`。需要把终端、AP、射频和认证表交给另一个程序关联时，先选定批次与控制器，再分表读取 `wireless.model`。一次回放只读本地私有环境库。没有数据时会返回缺口，补采需要单独授权。

## 从批次定位终端

下列请求是 MCP 初始化完成后发往模块入口 `/mcp/wireless` 的 `tools/call` 参数。示例来自合成环境 `lab`。使用自己的数据时，依次取上一个结果的 `result.collections[].collection_id`、`result.members[].device_key`。第二页传入 `result.next_offset`，沿用同一设备、批次与表。

```jsonl
{"name":"wireless_collections","arguments":{"limit":1}}
{"name":"wireless_members","arguments":{"collection_id":"wireless-lab"}}
{"name":"wireless_model","arguments":{"collection_id":"wireless-lab","device_key":"8ac93860533c21ffea5109bbc49a91bc1b536cb891810a0f470ebf1d3f0766b3","table":"clients","limit":1}}
{"name":"wireless_model","arguments":{"collection_id":"wireless-lab","device_key":"8ac93860533c21ffea5109bbc49a91bc1b536cb891810a0f470ebf1d3f0766b3","table":"dot1x_sessions","limit":1}}
```

该样例首个终端为 `02:00:5e:10:00:01`，AP ID 为 3，接入 VLAN 为 100，认证授权 VLAN 为 120。终端表的采样时间为 `2025-01-01T00:00:02Z`，802.1X 会话表早两秒。两个 `observation_id` 应分别保留。VLAN 差异提供排查线索，需要结合采样时间与现场策略判断。

统一入口 `/mcp` 可用 `netops_operation_search` 检索 `wireless.model`，再经 `netops_operation_read` 传入 `{"operation":"wireless.model","arguments":{...}}`。HTTP 固定环境，上述四项原生操作（含下文的 `refresh`）都要求整个环境的相应权限。非绑定的 `operator.Operations()` 可在参数中指定 `environment`。模块入口使用下划线工具名，原生操作 ID 使用点号。

- `collections` 按完成时间排序，缺失时使用开始时间。翻页将 `next_before` 传给 `before`。批次排序无法说明每条证据的新旧。
- `members`、`model` 分页从 `offset=0` 起，三个查询均默认 `limit=50`，允许 1–100。批次 ID 与导入快照 ID 分属不同目录。
- `refresh` 显式选定控制器，例如 `{"select":["id=ac1"]}`，可另传 `exclude`。它发起新采集并返回已发布的批次 ID。核对状态及失败成员后再读取。需要允许按年龄复用时使用 `collect`。
- `model` 必填字符串 `collection_id`、`device_key`。结果含 `observations`、`rows`、`total` 与分页信息。行内 `observation_id`、`observed_at`、`source` 归属该表原始命令。优先核对行来源和时间，成员总体来源可能不同。

## 模型覆盖

| `table` | 结构与关联条件 |
| --- | --- |
| `clients`（默认） | 终端 MAC、IP、接入方式、VLAN、RSSI、信道和 AP、射频编号 |
| `aps` | AP 标识、编号、运行状态及可用地址，未识别状态为 `unknown` |
| `radios` | 同一 AP 表的射频编号、状态、频段、信道和有效利用率。缺少利用率不能当成零 |
| `dot1x_sessions`、`mac_sessions` | 按认证方式分表，返回 MAC、IP、AP 关联键、射频、初始与授权 VLAN |
| `coverage` | 依次列出终端、AP、802.1X、MAC 四个采集维度的状态、可用计数及证据。射频与 AP 共用一次观测 |

在同一控制器内用 `ap_key` 关联 AP，用 `ap_key` 与 `radio_id` 关联射频。按 MAC 匹配会话时还要核对时间和关联位置。模型仅支持 `h3c_wireless` 全表命令。终端定点查询、缺失或重复回执、时间或摘要异常、失败回退证据都不能证明全表完整。重复终端 MAC、重复 AP 名等导致 `ambiguous_identity`。控制器打印时有轻微计数漂移会保留可用行并报告 `decode_warning`。较大偏差停止返回该表。只在结果完整且 `total=0` 时认定采样表为空。

模型不输出账号、认证域、SSID、AP 名、序列号、自由文本、凭据或命令原文。返回的 IP 和 MAC 仍属于运维数据。BSS、冲突、黑名单、历史漫游和配置没有独立的批次模型表。跨控制器移动及长期变化应结合专用查询和明确时间窗核实。

## 模型表回归

在模块目录执行 `go test ./operator -run TestModelIndependentEvidenceAndPagination`。该测试用同一批次分别调用开放和绑定的注册表，检查下列六张表及敏感信息过滤。

| 表 | 关键断言 |
| --- | --- |
| `clients` | 翻页后终端 MAC 改变，客户端 VLAN 独立于授权 VLAN |
| `aps` | 控制器内的 AP 键与终端关联键一致 |
| `radios` | 首个射频 ID 为 1 |
| `dot1x_sessions` | 授权 VLAN 为 120，会话有单独的观测 ID 和时间 |
| `mac_sessions` | 认证类型为 MAC |
| `coverage` | 正常终端表有完整覆盖。另用 `TestModelCoverageDoesNotInventAbsence` 验证不完整维度 |

关联诊断按同一控制器、MAC、认证方式及双方都已知的 AP、SSID、BSSID、射频信息核实会话。候选不唯一、身份冲突或时间相差超过 30 分钟时，不能根据该会话判断 VLAN 冲突。重复 AP 名与射频 ID 也不能用于唯一定位。发布失败设备时保留失败码，公开位置和跨域投影剔除带区域标识的地址及未指定地址。

## 操作清单

`operator.OperationsForEnvironment` 中的 48 项按 HTTP 权限分组。表中省略 `wireless.` 前缀，具体目录还受授权和服务配置限制。

| 权限 | 操作 |
| --- | --- |
| `read` | `collections`、`members`、`model`、`lookup`、`find`、`client`、`ap`、`auth`、`block.list`、`conflicts`、`rf`、`roam`、`summary`、`health`、`timeline`、`trend`、`status`、`cache.status`、`snapshot.list`、`collect.preview` |
| `sensitive_read` | `cache.import.preview`、`change.show`、`settings.import.preview`、`settings.show`、`settings.validate`、`snapshot.show` |
| `online_read` | `lookup.live`、`find.live`、`client.live`、`ap.live`、`auth.live`、`block.list.live`、`conflicts.live`、`rf.live`、`roam.live`、`summary.live`、`health.live` |
| `collect` | `refresh`、`collect`、`health.collect`、`cache.refresh`、`cache.import` |
| `watch+collect` | `watch` |
| `plan`、`verify` | 分别对应 `change.plan`、`change.verify` |
| `operator_cli` | `cache.prune`、`change.apply`、`settings.import`，返回人工操作指引 |

运行 `go test -count=1 -v -run '^TestModel' ./operator` 可用临时环境库复现样例。测试直接调用原生注册表，核对分页、字段限制、授权、取消、计数与独立证据，不连接控制器。受控执行工具由服务另行绑定，未计入上述目录。
