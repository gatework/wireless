# wireless

[值班、用户报障与风险复验手册](docs/operations.md) · [无线运维三轮审查与验收](docs/atomic-review.md) · [按控制器、AP、射频和终端查询](docs/mcp-readiness.md)

## 堆叠与双管理地址接入

堆叠使用一个逻辑管理入口时登记一次。主备控制器各有管理 IP 时，两台都加入清单，同批采集 AP 和终端。用 `wireless summary --environment lab --offline --json` 查看 `result.tunnels` 的原始行数、归并数与未配对备隧道。逐机明细和处置保留两个来源。详见[主备识别、批次边界与验收](docs/tunnel-review.md)。

## 每日巡检

| 手头的任务 | 第一条命令 |
| --- | --- |
| 接班，了解最近采集范围、待核实项和变化 | `wireless patrol` |
| 复核同一告警或关联组 | `wireless patrol --detail` 查看引用，再用 `wireless patrol --event "$REF"` |
| 用户报慢，联查无线、交换机等现有证据 | 配套套件中运行 `netops diagnose 192.0.2.10 --symptom slow` |
| 已知报障终端地址或 AP 名称 | `wireless 192.0.2.10` 或 `wireless AP-101` |
| 查授权范围内同一批次的 AP | `wireless inspect ap list` |
| 查哪些 AC 缺采、过期或仍在回退 | `wireless coverage` |
| 离线确认保存一轮巡检会读哪些设备和数据 | `wireless health --dry-run --all` |
| 复验最近两轮已保存的巡检 | `wireless inspect risk compare` |
| 核对主备配对、同角色冲突和单侧观测 | `wireless redundancy` |
| 追查 AP 未运行和射频异常 | `wireless patrol --focus ap` |
| 核对本批主备关系与重复 MAC | `wireless patrol --focus redundancy` |

统一入口可以直接使用 `netops wireless patrol`。查看其他业务时运行 `netops patrol`，跨业务定位用 `netops locate 192.0.2.10`。示例使用当前环境，可加 `--environment lab`。复查时复制结果中的命令，保留环境、批次和对象范围。

用 `wireless review --json` 或 MCP `wireless_review` 查看控制器、接入点和终端相关证据。控制器覆盖中断或 AP 硬件身份冲突时，不能跨缺口推断漫游。核对终端访问还需同目标业务结果。

`wireless patrol` 离线查看授权控制器、AP 和射频的异常。用 `--changes` 筛选已证变化，`--detail` 核对证据。选择两次采集时执行 `wireless patrol --before "$OLD" --after "$NEW" --json`。MCP 的 `wireless.patrol` 同时验证当前和历史设备权限，返回对象键，隐藏 AP 名称、序列号和终端身份。

`wireless_assessment` 使用冻结判定。`wireless_offline_review` 表示常规采集没有已存判定，仅对原始完整证据在内存中复核。没有可靠的两轮回执时，按最近可用观测评估，另列可核验的同范围 AP 清单。历史清单的命中只作参考。来源或策略不同、范围变化、设备更换、证据过期或时钟未推进时不能确认恢复。巡检不发起采集，不写入评估，不核销风险。

单批 Idle 和主备共享登记保留每台控制器的告警与严重度，标记影响待核。CAPWAP Echo 丢失按隧道计，不能将两个控制器的记录直接相加作为物理 AP 故障数。

## Gatework 目录布局 v4

默认根目录为 `~/.gatework`，也可将 `GATEWORK_HOME` 设为独立的绝对路径。升级时在新的空根目录运行 `netops settings init --environment lab`，保留原目录供只读核对。凭据单独交付。历史仅从可验证的原始证据重建，缓存重新采集。

以下路径相对 `environments/<环境>/`。共享配置在 `config/environment.yml`，本模块设置在 `config/wireless.yml`。选择环境使用 `--environment lab` 或 `GATEWORK_ENVIRONMENT=lab`。设置文件及其策略、清单等引用须保留在当前环境的 `config/`。相对路径按所在文件解析，私密凭据另存 `secrets/`。

执行 `netops settings paths --module wireless --environment lab --json` 核对位置。可选诊断日志保存到 `logs/wireless/`，与业务证据分开保留。变更计划保存在 `data/changes/wireless/plans/`，执行摘要与附件保存在 `data/changes/wireless/attempts/<执行 ID>/`。

面向网络管理员的多控制器无线运维工具与 Go 库。它汇聚多台 H3C 无线控制器（Comware V7，R5474–R5814）的以下数据：

- AP、射频、BSS；
- 终端；
- 802.1X 与 MAC 认证会话；
- IP 冲突记录；
- 黑名单；
- 与认证相关的配置。

主要能力：

- 按 IP、网段、MAC、MAC 片段、账号或 AP 名跨控制器定位；
- 展示终端的入网链路与信号质量，并做分层诊断；
- 全局巡检，按站点、SSID 或 AP 对比容量与体验趋势；
- 受控地踢下线或加入静态黑名单。

模块路径 `github.com/gatework/wireless`，要求 Go 1.27+。[设计说明](docs/design.md)介绍领域模型和诊断依据。[工程审查](docs/engineering-review.md)列出风险、修正和回归验证。部署前请核对[上线、监控与回退说明](docs/production.md)。

由 v0.21.0 升级时，请先核对 [NetOps v2 迁移说明](docs/migration-v2.md)和[验收清单](docs/acceptance-v2.md)。通过 MCP 按固定采集批次关联终端、AP 和认证会话，见 [MCP 操作清单、调用样例与证据边界](docs/mcp-readiness.md)。

## AI 与对象查询

直接运行 `wireless inspect ap list` 查看已采集的 AP。每次采集都有一个批次号。所选控制器的 AP 表来自同一可用批次时，独立 CLI 自动选用并显示观测时间。需要选择时，复制提示中的命令即可。用 `wireless inspect controller list` 查看每台控制器各张表的批次。查询只读本地历史。

从清单选择 AP 后，直接运行 `wireless inspect ap get 10`，将 `10` 换成 AP 编号、IP 或表里的 AP 短键。编号重合时用 `--ac 198.51.100.1` 指定控制器管理 IP。详情页提供固定批次的射频、终端和广播查询命令。终端报障可以直接用 `wireless inspect client diagnose 192.0.2.10`。

AI 按目标操作选批次。例如用 `wireless_collection_resolve` 传 `operation=ap.list`，取 `recommended=true` 的批次，再用 `wireless_ap_list` 传 `ap_id` 或 `ap_ip` 和 `inventory_only=true`。仅在 `unique=true` 时按返回的完整对象键继续核实。主备关系查 `wireless_ap_peers`，按规则和核实状态统计告警查 `wireless_risk_summary`。

23 项检查默认显示中文文本，脚本请显式加 `--json`。字段、单位、缺口和权限见[数据字典与样例](docs/inspect.md)、[JSON Schema](docs/inspect-schema.json)和[三轮审查及验收](docs/inspection-review.md)。

[运行检查与配置发现方法论](docs/assurance-methodology.md)给出从授权范围、证据选择到开发与回归的完整工单。使用 `wireless inspect config aps`、`config services` 发现声明，使用 `ap check` 对账登记与运行清单，再用 `radio check` 和 `service check` 核对实测。先运行 `GOWORK=off make assurance` 即可在合成资料上复核差异和缺证处理。

## 构建

```sh
make build          # bin/wireless
make check          # 规范门禁：fmt、tidy、vet、lint、arch、test、vuln
```

## 配置

复制 [examples/wireless.yml](examples/wireless.yml) 到当前环境的 `config/wireless.yml`。用环境配置的 `env_file: ../secrets/devices.env` 引用凭据（权限 0600，参考 [examples/credentials.env.example](examples/credentials.env.example)），也可以直接用环境变量 `NC_H3C_WIRELESS_USERNAME` / `NC_H3C_WIRELESS_PASSWORD`。

根目录 `gatework.yml` 设置 `layout_version: 4` 和 `collect: {parallel: 50}`。在 `config/environment.yml` 中配置本环境的设备、并发总额和模块例外。

```yaml
inventory: devices.yml
collect:
  max_parallel: 50
  modules:
    wireless: {parallel: 10, device_timeout: 10m}
ssh: {host_key_policy: strict, login_timeout: 30s, command_timeout: 5m}
freshness: {fast: 30m, runtime: 2h, running_config: 48h}
```

控制器清单使用平台 `h3c_wireless`。固定运行快照按 `--snapshot ID`、`WIRELESS_SNAPSHOT` 和模块设置 `snapshot` 的顺序选择。普通查询只读本地证据。显式 `--live` 的设备查询、巡检、补采和重试都受同机同一环境目录的并发总额以及宿主资源限制。同一模块有冲突的发布任务会提前失败。上例默认同时处理 10 台控制器，`--parallel` 可临时调高。每台控制器独立计算 `device_timeout`，调用方的更短时限仍生效。

`netops wireless collect --all --kind runtime --dry-run --json` 返回 `result.kind`、`result.plan.requested_dimensions`、`result.plan.max_age` 和 `result.concurrency`。省略 `--kind` 或指定 `both` 采集运行态和当前配置。指定 `running-config` 只采配置。指定 `--dimension` 可按维度选取，不能同时指定 `--kind`。`cache refresh` 和 `watch` 也支持相同范围。只有显式指定正值 `--max-age` 才允许复用，复用上限取请求值和所有所需维度时效中的最小值。模块中的 `cache.ttl` 只能缩短特定维度的有效期。

`wireless status` 同时列出有数据、缺档和仅有失败记录的控制器。用 `--json` 可读取每台控制器的维度观测时间以及已知的最近刷新结果。

旧脚本的 `wireless kick` 通过 `wireless change --plan --action kick MAC_OR_IP` 生成计划。用 `wireless change --show PLAN_ID` 审阅目标和回读命令后，使用 `wireless change --apply PLAN_ID --confirm PLAN_ID` 执行。

定位轨迹保存到 `data/observations/wireless/sightings/`，任务回执写入 `data/jobs/wireless/`，业务事件写入 `data/events/wireless/events.jsonl`。保留 `watch.events.file: "-"` 可关闭文件事件。处置计划、执行记录和证据保存在 `data/changes/wireless/`。清理缓存不会删除漫游轨迹。

## 配置采集

`wireless collect --all --kind running-config --json` 只读采集配置。连接瞬时失败时定向补采一次，两轮各自保留回执。配置对象与原始证据在私有环境库中一同入库。详见[配置采集、私有索引与旧批次回放](docs/configuration-index.md)。

## 按采集 ID 复核无线终端

Go 调用方可使用 `adapter/associations.Read(ctx, database, collectionID, subject, selector)`。传入 `collect --json` 返回的 `result.collection_id` 和完整 IP 或 MAC。结果的 `controllers` 包含本次选中的控制器、客户端维度状态和采集失败原因。`candidates` 保留每个有证据的 AP、观测 ID 和时间。私有环境库还可按相同控制器与 MAC 对照接入 VLAN 和认证授权 VLAN。无线关联本身无法证明 VRF。

公开导出保留 AP 关联。历史库存元数据无法还原时，`inventory_basis` 为 `identity_only`，带设备筛选的查询会跳过这些成员。固定运行快照的 `roam MAC --since 1h` 以各控制器已保存命令的观测时间为窗口终点，`freshness.roaming` 保留窗口和缺测情况。

## 使用

```sh
wireless cache import ~/Documents/Snapshots/wireless --environment lab --dry-run
wireless cache import ~/Documents/Snapshots/wireless --environment lab  # 返回快照 ID
wireless snapshot list --environment lab
wireless snapshot show "$SNAPSHOT_ID" --environment lab
wireless summary --environment lab --snapshot "$SNAPSHOT_ID"
wireless 192.0.2.10                    # 之后：不写子命令，唯一命中直接给终端全景与结论
wireless status                          # 配置、凭据、缓存各维度数据时间、刷新失败
wireless collect --all                   # 并发采集授权范围内的全部控制器
wireless collect --select id=ac1 --select id=ac2 --dimension clients --dimension access_points --dry-run --json
wireless cache refresh --select site=hq --dimension configuration --json
wireless collect --select site=hq --max-age 5m  # 复用五分钟内身份和完整性已核对的观测
wireless find 192.0.2.10             # IP
wireless find d5c7                       # MAC 片段
wireless find 192.0.2.0/24              # 网段
wireless find 10002001                   # 账号（同时按 MAC 片段匹配）
wireless client 0200-5e10-0001           # 终端全景 + 分层诊断
wireless client 192.0.2.10 --live      # 先实时刷新终端与会话再诊断
wireless ap AP-1F-01 --weak 20             # AP 详情、射频、BSS 与弱信号终端
wireless auth --method dot1x --vlan 3100-3199
wireless conflicts --days 7              # 按模式归类：多 MAC 抢 IP / 两 MAC 互抢 / 偶发
wireless summary                         # 控制器概览与 SSID 分布
wireless health                          # 值班首屏，默认前 10 组，--limit 0 展开
wireless health --focus ap --severity high --detail
wireless health --focus redundancy --detail
wireless health --focus evidence
wireless ap --state idle
wireless ap --abnormal
wireless client 192.0.2.10 --symptom slow
wireless inspect ap list                 # 直接查看本地历史中的 AP、射频数量和关联终端数
wireless inspect ap get 10 --ac 198.51.100.1
wireless inspect radio list --ap 192.0.2.21
wireless inspect client list --ap 10 --ac 198.51.100.1
wireless inspect controller list         # 按控制器核对可用批次
wireless inspect assessment list
wireless inspect risk compare --before "$BEFORE" --after "$AFTER"
wireless rf --band 5g                    # 信道规划、终端质量最差的 AP、射频策略问题
wireless roam                            # 全网乒乓与粘滞 Top N
wireless roam 0200-5e10-0001 --live      # 单终端漫游时间线（含 AC roam-track）
wireless timeline 0200-5e10-0001 --since 24h --json  # 跨批次关联、认证与冲突记录
wireless timeline 0200-5e10-0001 --since 30m --include-absent  # 逐台核对完整关联表中的缺席
wireless watch --all --interval 2m             # 持续采样，人读输出和事件记录
wireless watch --all --interval 2m --rounds 3 --json  # 三轮结束后输出一份结果
wireless trend                           # 站点容量与体验，近 24 小时对比前 24 小时
wireless trend --group-by ssid --since 6h --top 10 --json
wireless trend --group-by ap --select id=ac1
wireless change --plan --action kick 192.0.2.10 --environment lab
wireless change --plan --action block --file incident.txt --save --environment lab
wireless change --show "$PLAN_ID" --environment lab
wireless change --apply "$PLAN_ID" --confirm "$PLAN_ID" --environment lab
wireless change --verify "$EXECUTION_ID" --environment lab
wireless block list                      # 从已保存的配置查看静态黑名单
wireless block list --live               # 联机核对控制器当前黑名单
wireless block list --environment lab --snapshot "$SNAPSHOT_ID"   # 从保存的配置核对黑名单
```

通用参数：

- `--environment lab` 选择设备环境。环境文件 `~/.gatework/environments/lab/config/environment.yml` 的 `inventory` 指向设备清单。无线控制器的平台为 `h3c_wireless`。
- `--snapshot ID` 回放该环境内已导入的运行回显。上例的 `SNAPSHOT_ID` 和 `PLAN_ID` 分别取自导入和规划输出。
- 独立运行的缓存使用 `cache/wireless/`，环境中的控制器回显存入 `cache/shared/`。旧 `--cache-dir` 和 `--journal` 参数已停用。
- `--offline` 仅读本地证据。`--live` 联机刷新本次查询所需的数据。
- `--limit N` 限制文本列表的显示条数，默认 50，0 表示全部。显式指定时也限制 AP 列表 JSON。射频与漫游排行的 JSON 仅在显式指定 `--top` 时截断。
- `--verbose` 在终端诊断面板中显示正常项。
- `--select`、`--exclude` 按清单身份、IP、网段或标签筛选控制器，例如 `--select site=hq`。在本地 `controllers` 条目中也可以填写 `id`、`site`、`role`、`model`、`labels`。
- `--json` 或 `--format json` 在标准输出写入一份 `gatework.operation.v2`。脚本按 `operation` 和 `result_version` 选择载荷类型，再读取 `status`、`issues`、`result` 和 `evidence`。日志走标准错误，可用 `request_id` 关联。

退出码：

| 退出码 | 含义 |
| --- | --- |
| 0 | 成功，包含证据完整的零匹配查询 |
| 1 | 数据不完整、证据不可用或执行失败。JSON 根据证据区分 partial 和 failed |
| 2 | 参数或配置无效 |
| 3 | 发现达到指定级别 |
| 4 | 变更执行结论待复核 |
| 130 | 中断 |

## 缓存与刷新

范围、批次、历史与升级请参见[采集与证据契约](docs/collection-lifecycle.md)。

终端查询、控制器概览和健康检查默认读取本地证据。客户端与认证会话默认可复用 30 分钟，其他运行态 2 小时，配置 48 小时。显式启动的 `watch` 默认每 30 分钟检查客户端或认证会话，指定其他运行态维度时每 2 小时检查一次，单独检查配置时每 48 小时一次。混合维度取最短默认周期。显式的 `--interval` 或模块 `watch.interval` 仍然优先。用 `wireless status` 查看数据时间。要查看控制器当前状态，可用 `wireless find alice --live` 刷新本次查询所需的数据，或先运行 `wireless collect --all` 再查询。按年龄复用使用 `wireless collect --select site=hq --max-age 5m`。需要忽略缓存时使用 `wireless cache refresh --select site=hq`。刷新发布新的环境批次，已发布的历史观测保持不变。

`wireless watch --all` 定期采集终端列表、记录终端位置。显式指定 `--dimension` 后只采集所选维度，不执行全量 sweep。`--interval` 最短为 30s，默认使用 `watch.interval`。要定期采集全部维度，可在设置中配置 `watch.sweep`。两类任务串行执行，`watch.sweep_timeout` 默认 30 分钟，包含等待时间。部分控制器失败或本地持久化失败会反映在作业结果中。运行历史可用 `wireless status` 查看。采集或作业失败会写入事件日志，也可配置签名 Webhook。服务与设置示例见 `examples/wireless-watch.service` 和 `examples/wireless.yml`。

## 历史趋势和处置边界

`timeline MAC` 仅读取已选环境的历史批次。终端关联与认证表有各自的采样时间和来源摘要。认证事件保留初始 VLAN 和授权 VLAN。采样中断、同批多个关联或 SSID 改变时不推断漫游。缺测或多处关联返回已知事件和退出码 1。加 `--include-absent` 可查看完整关联表中未见该 MAC 的时间点。单台 AC 未见不能证明终端掉线，先按批次核对其他 AC 和缺测记录。

`health` 将需核实的登记和历史线索单列，保留原始严重度。`--focus`、`--severity` 和 `client --symptom` 只影响文本。`--fail-on high`、已保存的巡检和 JSON 始终使用所选范围的全部原始告警。`ap --state idle|run` 和 `ap --abnormal` 也筛选 JSON。详见[值班与报障](docs/operations.md)。

`health --collect` 将规则汇总和对象证据原子写入本批次。私有环境库保留对象、策略摘要、观测时间及来源。未达到采样门槛、被替换或未再次观测到的对象不能据此认定恢复。

普通 `health` 可用已有快照查询。执行 `health --collect --all --max-age 10m` 时，若复用了终端表，跨控制器重复 MAC 检查缺少本批次的独立回执，`wireless.duplicate_mac` 会跳过并标记 `fleet_clients` 缺证，缺少独立证据的评估会保存为不完整，单独复用 AP 表也可能触发此状态。若原始告警达到 `--fail-on` 阈值，仍优先返回 3。其余缺少必要证据的巡检返回 `partial`（退出码 1）。要获取本批次的完整判重证据，请省略 `--max-age` 重新采集。

`change --plan` 的 `selection.impact` 与每一步绑定，记录关联状态、已知静态黑名单、可逆性与预计影响。`change --show` 复现当时证据。评估不触发额外查询，缺少完整配置时会标为待回读。执行时仍要重新授权和核对控制器状态。

`trend` 只读环境中已有的 collect/watch 记录。可按站点、SSID 或 AP 比较终端峰值、P95、弱覆盖、质量、忙碌、拥塞及漫游率。默认 watch 只有终端采样，缺少射频或对照窗口时返回已知指标、缺测原因和退出码 1。无分母时比率为 null。详见[指标口径与功能路线图](docs/operations-roadmap.md)。

`change --plan` 根据 IP、账号或 MAC 片段定位时要求终端和两类认证证据完整。同一 MAC 出现在多台 AC 的终端或认证表中，即使账号和 IP 一致，也会列出候选与来源并停止推断。其他身份矛盾或缺测同样会阻止推断，`--all` 仅允许明确的多目标。先用 `--select` 缩小范围，或核对后指定完整单播 MAC。单个输入文件最多 1 MiB，展开后最多 500 个不同 MAC。未知在线状态不会生成踢线步骤。执行结论不明时用原执行 ID 复核，避免重复执行。

**受审保存**只适用于封禁和解封。执行与复核分别报告运行态、保存应答和启动配置证据。当前 H3C 驱动只能确认保存应答，缺独立启动证据时整单 `needs_review`，退出 4。若封禁运行态已核实且收到确定保存应答，仅允许继续原计划中依赖该封禁且同控制器、同终端、在线身份复核通过的踢线。禁止根据退出 4 自动重试。

同一份计划首次执行时绑定执行 ID。并发申请或重复提交不能再次写设备。原执行成功后重复提交只读核对。升级前缺少一次性执行记录的计划需重新生成并确认。由 Netdisco 提供的目标必须在线核对当前清单，缓存不可代替。

## 快照格式

```
<snapshot>/<控制器IP>/NN-<命令>.txt   设备回显原文
<snapshot>/<控制器IP>/NN-<命令>.json     command、success、bytes、sha256、prompt、recorded_at
<cache>/.status/<IP>.json                最近一次刷新的时间与失败码（退避依据）
<cache>/journal/<日期>.jsonl              终端位置记录（漫游分析）
```

`cache import DIR` 按环境清单认领采集目录，生成固定快照并按观测时间合并到环境缓存。`--dry-run` 返回预计更新数和快照 ID。用 `snapshot show ID --json` 检查成员身份、状态、摘要和观测时间。一次导入只有部分命令时，查询的 `freshness.controllers` 提供所需维度的证据，缺测维度仍需补采。

## 作为库使用

```go
v := h3c.New(h3c.Options{})
captures, err := snapshot.ReadAll(ctx, set.RuntimeDir()) // set 为已打开的运行快照
if err != nil {
	return err
}
var snaps []*wireless.Snapshot
for _, c := range captures {
	snaps = append(snaps, v.Decode(c))
}
ix := wireless.NewIndex(snaps...)
q, _ := wireless.ParseQuery("0200-5e10-0001")
for _, view := range ix.Find(q).Clients {
	fmt.Println(view.Controller.Label(), view.Client.APName, view.Access)
}
```

## 测试层次

| 层次 | 入口 | 说明 |
| --- | --- | --- |
| 单元 | `go test ./...` | 合成样例，不访问网络或设备 |
| 控制器脚本集成 | `make scripted`（包含在 `make check` 中） | 内存中模拟 H3C 会话，验证采集、缓存复用、终端变更与 watch 记录 |
| 稳定性 | `make stability` | 重复竞态、故障恢复、进程退出和规模基准，全部使用合成数据 |
| 模糊 | `make fuzz` | 全部 H3C 解析器 |
| 私有语料 | `make corpus WIRELESS_CORPUS=~/Documents/Snapshots/wireless` | 逐台解码、诊断和巡检真实快照，只输出聚合计数 |

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v2.4.0/docs/cli-contract.md)。

`wireless settings show --json` 显示配置路径及来源。`wireless settings validate FILE` 校验设置文件的字段与类型。

用 `wireless settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。

## 在固定批次中重建观测

使用统一 CLI 的 `netops evidence wireless.reproject --environment lab --collection-id ID --device-key KEY --json`，或调用完整 MCP 目录的 `wireless_reproject`。从同一领域的成员页取得设备键。可查询 `bindings`（默认）、`aps`。通过 `table` 选择表，使用 `limit` 和 `offset` 分页。

本次查询在内存中从逐命令证明重新解析，不覆盖已保存的私有投影。结果包含解析契约 `wireless.observation/1` 及可核对的原观测引用。请同时查看缺口。证据不足时，空行集不能证明设备没有对应对象。新采集必须另行调用 `wireless.refresh` 并给出 `select`。
