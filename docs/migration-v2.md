# Wireless 迁移到 NetOps v2

> 历史版本说明。下文的目录和覆盖参数适用于旧版。新版本请按 [Gatework 目录布局 v3](../README.md#gatework-目录布局-v3) 初始化独立根目录。

本说明面向从 Wireless v0.21.0 升级的运维人员、Go 调用方和 MCP 集成方。模块路径仍为 `github.com/gatework/wireless`，共享 SDK 改用 `github.com/gatework/netops/v2`，需要 Go 1.27 或更高版本。单仓验证请使用 `GOWORK=off`。

## 一、隔离旧数据并核对配置

1. 暂停旧版 watch 和写入任务。备份设置、旧数据根、快照、环境库和变更日志。记录未决执行 ID，用原版本和原日志复核，禁止重发未决操作。
2. 保留设置文件路径。NetOps 在私有数据根下创建 `v2` 子目录。默认工具目录为 `~/.local/share/gatework/v2/environments/lab/tools/wireless`。给 `GATEWORK_DATA_HOME`、独立缓存根、日志根传原始父目录。不要重复追加 `v2`，不要把旧库、清单、旧计划和租约直接复制进去。
3. 人工 CLI 的 `--environment`、进程 `GATEWORK_ENVIRONMENT`、工具 YAML 的 `environment` 依次优先。服务固定环境具有最高优先级。工具 YAML 在网络档案上逐字段覆盖 SSH，可显式设置 `connect_retries: 0`。相对路径按声明它的文件解析。凭据来自进程或权限为 0600 的凭据文件，进程中的同名值优先。
4. 核对控制器 ID、管理地址、平台、视图和站点。静态清单和命名环境在完整缓存命中时可跳过设备凭据文件。在线 Netdisco 发现仍需先取得清单访问凭据。

### 统一配置来源

把旧凭据文件中的 `WIRELESS_CACHE` 和 `WIRELESS_SNAPSHOT` 移到进程环境或 YAML。离线、复用与联机路径都忽略凭据文件中的这两个值。`--no-settings` 禁用隐式设置文件和隐式 `.env`，仍可显式指定 `--env-file`。设置 YAML 中的相对缓存目录按设置文件所在目录解析，进程和命令行的相对目录按工作目录解析。

| 设置 | 从高到低的优先级 |
| --- | --- |
| 独立缓存和轨迹根目录 | `--cache-dir`、进程 `WIRELESS_CACHE`、`cache.dir`、工具默认目录 |
| 固定快照 | `--snapshot`、进程 `WIRELESS_SNAPSHOT`、`snapshot` |
| 设备凭据文件 | `--env-file`、环境档案 `env_file`、设置文件旁的 `.env`。进程中的同名凭据优先 |

命名环境的控制器回显仍在环境共享缓存中。`status --json` 的 `result.configuration_sources` 提供设置、环境、清单、本地缓存、刷新方式和快照的来源标签。检查服务和人工 CLI 的来源是否一致。标签不含凭据值。显式快照与 `--live` 或可变缓存操作冲突。显式联机查询与可变缓存操作跳过默认快照。

### 动态清单与离线预览

`collect --dry-run` 仅读本地清单。如果还要通过 Netdisco 发现设备，`result.dynamic_pending=true`、`status=partial`、退出码为 1。此时即使 `targets` 是空数组，也不能据此判断实际采集范围为空。需要冻结目标时，请明确指定已核对的环境清单。动态清单过期、地址无效或身份重复时，先修复来源并重新获取清单，再采集控制器。`netdisco.platforms` 可省略，显式指定时只接受 `h3c_wireless`。

先离线检查设置、控制器选择和缓存状态。首次执行没有采样时，检查控制器列表及缺档情况。

```sh
wireless settings validate ~/.gatework/wireless.yml --json
wireless settings show --environment lab --json
wireless collect --environment lab --dry-run --json
wireless status --environment lab --offline --json
```

## 二、重建观测并迁移自动化

旧数据仅用原版本只读查看。新版先用已核对的清单重新采集，所有缓存均重建。新生成的 v2 导出包可用 `cache import DIR --environment lab --dry-run` 核对清单，导入后用 `--snapshot ID` 回放。默认查询读取本地证据。经过授权的 `collect`、`cache refresh` 和 watch 采样会发布环境批次。终端采样保留同一控制器此前最近的认证与射频维度。失败的维度有独立缺口。点查命令不会覆盖整表。

若同一个管理地址曾对应不同设备 ID 或视图，无清单回放会报告身份歧义。此时应提供匹配目标身份的清单。换机后检查新设备是否已重新采集，禁止按相同 IP 直接归并历史记录。

- `collect --all --max-age 5m` 和 `health --collect --all --max-age 5m` 仅复用同一控制器和视图的完整新鲜证据。省略年龄会重新采集。`cache refresh` 强制采集指定范围。原 `--all --select X` 应改成 `--select X`，切勿删去选择条件。参见[采集与证据契约](collection-lifecycle.md)。
- 在 `cache refresh --json` 的 `freshness.controllers[]` 中核对 `attempt`、`refreshed`、`skipped` 和 `stale`。例如刚采集过的设备可以命中缓存，失败后在退避期内会显示 `skipped=backoff`。各命令的 `observed_at` 是观测时间，`last_attempt` 是最近已知采集尝试的开始时间，`published_at` 是环境批次的发布时间。缓存命中或退避不会推进 `last_attempt`，缺少记录时该字段省略。
- 交互式常驻采样使用 `wireless watch --all --interval 2m`。机器输出必须指定正数轮次，例如 `wireless watch --all --interval 2m --rounds 3 --json`。客户端采样计入轮次，全量采集另计。独立 watch 的每次采样和全量采集各自获得新预算，共用连接限流器。单次作业的所有控制器和补充读取共享该次预算。受管调用继续受调用方的总预算约束。
- JSON 调用方读取 `status`、`issues`、`result`、`freshness` 及 `request_id`。诊断文本走标准错误。完整证据下零匹配返回 `ok` 和退出码 0，列表为 `[]`，`find` 返回带空数组的对象。部分所需证据可用时返回 `partial`，无可用证据时返回 `failed`。两者均退出 1。旧的“退出 1 等于未找到”判断应删除。
- `health` 只有显式 `--fail-on` 达到阈值才返回 3。未请求漫游历史导致的规则跳过不降低完整性。时间线的 `client_samples`、`missing_controllers` 和各条 `gap` 反映覆盖，控制器缺测时不推断跨控制器移动。
- MCP 默认使用只读操作。采集、计划、只读复核分别授权。固定批次回放沿用 `collections` 的 `before` 和 `members`、`model`、`reproject` 的 `offset`、`limit`。详见[能力清单](mcp-readiness.md)。仅影响文本显示的 `verbose`、`detail` 和普通文本分页参数不再作为 MCP 参数。
- Go 适配器实现 `ops.Dialer.CheckCredentials` 和带 `*budget.Budget` 的 `ops.Session.Collect`。包装器透传 `ops.IdentityReporter`。同一轮读取用 `ops.RunProbes`，重新采样执行新一轮。`adapter/observations.Current` 返回嵌入 `environment.Member` 的 `observations.Latest`，可读取 `LastAttempt`。

## 三、核对变更和回退

策略独立于计划。默认每次变更最多覆盖 16 台控制器，按完整请求计数。可在 `wireless.yml` 覆盖上限、要求工单并限制执行时间。窗口按工具时区解析。

```yaml
timezone: Asia/Shanghai
changes:
  max_controllers: 8
  require_ticket: true
  windows:
    - "Mon,Tue,Wed,Thu,Fri 01:00-05:00"
```

先离线规划，再用完整计划摘要审阅。以下示例只创建计划和读取审阅记录。检查控制器范围、目标、证据时间、工单、关联踢线、回读和逆向命令。只有 `block`、`unblock` 可以在规划时选择 `--save`。保存流程的版本 `save_policy` 和按控制器 ID 索引的摘要 `save_procedures` 随计划冻结，执行时不能追加或更换。

```sh
wireless change --plan --action block "$MAC" --ticket CHG-123 --save --offline --environment lab --json
wireless change --show "$PLAN_ID" --environment lab --json
```

脚本统一读取 `wireless.change.plan` 的第 2 版结果。存在身份冲突、证据缺失、多候选或无在线关联时，检查 `result.issues[]` 的 `code`、`candidate_count`、`candidate_controllers`、`missing_controllers` 和 `next`。每次最多列出 32 个问题和每个问题最多 32 个候选或缺失控制器，另有 `omitted` 与 `missing_count`。失败时不会签发计划。未明确控制器范围时，先由申请人核对。不要通过自动加上 `--all` 或缩小范围来跳过证据缺口。

当选中控制器的终端关联、802.1X 或 MAC 认证证据标记为 `mismatch` 时，拟案返回 `identity_mismatch`，整批不签发计划。即使手工输入完整 MAC，也不能跳过已发现的冲突。仍可使用只读查询核对原始证据。修正设备身份与清单后，重新采集受影响的维度再拟案。

若仅附带的控制器配置存在身份冲突，拟案会忽略这份配置。静态黑名单预览显示 `static_list=unknown` 和 `expected=recheck`，执行时仍需在目标控制器上读取当前状态。

MCP 的 `change.apply` 仅返回人工 CLI 指引。实际执行要求本地操作系统账号、完整计划摘要及相同的 `--confirm`。执行前重新核对当前清单、策略、授权、工单和窗口。配置、清单及日志目录由受信任的运维人员管理。若执行 ID 输出、初始索引或授权预检失败，先查 `preflight_failure.stage` 和 `sent`。这类本地失败会保留执行记录，不发送设备命令。

执行、展示执行记录和只读复核分开报告三项事实。执行和展示按步骤 ID 查看 `result.facts`，复核查看 `result.steps[]`。

| 字段 | 含义 |
| --- | --- |
| `runtime_verified` | 已取得运行态证据。踢线依靠当次操作前后的关联记录判断，之后重新上线不会推翻已证明的踢线事件 |
| `save_acknowledged` | 设备已确认接收保存操作，并有对应的落盘步骤 |
| `startup_verified` | 有独立核验启动配置的证据。当前 H3C 的保存应答本身无法提供此证据 |

当 `save_required=true` 且已收到保存应答但缺少启动配置核验时，结果为 `needs_review`，退出码为 4。此时仅允许继续已审阅的同一控制器、同一 MAC、由 `requires` 关联的踢线步骤，前提是黑名单运行态已核验、执行日志完整、设备授权仍有效且实时读回确认终端身份和在线状态。拒绝保存、回执不明、身份不符或终端已离线时不会发出关联踢线命令。运行态本就符合计划时跳过对应配置写入和保存。

保留原 `execution_id`，由有权限的人员使用 `wireless change --verify "$EXECUTION_ID" --environment lab --json` 只读复核。中途取消或授权发生变化时，已授权的部分证据会随 `stopped` 和 `not_checked` 返回。读取或关闭会话失败时检查步骤的 `reason`、`diagnostics[].stage` 和 `diagnostics[].code`。汇总文件丢失时，从逐步日志和读回记录恢复。核对独立的启动配置证据，切勿重发未决计划或用当前运行态代替启动配置复核。

每个复核会话开始前都会重新加载控制器清单并检查当前授权。若第一步后控制器被移出清单或调用方失去授权，`stopped=permission_denied`，后续步骤不再连接。写入工单或窗口要求的调整不会阻止仍有读取权限的人员复核。复核回显的控制器身份冲突会产生 `reason=identity_mismatch` 和 `drifted` 诊断，`runtime_verified` 保持为 `false`。

回退前暂停 v2 任务，归档 v2 日志和批次。先核对所有已发送或未决的变更，再恢复旧二进制和原设置。旧版继续读取原数据根，v2 新批次与计划不会自动回写。

## 巡检规则升级与历史比较

升级后，AP 状态、Echo 丢失率、射频状态与负载、许可证余量、覆盖与漫游、射频策略、链路质量、跨控制器重复 MAC 和认证会话规则仍使用原有规则 ID。这些规则的策略摘要已更新，以区分缺失读数、观测时效和邻近 AP 判定的变化。比较旧批次和新批次时，摘要不同的结论标记为 `incomparable`。请在新版本下采集两次完整观测，再确认问题是否已恢复。其余规则沿用原摘要算法，历史记录保持原样。

规则阈值需为非负数，整数和时间换算不能溢出。此前使用大于 100 的百分比阈值抑制告警的配置仍可加载。Go 调用方可通过 `Inspector.PolicyID` 和 `Inspector.NumericParam` 读取本次巡检实际使用的策略摘要和数值阈值。

## 对象查询的兼容性

- 新入口 `wireless inspect`、`netops evidence wireless.<对象>.<动作>`、MCP 下划线工具和 Go `inspect.Reader` 对应[同一份数据字典](inspect.md)。旧的 `wireless.model`、`current` 和快照查询仍可使用。分站点授权从 `controller.list` 开始。边界不同，调用程序请勿把新视图总数当作全环境总数。
- 原有结构增加可选字段。Go 代码请用具名字段初始化 `APCapacity`、`AccessPoint`、`Radio`、`Snapshot`、`APGroup`、`RadioPolicy` 和 `roam.Track`。严格校验旧 JSON 的程序需允许 `licenses_remaining_unknown`、`echo_loss_unknown`、`state_unknown`、`station`、`bands`、`enabled`。原始数值仍可读取，解释前需检查未知标记。点查的 `station` 不能证明同射频的所有终端已采集。
- 旧版 `PolicyFor` 保留。已知频段时使用 `PolicyForBand`，按频段解析 AP 组设置。共用解析器的 `Profile.Bands` 与 `Profile.Radios` 分开，频段绑定的编号为 0，不能把它当作可查询的射频 ID。更新 netparse 后须从原始采集重新解码，原库中的旧判定保持不变。
- 已保存巡检的公开摘要中，无适用对象或无有效样本的正向检查可返回 `unobserved`。单控制器的跨控制器规则保存为 `skipped`。不完整回执可返回 `incomplete`。仅显式的 `pass` 能用于比较恢复。诊断和复验必须检查 `partial` 和行内原因。
- 配套版本为 netparse v0.5.0、wireless v0.25.0、netops-cli v0.15.0、net-mcp v0.15.0。不应仅更新 HTTP 权限清单或手工搬用操作指纹。

### v0.25.0 观测字段

- 新的 `inspect` 子命令占用原裸查询的同名位置。目标恰好叫 inspect 时，显式使用 `wireless find inspect`。
- 旧 `Radio{ID: 1, Up: true}` 保持实测 0 的语义。尚无读数时用 `r := wireless.NewRadio(1)`，获知开关后设置 `r.Up, r.StateUnknown = true, false`，取得真实利用率后设置 `r.Usage, r.UsageUnknown = value, false`。旧 JSON 缺失未知标记时无法追溯该区分，应从原回显重新解码。
- `roam.Track.has_gaps` 记录曾经断档。缺口之后的连续段可以独立形成新事件，不能跨断点连线。AP 与终端观测相差超过 30 分钟时，趋势跳过联合计算并记录 `observation_time_mismatch`。严格解码器及非具名结构体字面量需同步新增字段。
- 比较只接受已核实的同一硬件和逐表更新的证据。旧批次缺少证据时保留不可比状态。新一轮巡检生成后再比较，禁止用一次普通补采充当恢复结论。

### v0.26.0 原子查询与历史复核

- 固定 NetOps v2.7.0 或配套版本。升级统一 CLI 和 MCP 后重新发现工具，复核筛选、实时范围、结果版本与审查清单。Go 结构体请使用具名字段。原生 `ap --weak` 输入非负整数，`inspect client list --weak` 是布尔筛选。
- 对同一批次的 IP、MAC 和 AP 归属逐级核对。跨模块路径须检查 `AssociationVerified`。仅有本地报告、公开投影或历史回退时不能认定当前位置。
- 对于旧版已关闭的 Echo 告警，只有在保留了原始请求量、丢失量、设备身份和观测时间且复验通过后，才可引用原结论。否则保留历史记录并等待新的有效采样。缺失或异常计数不能填零。不得用缺失的输入重建通过记录。
- 无需改写环境库。旧数据继续只读核对。回退前保留新证据和审计记录，使用同一发布组的程序与原有隔离目录。
