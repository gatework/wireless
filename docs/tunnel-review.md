# 多控制器采集与主备归并审查

## 一、总体判断与接入方式

同一个 AP 可以在两个管理地址上都有运行中的隧道。直接累加两个控制器的在线数会高估设备规模。直接按终端 MAC 保留最后一行又会掩盖不同接入点上的竞争关联。应保留每台控制器的清单、回执和原始记录，在一次授权查询中，根据每个 AP 的证据决定哪些行可以合并。

| 现场状态 | 清单与采集 | 查询结果 |
| --- | --- | --- |
| 堆叠只有一个逻辑管理入口 | 该入口登记一次 | 显示该入口的原始数据 |
| 两台 AC 各有管理地址，互相备份 | 两个独立设备 ID，尽量在同一批次采集 AP 和客户端 | 每个 AP 独立判断主备，允许两台 AC 同时各自主用不同 AP |
| 备侧终端表为空 | 保留完整空表与采样时间 | 已核实的 AP 仍可归并，主侧终端全部保留 |
| 一侧失联、两边都声明主用、换机或表有异常 | 保留各自回执及缺口 | 可见的竞争证据保留。单独选择备侧时仍能查到该侧记录 |

在 [H3C AP 管理命令说明](https://www.h3c.com/cn/d_202612/2994950_30005_0.htm) 中，`Run` 描述隧道连接状态，`Backup type` 描述该 AP 和当前 AC 的关系。另见 [H3C 高可靠性配置](https://www.h3c.com/cn/d_202507/2576681_30005_0.htm)。本模块不从 IRF 成员、设备名、管理地址顺序、优先级或客户端数量猜测主备角色。

以下命令仅读取已保存的证据。将 `lab`、`ac2` 和 `BATCH` 换成已授权的环境、设备和批次。

```sh
wireless redundancy --environment lab
wireless redundancy --environment lab --collection-id "$BATCH" --json
wireless summary --environment lab --offline --json
wireless ap --environment lab --offline --select id=ac2
wireless ap --environment lab --offline --weak 20
wireless ap AP-1F-01 --environment lab --offline --weak 20
wireless inspect ap list --environment lab --collection-id "$BATCH" --json
wireless inspect client associations --environment lab --collection-id "$BATCH" --target 192.0.2.10 --json
```

### 核对预期接入方式

现场工单可能是“这台 AC 只报主隧道，另一端是否应该存在”。可以在 Wireless 设置文件中按清单设备 ID 声明预期。每组填写一次，设备 ID 不得重复，顺序不规定主备。不配置时沿用原有的全局统计和抽样。

```yaml
redundancy:
  - mode: single
    devices: [ac1]
  - mode: stack
    devices: [ac2]
  - mode: dual
    devices: [ac3, ac4]
```

`single` 表示单台 AC，`stack` 填堆叠唯一的逻辑管理入口，`dual` 填各自使用独立管理地址的两台 AC。只核对同批 AP 实采表，沿用全授权范围的身份、角色和两分钟配对窗口。此声明不触发采集，不改变 AP 或终端的归并、原始告警、处置对象和权限。

| 声明和观测 | `verdict` | 值班核实方法 |
| --- | --- | --- |
| 单入口且没有跨 AC 配对或备隧道疑点，`single_entry` | `not_applicable` | 无需寻找第二个管理入口。堆叠内部状态需另行核实 |
| 双 AC 至少有一组运行配对，且运行记录均在声明的两端配对，`paired` | `match` | 只确认该批次的 AP 隧道关系，不推断整机角色或切换能力 |
| 已核实两端同角色 `role_conflict`，或运行 AP 实际对端位于声明组外 `unexpected_peer` | `mismatch` | 用样本的 `device_key`、`ap_key` 和本批 `collection_id` 下钻 `ap.peers`，核对角色与分组 |
| 可见范围不完整、缺表、时间不可比、回退或过期 | `unknown` | 按 `reason` 核对授权与 `coverage`。证据不足不能推断失去保护或恢复 |
| 双 AC 未见运行 AP `no_running_ap`，或有未证实的运行配对 `peer_unverified` | `unknown` | 核对双方同批 AP 登记情况和隧道角色，单入口出现孤立的备隧道时也需核实 |

在 `wireless.redundancy` v2 结果中，`expectations[]` 仅包含可见组。每组用 `mode` 和 `device_keys` 关联当前声明，`evidence_refs` 只引用允许读取的 AP 观测。可复查复用记录，但复用不能确认配对。只看见一端时保留本端键并给出 `scope_incomplete`，不返回不可见对端的 ID、键、地址或证据。固定批次按当前声明回看当时的观测，不能还原当时的规划。回退和过期批次仅保留原有观测汇总。

组内 `paired`、`role_conflicts`、`unexpected_peers` 按运行 AP 对计数，`unverified` 按待核的运行记录计数。共同 Idle 登记不证明运行配对。跨组的一对可能同时影响两组，不能将各组数量相加当成全网总数。缺证时先看 `verdict` 和 `reason`，未参与核对的零值不表示没有偏差。

## 二、分项审查与实现

1. **采集和结构化。** H3C 对已有的 AP 详细回显提取 `AccessPoint.TunnelRole`，保留原始扩展字段。未知角色不能确认配对。只含分隔线的表不能作为完整空表，末尾的 AP 数量也要校验。纯实时导出复用本轮解析的维度摘要，缓存和实时命令混用时重新解析最终选定的回显。
2. **AP 身份。** `ReconcileTunnels` 先在当前范围统计序列号、硬件 MAC 和控制器身份。要求两张表完整、无解析警告、时间可比、名称一致、型号无冲突。运行中的配对要求有效序列号和同一单播硬件 MAC 均恰有两个来源，且一主一备。AP ID 只用于本机绑定。只有一对控制器已由运行中 AP 证实互备时，才归并同序列号、同名、MAC 无冲突的两条 Idle 注册。保留哪一条空闲记录只影响显示顺序。
3. **终端关联。** 只索引已配对的备隧道上的候选 MAC，再检查所选范围全部关联。两个来源须分别绑定到对应的 AP，两侧的 MAC、SSID、BSSID、射频编号、VLAN、地址、账号和接入认证字段须吻合。信道与安全参数不能互相矛盾。RSSI 和速率允许不同。第三条同 MAC 记录、主侧缺失或证据不足都会保留原始候选。该算法按 AP 行与终端行线性扫描。
4. **采样与时间。** 固定回放使用同一清单，实时查询使用本次请求，环境库按表核对原始采集批次。AP 表之间、参与终端配对的四张表整体跨度均不得超过 `TunnelWindow`（2 分钟）。这是保守的工程阈值，独立于会话关联的 30 分钟窗口。后来的仅终端轮询不会拆散原 AP 清单，也不能借用以前的角色压掉新终端。缺少批次身份的混合缓存保留全部记录。
5. **只读与处置。** `NewIndex` 建立物理索引。`ServiceView(nil)` 只用于已经核实的单个批次，多批次查询传入按管理地址分组的 `TunnelSource`。两个视图共用只读数据。全域列表先归并，再做弱信号过滤和分页。逐台容量、许可证、BSS、认证会话、故障证据、位置原始记录和 `Resolve` 保留设备边界。主备结论不会为踢线或黑名单选定执行设备。跨来源推断目标继续拒绝，显式 MAC 仍列出实际报告关联的设备。
6. **历史和持久化。** 历史读取固定成员与批次摘要，发现相同 ID 的内容变化时整次读取失败。当前视图使用共享存储层的同一读取视图。原始采集和终端位置存储格式保持不变，配对只在本次读取中有效。时间线保留 `replica` 标记，趋势和移动分析每批次只计一次可信关联。发生角色倒换时，已证实的对端、相同 AP 和无冲突的硬件身份可排除虚假移动。到无关同名 AP 的移动仍受正常规则判定。趋势遇到同设备同维度同刻异摘要时拒绝给出方向性结论。

### 复审中修复的边界

| 可复现的工单 | 处理方式 | 核验结果 |
| --- | --- | --- |
| 查询 AP 名恰好符合 MAC 格式 | 只读查询同时检查精确名称、序列号和地址，地址形输入不做名称子串搜索 | `ap` 和 `find` 都能命中，`Resolve` 仍按原规则解析终端 |
| 主侧信号正常，备侧发现不同的弱信号终端 | 清单按 AP 计数，详情按实际报告的控制器拆开。已确认副本的 RSSI 不参与二次判断 | `ap --weak` 能定位备侧独有关联。两侧各有独立弱信号时，清单一行、详情保留两个来源 |
| 只查询一台终端，或只采了它同射频上的邻居 | `HasFullClientTable` 区分定向查询和控制器全表 | 不能用局部查询证明全域无重复 MAC、按整表统计趋势或隐藏另一侧关联 |
| 后到的实采回执比先前复用的表更旧 | 分别核实本次尝试与实际被选中记录的采集来源 | 复用数据不能成为主备正向证据。第三台设备的竞争记录仍可阻止误配 |
| 一台 AC 中同 MAC 存在多条关联 | 有完整解析和可追溯回执的行继续可查，返回歧义缺口 | 同表其他终端仍可见，诊断不会把冲突结果表述为唯一关联 |
| 两次轮询间主备切换，备侧只有 AP 表 | 当批新采的 AP 表可用于识别对端，不能增加终端采样数 | 不虚构跨 AC 漫游。回执重复或同刻记录矛盾时保留缺口，冲突两侧的独立移动仍可查 |

在 Go 调用中，`ClientsOn` 和 `AssociationsOn` 返回指定控制器自己的记录，`Physical()` 允许在原授权范围内回查逐机证据。全域 `Clients` 和 `Associations` 仍按已核实的关联计数。通过名称查看 AP 详情时，备侧如有独立关联，会单列其本地终端和 BSS。统计设备数请使用 `summary.result.tunnels.aps`。

### 输出与升级

- `summary.result.controllers` 保持逐机读数。`result.tunnels` 中的 `ap_rows / aps`、`running_rows / running_aps`、`client_rows / associations` 分别给出原始行数与归并后数量。`backup_replicas`、`idle_replicas` 和 `client_replicas` 是已合并的行数。`unpaired_backups` 是未证实配对的备侧记录。关联数按有效接入关系计算，同一 MAC 的不同接入关系可分别计数。
- `ap.list` 和 `client.list` 的设备筛选与逐机详情可复查双方。全域归并行通过 `evidence_refs` 关联两侧回执。AP 上的终端数仍取该控制器的本地关联表。独立的客户端列表保留备侧独有的终端。低层 `wireless.model` 与 `ReadAssociations` 继续提供物理观测。`DiagnoseStation` 经原始 MAC 表复核成功后返回一个诊断候选，`tunnel_evidence` 给出双方的 AP 与终端回执。
- 严格的 JSON 客户端要识别 AP 的可选 `tunnel_role`、时间线的可选 `replica` 和汇总的 `tunnels`。Go 调用方请使用具名字段初始化新结构。统一 CLI 和 MCP 复用本模块操作目录和结果 Schema，权限和实时采集范围保持原样。
- 重复 MAC、乒乓漫游规则的策略指纹更新到 v3。升级后重新建立这两项的比较基线，保留旧批次与已有结论。见[检查方法论](assurance-methodology.md)。

## 三、回归核查与验收

合成回放覆盖双侧上报、只在一侧出现、角色对调、空闲注册、第三方竞争、同名异机、不同 ID、时窗边界、表缺失、混合缓存、按设备授权、分页与处置。固定快照示例包含 4 行 AP（1 组运行主备、1 组空闲注册）和 4 行终端（1 组可信副本、2 条独立竞争关联）。全域查询保留 2 台 AP 和 3 条关联，单机明细仍可看到该机的 2 行 AP 和 2 行终端。

在相同合成输入下对照 v0.30.0，用 `-benchmem -cpu=1 -count=10` 比较每次操作分配次数的中位数。耗时易受并行编译和其他负载影响，以下只记录分配次数。

| 输入与操作 | v0.30.0 | 本次实现 |
| --- | ---: | ---: |
| 4 台 AC 各 500 个终端，构建索引 | 4,152 | 159 |
| 同规模，按 IPv4 网段解析处置候选 | 57,776 | 8,030 |
| 1 台 AC，1,000 个终端，实时采集并导出 | 约 70,610 | 约 35,520 |
| 200 个终端，60 次轮询，20 个终端移动 | 21,844 | 2,953 |

复审另外比较了同一分支优化前后的合成基准。下表的起点是首轮实现。IPv4 索引按控制器分配关联记录，保留同一地址的所有来源及输入顺序。AP 序列号使用大小写无关的占位符检查，避免为每台 AP 分配小写副本。

| 复审基准 | 分配次数 / 次 | 分配字节 / 次 |
| --- | ---: | ---: |
| 750 条关联，IPv4 均不同 | 884 → 126 | 278,768 → 201,936 |
| 2,000 条关联，共享 250 个 IPv4 | 1,174 → 167 | 558,905 → 512,664 |
| 900 行 AP、1,200 行终端，归并 12 对隧道与 600 个副本 | 996 → 82 | 429,528 → 417,856 |

在独立模块中运行以下检查。真实语料仅在本地执行 `make corpus`，只保留聚合统计。

```sh
make check
make assurance
make stability
make fuzz
make corpus WIRELESS_CORPUS="$WIRELESS_CORPUS"
GOWORK=off go test -run '^$' -bench '^Benchmark(StationIndex|Index|DistinctIPv4|ReconcileTunnels|CollectLive|TrendMobility)$' -benchmem -cpu=1 -count=10 . ./internal/workflow ./trend
GOWORK=off go test -run '^$' -bench '^BenchmarkClientListIP$' -benchmem -benchtime=3x -cpu=1 -count=5 ./inspect
```

现场验收时核对三组等式。AP 原始行数减去两类 AP 副本应等于归并后 AP 数，运行原始行数减去备隧道副本应等于运行 AP 数，终端原始行数减去关联副本应等于关联数。另需独立检查缺证、未配对备隧道、重复 MAC 和逐机回执，不能用这些等式证明采集完整。
