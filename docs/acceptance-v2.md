# Wireless v2 联合验收

## 一、先确定升级边界

以 Wireless v0.21.0 为对照，业务模块仍在原 Go 模块路径上。候选工作区已有 NetOps v2 依赖、独立目录、采集回执、私有环境库、单次执行索引和固定批次查询。本轮重点检查这些能力在部分成功、身份冲突、缺测、重复执行和多入口场景下能否保持一致。对照 [工程审查](engineering-review.md) 和 [迁移说明](migration-v2.md) 逐项核实。

仅验收 H3C Comware 现有能力。现场固件、私有语料、长时间并发规模和启动配置独立回读需要另外取证。新厂商、独立 BSS 模型和更多历史表不在这次切换范围。共享库仍有候选依赖时使用隔离工作区，任何候选构建都不能覆盖已安装工具或访问旧数据根。

## 二、逐层复现

### 采集与回放

| 核对位置 | 检查方式 | 应有结果 |
| --- | --- | --- |
| 设置、身份与预览 | 同一选项分别配置为文件、进程、命令行。让清单包含同地址异视图、未知平台或未完成的动态发现 | 查看来源标签，非法值明确失败。预览不联机，动态发现尚未完成时报告范围不完整 |
| 采集与缓存 | 对一个成功控制器和一个超时控制器执行采集、按年龄复用、失败退避和重采 | 核对请求数量、每个维度的状态与回执。设备键含视图，缓存复用不推进尝试时间。较早的成功不能掩盖最新失败 |
| 终端、认证、AP | 用合成样本分别制造地址损坏、同 MAC 多会话、旧会话、同名 AP 和重复射频编号 | 返回可核实事实和冲突原因，不推断唯一授权、漫游或 VLAN 问题。利用率未知与实测零可区分 |
| 巡检与趋势 | 固定两个批次，第二批撤掉一个维度，再重放 | 只发布可追溯到本批次的评估。未知不算恢复，缺分母不生成比例。空表、失败和多重关联之间不连接轨迹 |
| 终端变更 | 在回环模拟器逐一验证拒绝、无发包预检、封禁与关联踢线、保存应答、重复申请、失联和只读复核 | 计划绑定范围、工单和保存规程。已发包但证据不足时保留执行 ID、已知步骤和未核实范围。重复申请不能再次写设备 |

### CLI 与 MCP

命令默认保持人读输出。机器调用使用 `--json` 或 `--format json`，标准输出只能含一个 JSON 文档。先校验 `schema=gatework.operation.v2`、非空 `request_id`、`operation` 和正整数 `result_version`。依据 `status` 决定是否消费结果，依据 `issues[].code` 分类，保留 `evidence`。部分结果和待复核结果都可能有非空 `result`。不得根据数组长度判断设备侧是否执行成功。

| 兼容性变化 | 验收方法 |
| --- | --- |
| 查询与变体 | `wireless IP` 对应 `wireless.lookup`，显式在线对应 `.live` 后缀，`collect --dry-run` 对应 `wireless.collect.preview`，`health --collect` 对应 `wireless.health.collect`。每个操作独立核对版本 |
| 结果版本 | `collect` 和 `collect.preview` 用 3。常用查询及其实时变体、状态、健康检查、时间线、趋势、`cache.refresh`、`watch`、`assessment.list`、`redundancy` 和原生变更回执用 2。固定批次模型、其余 `inspect` 对象查询、`refresh`、设置、快照与 MCP 的 `change.apply` 人工交接用 1。以注册操作元数据与 `internal/cli.ResultVersion` 为准 |
| 轮次与取消 | CLI 的 JSON watch 拒绝未设置或非正轮次。真实计时测试核对两次采样间隔、断开 HTTP 后停止和 stdio 后台任务结束。中断或超时仍保留已完成的状态 |
| 查询授权 | 对同一 MAC 分别执行默认查询、已授权的显式名称查询、再次默认查询。核对两次默认响应均无姓名、账号、SSID、AP 名或原始命令。工具描述、参数校验与执行必须遵循同一授权。批次模型和重投影禁止扩展名称字段 |
| 变更与交接 | `wireless.change.plan`、`show` 和 `verify` 使用版本 2。MCP 的 `change.apply` 仅返回 `requires_operator`。用 CLI 查看原始计划和确认摘要，模拟器中由 CLI 执行。复核不下发，保存应答不能证明启动配置生效 |
| 日志 | 仅单独进程通过 `GATEWORK_LOG_LEVEL` 启用结构化日志。按 `request_id` 对照同次调用的采集、执行及完成事件。日志中不得出现查询原文、命令、设备回显或凭据 |

候选联验在包含相互匹配的业务模块和入口的工作区中运行。以下示例从 Wireless 仓库开始，父目录包含候选 `go.work`，仅使用合成样本和回环服务。

```sh
export GOWORK="$(cd .. && pwd)/go.work"
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly
unset WIRELESS_CORPUS
go test -race -shuffle=on -count=1 -tags scripted ./...
go vet ./...
golangci-lint run ./...
make GOWORK="$GOWORK" cli-contract stability fuzz
go test ../netops/cli ../netops/cache ../netops/ops ../net-connector/bootstrap
go test ../netops-cli/suite ../net-mcp/internal/server ../net-mcp/cmd/net-mcp
(cd ../net-mcp && python3 -B scripts/verify-routes.py --domains wireless --parallel-transports)
```

### 2026-12-26 候选工作区验收记录

| 范围 | 已验证的结果 |
| --- | --- |
| Wireless | 19 个包通过带 `scripted` 标签的全量竞态检查，`go vet` 和 lint 通过。关键采集、变更和回放用例另行重复三轮。H3C 解码器完成 60 秒模糊测试，共 71,866 次执行 |
| 共享实现 | NetOps 的 CLI、缓存、操作包与 Net-connector 的启动包通过竞态检查。五个仓库的架构规则通过。使用临时文件代理在 `GOWORK=off` 下演练了 Wireless 的依赖校验和独立测试 |
| 命令行 | 真实二进制的 32 个帮助页、设置 JSON 和退出码通过契约校验。另行检查参数失败时的操作 ID 与版本 |
| 两个入口 | 跨域无线查询、MCP 路由和已审访问绑定通过测试。HTTP、stdio 各覆盖 48 个 Wireless 工具，分别校验 83 和 75 份返回。两种 HTTP 入口的执行请求均只交接给人工 |
| 设备会话 | H3C 回环模拟器验证显式只读采集、限次采样和人工 CLI 处置。仅收到保存应答时整单保留待复核，关联踢线受原计划和在线身份约束，重复申请没有再次写入 |

这组结果来自合成数据和本地候选依赖。重新链接其他版本、增加可见字段或调整计划策略后，需重新核对访问绑定和双入口行为。

## 三、切换条件和回退

1. 在临时目录导出 `net-mcp/testdata/accesscatalog` 的声明，检查每项变更的权限、作用范围和输入输出，再更新已审清单。以 `TestPublishedAccessBindings` 核对实际链接版本。同一组回环样本必须在 HTTP 与 stdio 获得一致的操作身份和状态。脚本不调用外部模型。
2. 上游正式发布后在干净检出中以 `GOWORK=off` 运行各仓的独立门禁，确认模块版本、校验和与构建物。工作区及临时文件代理演练只能证明候选代码组合。两个入口和业务包应按同一组已验证版本切换。
3. 对照[上线说明](production.md)验证获准的现场语料及小范围只读采集。保留旧程序只读查询，新目录重新采集。暂停旧采样和所有写入，核清未决执行，确认查询和监控正常后再恢复调度。
4. 失败时停止新写入，留存新数据根和执行日志。旧工具只读取旧数据。缺启动证明、计划已消费或失联时，保持人工复核，禁止重发或把旧授权复制到新目录。
