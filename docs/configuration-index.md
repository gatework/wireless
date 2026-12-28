# 配置采集与私有索引

## 采集和补采

```sh
wireless collect --environment lab --all --dimension configuration --parallel 50 --dry-run --json
wireless collect --environment lab --all --dimension configuration --parallel 50 --json
```

并发数是上限。目标只有 10 台时最多同时连接 10 台。也可以将 `parallel: 50` 写入当前环境的 `wireless.yml`。调用方施加的并发限制仍然有效。

只有显式执行 `collect`、维度仅为 `configuration` 且 `--max-age` 为零时才启用一次补采。该路径关闭连接器内部重试。首轮发布成功后等待两秒，按原控制器身份和视图选取连接不可达、会话断开、连接阶段超时的失败项，重新核对设备授权和目标约束。补采使用首轮并发上限，最多连接一次。取消、命令超时、认证或主机密钥失败、身份冲突、响应不完整、存储失败、关闭会话报错均不触发补采。混合维度、缓存刷新、watch、预览和处置不使用此机制。

每轮有独立的 `collection_id`、`summary`、`receipts` 和 `dimensions`。指定 `--output` 时，每轮也有独立的导出目录和清单。首轮字段保持原值。只有发生补采时才增加以下两个字段。

| JSON 字段 | 用途 |
|---|---|
| `result.retry` | 定向补采的计划、回执和发布结果。回放补采证据请用这里的批次号 |
| `result.effective_summary` | 按设备键合并两轮已发布结果。控制器只计一次，文本摘要和退出状态使用该结果 |

含配置的采集还返回 `configuration_index`，取值与本轮发布状态一致。核对实际覆盖请读回执与下表。发布成功允许有失败回执。补采全部恢复且无其他错误时退出 0。补采失败、发布失败或证据仍不完整时保留已取得的结果并退出非零。

## 私有环境库

配置命令的原始观测、回执和配置索引由同一个 netops 发布事务提交。写入失败会回滚这一整批。端点关联继续使用既有投影。私有索引保留真实名称、SSID、地址、组和对象间的关系。密钥和口令不进结构化字段，Portal URL 只保留端点。公开导出不包含这两张表。

- `wireless_config_evidence` 每个批次的每台控制器一行。记录观测 ID、采集时间、原文摘要、来源、身份、原始 `receipt_status`、当前 `decode_status`、版本、问题码与对象数。没有可验证响应的失败尝试保留状态，不能建立配置事实。
- `wireless_config_objects` 按批次、设备、类型、名称、作用域、所属对象、型号、射频编号和频段区分对象。`line` 指向规范化回显的声明行或所属段的起始行。`detail` 是按类型编码的 JSON。历史清理时随源批次级联删除。

| `kind` | 记录内容 |
|---|---|
| `controller` | 名称、管理地址、版本、时区、默认域、RRM、静态黑名单是否可判定 |
| `ap`、`group`、`group_member`、`group_model` | AP 自身声明、组、成员、型号。成员的 `declared` 表示是否另有独立声明 |
| `radio`、`binding` | AP 或组下的射频声明、显式模板绑定与 VLAN。组频段与型号下的编号分别保存 |
| `template` | 模板声明、启停状态、接入方式、认证链和 MAC 触发 Portal 的另一条链 |
| `domain`、`radius`、`portal`、`blacklist` | 域认证选择、服务器用途及主备地址、Portal 端点、配置的静态黑名单 |

仅统计解码完整的配置时，可在私有环境库中执行以下参数化查询。设备键在控制器之间隔离同名对象。

```sql
SELECT o.device_key, o.kind, count(*) AS objects
FROM wireless_config_objects AS o
JOIN wireless_config_evidence AS e USING (collection_id, device_key)
WHERE o.collection_id = ? AND e.version = 1 AND e.decode_status = 'complete'
GROUP BY o.device_key, o.kind
```

`client-security ignore-authorization` 和 `ignore-authentication` 各自保留。单独声明的 `sacp anti-sticky interval`、`rssi` 只覆盖对应参数。缺少明确的模板启停指令时，`facts.enabled` 为 null。认证域只在没有对应服务的显式选择时继承 `authentication default`。MAC 触发 Portal 以及 PSK+MAC+Portal 都要核对 MAC 和 Portal 两条认证链。配置关系完整仍需运行证据才能判断业务是否成功。

## 旧批次

旧库可以直接回放，无需先安装表。数据库维护程序可以用 `configindex.Rebuild(ctx, path, environment.CollectionRef{Environment: "lab", Module: "wireless", ID: id})` 离线重建指定批次。操作校验环境、批次摘要、成员和命令证据，事务内替换该批的配置派生行。重复执行保留原始回执、观测、端点投影及当前批次指针。该操作需要本地私有库写权限。

`inspect config aps` 和 `inspect config services` 可以从旧的部分解析回执恢复配置声明。原始采集命令必须可核验且当前解析完整。查询仍报告原来的 `partial` 和 `incomplete_configuration`。此规则仅用于独立配置发现，运行对账、诊断和巡检继续要求原始覆盖完整。

同一环境有并发提交时，检查查询丢弃跨版本的整页数据，分别等待 100、300 和 900 毫秒后重读。持续变化将返回 `collection_changed`。取消立即结束等待。
