# HoloFlux

HoloFlux 的 `defense-sim` 提供三种离线演练。你可以回放合成安全事件、比较不同隔离时机对拓扑暴露范围的影响，或观察一个人工生命个体如何在食物分布变化后调整觅食偏好。演练中的主机、拓扑、审批和响应均为模拟。

## 白皮书概览

白皮书 v0.3 将 HoloFlux 定位为模块化、跨平台的安全测试框架。Go 核心负责生命周期、插件注册、环境画像和通信抽象。可扩展部分通过 `Plugin`、`Engine`、`Transport` 和 `Bridge` 接口接入，分别承载功能模块、决策引擎、通信实现和外部工具集成。

| 白皮书主题 | 设计与当前进度 |
| --- | --- |
| 核心框架 | 已提交 Go 模块、插件接口和核心组件。HTTP 传输、服务端、会话管理和部分扩展有本地源码，尚未纳入已推送版本。 |
| 环境画像 | 白皮书用全数表达环境状态，用振荡指向数描述随时间变化的权重，并提出 HDCT 维度压缩。当前核心代码已有全数、能量、距离、压缩和风险画像的基础实现。 |
| 决策与治理 | 白皮书提出 SOSA、ET-WCN、HLIG、QCU、OPU 等组件。它们分别涉及状态转移、调度、拓扑分析、候选选择和运行治理，整体集成仍处于设计阶段。 |
| Frenzy 与人工生命 | 白皮书描述了 Frenzy 生命周期及种群自适应设想。已交付的离线蜘蛛用于比较合成拓扑上的隔离效果，人工生命沙盒则用独立的觅食模型演示记忆、能量和策略调整。 |

白皮书路线图分为四阶段，依次是核心框架、插件与决策引擎、Frenzy，以及高级功能与跨平台验证。当前原框架处于第一阶段的部分实现，本文的快速开始对应已经可以独立运行和测试的防御演练。设计原文和公式见[白皮书](docs/whitepaper.md)与[数学模型](docs/attack_chain_model.md)。


## 快速开始

在仓库根目录运行。需要 Go 1.22 或更新版本。

```powershell
go run ./cmd/defense-sim
go run ./cmd/defense-sim spider -rounds 1,2,3,4 -summary
go run ./cmd/defense-sim life -ticks 40 -shift 21 -seed 7
```

### 合成事件回放

默认场景使用内置样例。同一主机在五分钟内至少登录失败三次，随后发生权限变更时，输出一条 JSON 告警。添加 `-review approved` 或 `-review rejected` 可以演练审批，添加 `-audit` 可以将审批过程输出为 JSON Lines。

```powershell
go run ./cmd/defense-sim -review approved -audit
go run ./cmd/defense-sim -input events.json -threshold 2 -window 2m
```

`-input` 接受 JSON 数组文件。使用 `-input -` 可以从标准输入读取。每条记录包含 RFC 3339 时间戳 `at`、合成主机标识 `host` 和事件类型 `kind`。当前支持 `login_failed` 和 `privilege_changed`，输入会按时间顺序回放。

```json
[
  {"at":"2026-01-01T00:00:00Z","host":"demo-host","kind":"login_failed"},
  {"at":"2026-01-01T00:01:00Z","host":"demo-host","kind":"login_failed"},
  {"at":"2026-01-01T00:02:00Z","host":"demo-host","kind":"privilege_changed"}
]
```

### 合成主机画像

`-profile` 汇总每台合成主机在输入记录中的登录失败、权限变更和关联告警。命中过检测规则的主机标为 `high`，只有权限变更的标为 `review`，其余标为 `routine`。优先级用于排序演练审查工作。

```powershell
go run ./cmd/defense-sim -profile
go run ./cmd/defense-sim -input events.json -threshold 2 -window 2m -profile
```

### 本地防御控制台

运行 `go run ./cmd/defense-sim console` 打开终端中的交互控制台。默认回放内置样例，也可以用 `-input events.json` 导入合成事件，并用 `-threshold` 和 `-window` 调整规则。案件状态保留到本次会话结束。

```text
profiles
cases
review 1 approved
export audit.jsonl
quit
```

`profiles` 显示画像，`cases` 列出案件编号和状态。用 `review 1 rejected` 模拟拒绝审批。`export` 将本次会话的案件审计写入新的 JSON Lines 文件。

### 离线蜘蛛

`spider` 在同一张合成拓扑上运行基线和审批场景。轮次从 1 开始，获批的隔离在指定轮次推进之前生效。已触达的节点仍计入累计触达数。

内置拓扑的基线触达 5 个节点。第 1、2、3 轮批准隔离时，分别触达 2、3、5 个节点。第 4 轮超出演练时长，报告中的 `review_applied` 为 `false`。默认输出逐条审计事件，加 `-summary` 则输出汇总 JSON。

```powershell
go run ./cmd/defense-sim spider -topology topology.json -rounds 1,2 -review approved -summary
```

拓扑文件使用 `seed` 指定起点、`isolate` 指定模拟隔离节点、`links` 定义有向连接。节点标签只是本地模拟数据。

```json
{
  "seed": "entry",
  "isolate": "gateway",
  "links": {
    "entry": ["gateway"],
    "gateway": ["archive"]
  }
}
```

### 人工生命沙盒

`life` 模拟一个个体在苔藓、地衣和蕨类三处觅食。个体记住各处的访问次数和食物估计，按经历更新偏好，同时保留探索机会。觅食消耗能量，食物补充能量，能量耗尽或达到设定轮数时结束。记忆保留在单次运行内。

`-shift` 指定食物丰富区域首次改变的轮次。默认第 21 轮从苔藓切换到蕨类。使用默认种子时，第 20 轮个体根据记忆选择苔藓，第 30 轮已根据后续经历选择蕨类。每行 JSON 记录该轮选择、收获、能量和个体记忆。相同参数和种子可复现相同轨迹。

### 联动演练

在人工生命演练中加入 `-isolate-at`，个体的觅食范围就会随离线蜘蛛的模拟隔离结果改变。内置拓扑将苔藓、地衣、蕨类分别放在起点、工作站节点和网关下游节点。批准隔离网关后，蕨类仍存在，但个体无法抵达，已有觅食记忆会保留。

```powershell
go run ./cmd/defense-sim life -ticks 40 -shift 21 -seed 7 -isolate-at 30
```

输出中的 `accessible_patches` 列出当轮可达区域。去掉 `-isolate-at 30` 可用同一种子重跑无隔离对照。

## 验证

```powershell
go test -count=1 ./cmd/defense-sim
go vet ./cmd/defense-sim
```

用例覆盖检测窗口、模拟审批、审计导出、拓扑输入、隔离时机和觅食偏好的变化。
