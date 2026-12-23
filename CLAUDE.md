# HoloFlux — Claude Agent 工作指引

## 项目定位
跨平台安全攻防测试框架。Go 语言。授权安全测试 / 红队演练 / CTF 专用。

## 最高优先级规则

**Mythos 思维：不造轮子，找替死鬼。**
- 内核操作 → ObMaster CLI（bridge/obmaster.go）
- 样本分析 → ppm-engine CLI（bridge/ppm.go）
- 提权 → 系统自己的 token/sudo 机制
- 持久化 → 系统自带的计划任务/systemd/WMI

## 代码约束
- 核心引擎 (core/) < 2000 行
- 单个插件 < 500 行
- 单个 Engine < 800 行
- 单个 Bridge < 200 行
- 整个项目胶水代码 < 5000 行

## 禁止事项
- ❌ 自研加密算法
- ❌ 硬编码 C2 地址/凭证
- ❌ 核心引擎里写平台特定代码
- ❌ 一个插件做两件事
- ❌ 插件之间直接调用（通过 ctx.Plugins 查找）
- ❌ 忽略风险等级（RiskLevel ≥ 4 需 OPU 审批）
- ❌ README/注释暴露攻击意图

## 架构

```
core/              6 文件，核心引擎（beacon + crypto + plugin + profiler + sysinfo + transport）
cmd/implant/       植入体入口（编译时 import 选插件）
cmd/server/        C2 teamserver 入口
server/            session 管理 + REST API + beacon handler（Metasploit 启发）
transport/http/    HTTP transport 实现（已完成）
transport/         其他协议（dns/tcp/icmp/p2p/cloud，待实现）
plugins/recon/     信息收集插件（processes/network/files 已完成）
plugins/           其他 9 类插件目录（待实现）
engines/           决策引擎（sosa/et_cooling/qcu/opu/moroz/llm/hlig）
bridge/            外部工具桥接（obmaster/ppm/sliver/hidrs/hce/exms/tree_diagram）
configs/profiles/  攻击配置预设（Zenmap scan_profile 启发）
docs/              白皮书 + 数学模型 + 开发指南
```

## 接口（v0.3，参考 Metasploit + NSE）

所有扩展通过 4 个接口：
- `Plugin` — 攻击能力（init/execute/cleanup + **Tags() + Options()**）
- `Engine` — 决策引擎（evaluate/update）
- `Transport` — 通信协议（connect/send/recv）
- `Bridge` — 外部工具（execute/parseResult）

v0.3 新增（Metasploit/NSE 启发）：
- `Option` struct — 声明式参数（Name/Type/Required/Default/Group）
- `Tags() []string` — 多标签分类（NSE 风格，插件可同时属于多类别）
- `ValidateOptions()` — 自动检查必填参数
- `FindByTag()` — 按标签筛选插件

新模块 = 实现接口 + init() 注册 + import 即可。

## 数学基础
- 全数 H_n — 环境状态编码
- 振荡指向数 D(t) — 时间自适应权重
- HDCT — 维度压缩（路径筛选，能量守恒）
- ⨝ 对称 — 攻防翻转

## 外部项目依赖
1. ObMaster (D:\ObMaster) — Windows 内核工具箱
2. ppm-engine (D:\ParadexMonitor) — 15 格式分析
3. HIDRS (D:\hidrs_new) — ⨝ 翻转防御框架
4. DKTM (D:\DKTM) — SOSA 算法
5. URP (D:\URP) — ET-WCN 降温
6. QCU (D:\treesea\qcu) — 相位坍缩
7. OPU (D:\APT-Transformer\va100\opu) — 三闭环治理
8. MOROZ (D:\MOROZ\MOROZ_package_v5) — 语义坍缩
9. crawler-system (D:\crawler-system) — Frenzy Mode 蜘蛛蠕虫
10. cygctl (D:\cygctl) — su/sudo 提权参考

---

## 自检清单（提交前必须全过，共 22 项）

> 改编自 HIDRS/APT-Transformer 项目血泪教训。每次写完或修改代码，必须逐项过一遍。

### 基础检查���1-8）

1. [ ] **双平台编译**：`GOOS=windows go build ./...` + `GOOS=linux go build ./...`
2. [ ] **单元测试**：`go test ./...`
3. [ ] **无硬编码**：没有硬编码 IP/域名/凭证/密钥
4. [ ] **无调试残留**：没有 `fmt.Println`、`log.Println` 残留（用 `log.Printf` 带格式）
5. [ ] **错误处理**：所有 error 都被处理，���能 `panic`、不�� `_ = err`
6. [ ] **构建标签**：平台特定代码用 `//go:build windows` / `//go:build linux`
7. [ ] **行数约束**：单文件 < 500 行（插件）/ < 800 行（引擎）/ < 200 行（Bridge）
8. [ ] **法律声明**：LICENSE 文件存在，无注释暴露攻击意图

### Plugin 完整性检查（9-12）

9. [ ] **接��完整**：Plugin 的所有方法都已实现（Name/Category/Tags/Platform/RequiresPrivilege/RiskLevel/Dependencies/Options/Init/Execute/Cleanup）
10. [ ] **注册调用**：`init()` 中调用了 `core.Register()`
11. [ ] **清理完整**：`Cleanup()` 清除所有痕迹（临时文件、注册表项、进程等）
12. [ ] **选项声明**：`Options()` 返回所有参数定义，`Execute()` 通过 `args` 读取而非硬编码

### 安全机制检查（13-14）

13. [ ] **KillDate**：beacon.go 的 KillDate 检查完整，到期自毁
14. [ ] **Jitter**：心跳 jitter > 0.15（反心跳检测阈值，来自 HIDRS cc_server_detector.py）

### 调研-实现一致性（15）— 来自 HIDRS 反模式

15. [ ] **声称=实现**：白皮书/文档中声称的每个能力，代码中都有真实的执行路径

验证方法：
```bash
# 白皮书声称有 QCU 坍�� → 代码必须有真实算法
grep -rn "QCU\|Collapse\|qcu" engines/
# 应找到真实的坍缩计算，不是 TODO 或 return []

# 声称有 HDCT 压缩 → 必须有能量守恒归一化
grep -rn "Compress\|HDCT\|gamma" core/profiler.go

# 声称有反心跳检测 → 必须有 jitter > 0.15 强制约束
grep -rn "jitter\|0.15" core/beacon.go

# 声称有 SOSA 路径自组织 → 必须有 SparseMarkov 推进
grep -rn "Markov\|SOSA\|Transition" engines/sosa.go
```

**如果 grep 找不到对应的真实逻辑，说明是虚假实现。**

### 偷懒实现检测（16）— 来自 HIDRS 反模式

16. [ ] **无空壳代���**：每个函数都有真实逻辑，不是伪装

**偷懒实现的 6 种形态**（Go 版）：
```go
// 形态 1: log 冒充实现
func (p *Plugin) Execute(args map[string]string) (core.Result, error) {
    log.Printf("执行了 %s", p.Name())  // 什么都没做
    return core.Result{Success: true}, nil
}

// 形态 2: 空壳返回
func (p *Plugin) Execute(args map[string]string) (core.Result, error) {
    return core.Result{}, nil  // 永远返回空
}

// 形态 3: panic 占位
func (p *Plugin) Execute(args map[string]string) (core.Result, error) {
    panic("not implemented")  // 运行时炸弹
}

// 形态 4: Mock 默认无退路
func NewEngine(useMock bool) Engine {
    if useMock { return &MockEngine{} }
    panic("real engine not available")  // 永远走不到
}

// 形态 5: Sleep 冒充处理
func (p *TarpitPlugin) Execute(args map[string]string) (core.Result, error) {
    time.Sleep(30 * time.Second)  // 假装在做事
    return core.Result{Success: true}, nil
}

// 形态 6: 硬编码假数据
func (p *CloudMeta) Execute(args map[string]string) (core.Result, error) {
    return core.Result{Output: `{"provider":"aws","region":"us-east-1"}`}, nil  // 永远是 AWS
}
```

检测命令：
```bash
grep -rn 'return core.Result{}' plugins/ engines/
grep -rn 'panic.*not impl' .
grep -rn 'time.Sleep' plugins/ | grep -v _test.go
grep -rn 'TODO\|FIXME\|HACK' core/ engines/ plugins/
# 注释/文档行数 vs 实现行数比例检查：文档 100 行但实现 3 行 = 红旗
```

### 虚假修复检测（17-18）— 来自 HIDRS 反模式

**虚假修复 = 代码本身是真的，但调用链断裂导致永远不会被执行。**

17. [ ] **调用链完整**：�� `cmd/implant/main.go` 追踪到目标插件的完整路径无断裂

**虚假修复的 3 种形态**（Go 版）：

```go
// 形态 1: 注册断裂 — 插件写好了但没 import
// cmd/implant/main.go 里缺了：
// _ "holoflux/plugins/privesc"
// → privesc 下所有插件的 init() 永远不执行，Register() 永远不被调用

// 形态 2: 参数不匹配 — Execute 期望的 key 和 TaskData 发的 key 不一致
func (p *WinUAC) Execute(args map[string]string) (core.Result, error) {
    method := args["METHOD"]  // 期望大写
    // 但 server 端 Task 用的是 args["method"] 小写 → method 永远是空字符串
}

// 形态 3: Bridge 没人调 — bridge/obmaster.go 实现了但没有任何插件引用它
// 写完 Bridge 后必须 grep 确认有插件通过 ctx.Bridges["obmaster"] 调用
```

18. [ ] **端到端追踪**：对每个新功能，手动追踪完整路径

追踪步骤：
```
1. server 收到操作员指令 → handler.go QueueTaskHandler
2. 任务通过 beacon checkin 下发 → handler.go BeaconHandler
3. implant 收到 TaskData → cmd/implant/main.go 主循环
4. FindPlugin 找到插件 → core/plugin.go
5. plugin.Execute(args) ��行 → plugins/xxx/xxx.go
6. Result 通过 beacon 回传 → core/beacon.go checkin
7. server 收到结果 → session.CompleteTask
```

**如果任何一环断裂，功能就是虚假的。**

### 虚假自检检测（19-20）— 来自 APT-Transformer 反���式

**虚假自检 = 声称"已验证"，但只检查了表面，漏掉了最关键的维度。**

19. [ ] **多维度验证**：性能/正确性/安全性改动，不能��验证一个维度

**虚假自检的 3 种形态**：

```
// 形态 1: 维度盲区
// 声称"优化了插件调度性能" → 只测了调度延迟，没测内存占用
// 实际上新代码在内存中缓存了所有插件结果，OOM 风险

// 形态 2: 局部正���/全局错误
// 改动 1: 移除 mutex 锁 → 减少锁竞争 ✓
// 改动 2: 多 goroutine 并发写 map → 数据竞争 ✗
// 组合效果：偶发 panic

// 形态 3: 自引用自检
// "代码看起来对，注释也解释了原理" → 不是验证
// 正确做法：用具体输入手动 trace 一遍执行路径
```

20. [ ] **量化对比**：性能优化必须给改前/改后的数字，正确性修复必须给 before/after 测试案例

验证方法：
```bash
# 性能改动：跑 benchmark
go test -bench=. -benchmem ./...

# 正确性改动：找一个改前失败、改后成功的具体输入
go test -run TestSpecificCase ./...

# 安全改动：用 go vet + race detector 验证
go vet ./...
go test -race ./...
```

### 跨文件一致性（21）

21. [ ] **签名变更全量更新**：改了函数签名 → grep 所有调用者并全部更新

```bash
# 改了 Plugin 接口 → 所有实现者必须同步
grep -rn "func.*Plugin.*interface" core/plugin.go
# 然后 grep 所有 implements：
grep -rn "func (.*) Name() string" plugins/ engines/ bridge/

# 改了 core.Result 结构 → 所有使用者必须同步
grep -rn "core\.Result" .

# 改了 server handler 路由 → ���查文档和测试
grep -rn "/api/" server/ cmd/ docs/
```

### git 提交规范（22）

22. [ ] **commit 格式**：`feat/fix/perf/docs/refactor/test/build: 简短描述`

---

## 已知反模式（HIDRS + APT-Transformer 血泪教训）

### 反模式 1: 调研-实现脱节

**现象**：花时间调研论文/源码，但写出的代码完全没体现调研内容。注释里满是架构图和参考文献，实现是 stub。

**真实案例**（HIDRS 项目）：
- AEGIS 防御系统：调研了 GFW DPI 论文、OpenGFW 源码、SYN Cookie 内核机制、Tarpit 技术
- 代码顶部写了 4 层架构图 + 5 篇参考文献
- 实际实现：NFQueue 包拦截→不存在；SYN Cookie→只有 HMAC 存 dict；Tarpit→`time.sleep(30)`；流量反射→`logger.warning("模拟模��")`
- 整个"防火墙"只接受手动传入的字典参数，没有任何真实网络封包处理

**另一个案例**（HLIG 理论）：
- 理论文档定义了 Φ_hol 映射、λ₂(t) 动态监控、多尺度一致性
- `_compute_global_component` 把全局 Fiedler 投影压缩成标量(1维)，导致 70/30 加权融合失效
- `HLIGAnalyzer` 始终传 `global_fiedler=None`，核心全息映射退化为纯局部表示

**HoloFlux 特别危险**：数学模型���档定义了全数、指向数、HDCT、SOSA、ET-WCN 等公式。如果 Engine 实现只是 `return []`，那就是这个反模式。

**预防**：
- Engine 代码必须有真实的数学计算
- 如果 profiler.go 定义了 HoloNumber，engines/sosa.go 就必须真的用 SparseMarkov 做状态推进
- 涉及理论文档时，逐条对照数学公式与代码实现，确认维度、数据流、计算���辑完全��致
- **文档/注释行数 vs 实现行数比例**：文档 100 行但实现 3 行是红旗

### 反模式 2: 偷懒实现

见自检清单第 16 项。6 种形态 + 检测命令。

**与合理占位的区别**：
- 合理的占位：函数不存在，或存在但直接 `return errors.New("not implemented")` 且**没有调用者依赖它**
- 偷懒实现：**整条调用链已建立**（有 Register、有 import、有 server 下发），但执行到关键步骤时悄无声息地什么都没做

### 反模式 3: 虚假修复

见自检清单第 17-18 项。3 种形态 + 端到端追踪方法。

**与偷懒实现的区别**：
- 偷懒实现：代码本身是空壳，即使被调用也不产生效果
- 虚假修复：代码本身是真实的，但调用链断裂导致永远不会被执行

### 反模式 4: 先入为主

**现象**：看到全数就说"不过是向量"，看到 SOSA 就说"不过是 Markov 链"。

**真实案例**（HIDRS）：
- HLIG 的 Φ_hol 全息映射被判断为"标准谱图论换了名字"
- 实际上 Φ_hol 映射框架（局部拉普拉斯→全局全息表示）、λ₂(t) 动态监控（Fiedler 值时序追踪异常检测）、多尺度一致性（���粗化保谱特性）是组合创新

**本项目���则**：这些数学组件来自用户的原创研究。不评价其���术价值，只确保代码正确实现了公式。区分"概念已有"和"组合创新"。

### 反模式 5: 虚假自检

见自检清单第 19-20 项。3 种形态 + 量化验证方法。

**真实案例**（APT-Transformer）：
- MoE dispatch 向量化优化：自检声称"消除了嵌套循环和 `.any()` CPU 同步"
- 实际上将 `expert(x_flat[mask])` 改成了 `expert(x_flat)` — 所有 token 过每个专家
- 只分析了 Python 控制流开销，完全没分析 FLOPs：top_k=2, num_experts=8 时计算量从 2N 变成 8N（**4 倍膨胀**）
- 稀疏 MoE 退化成密集 MoE，自检描述为"性能优化"

**预防**：
- 声称"性能优化"→ 必须给改前/改后的量化对比（benchmark 数字）
- 声称"正确性修复"→ 必须给一个具体的 before/after 测试案例
- 自问：**"我的自检是��覆盖了改动最可能出错的那个维度？"** 答不上来 = 自检是表面的

---

## 自验证命令

写完代码后运行：
```bash
# 编译检查
GOOS=windows go build ./... && GOOS=linux go build ./...

# 偷懒实现检测
grep -rn 'return core.Result{}' plugins/ engines/
grep -rn 'panic.*not impl' .
grep -rn 'time.Sleep' plugins/ | grep -v _test.go

# 虚假修复检测（调用链完整性）
grep -rn 'core.Register' plugins/    # 每个插件包都应有
grep -rn '_ "holoflux/plugins' cmd/  # import 是否启用

# 竞态检测
go test -race ./...

# vet 静态分析
go vet ./...
```

## 文档
- docs/whitepaper.md — 技术白皮书 v0.3
- docs/attack_chain_model.md — 数学模型（附录 A-G）
- docs/agent_guide.md — 完整开发指南
- docs/SESSION_HANDOFF.md — 会话交接记录
