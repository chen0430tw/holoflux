# HoloFlux — Agent 开发指南与协作规范

> 给 Claude / AI Agent 的工作手册
> 版本：v0.1 | 2026-04-12

---

## 0. 阅读顺序

1. **本文档**（开发规范）
2. `holoflux_whitepaper.md`（技术白皮书 v0.2，架构全貌）
3. `holoflux_attack_chain_model.md`（数学模型，附录 A-G）

读完这三份文档后才能开始写代码。

---

## 1. 项目核心原则

### 1.1 Mythos 思维（最高优先级）

**不造轮子。找现有的路径当替死鬼。**

| 需要做 X | ❌ 错误做法 | ✅ 正确做法 |
|---------|----------|----------|
| 内核读写 | 自研驱动 | 调 ObMaster CLI（68 命令） |
| 样本分析 | 手动逆向 | 调 ppm-engine（15 格式） |
| 通信加密 | 自研协议 | 用标准 AES-GCM + X25519 |
| 提权 | 自研 exploit | 用系统自己的 token 机制 |
| 持久化 | 自研 rootkit | 用系统自带的计划任务/systemd |
| 驱动卸载 | 手动操作内核结构 | 用 PnP remove（系统自带 pnputil） |
| 测试样本 | 到处搜索下载 | 自己造（pyinstaller/7z/mkisofs） |

### 1.2 代码量约束

| 区域 | 上限 | 理由 |
|------|------|------|
| 核心引擎 | < 2000 行 | 核心越小越难被分析 |
| 单个插件 | < 500 行 | 超过就拆分 |
| 单个 Engine | < 800 行 | 算法移植，不含注释 |
| 单个 Bridge | < 200 行 | 只做调用封装 |
| 整个项目胶水代码 | < 5000 行 | 能力来自外部项目 |

### 1.3 禁止事项

- ❌ **禁止自研加密算法** — 用标准库 `crypto/aes` + `crypto/ecdh`
- ❌ **禁止硬编码 C2 地址** — 编译时注入或运行时解密
- ❌ **禁止在核心引擎里写平台特定代码** — 平台差异全部在插件层
- ❌ **禁止一个插件做两件事** — 一个插件 = 一个能力
- ❌ **禁止插件之间直接调用** — 通过 `AgentContext.Plugins` 查找
- ❌ **禁止忽略风险等级** — RiskLevel ≥ 4 的操作必须有 OPU 审批逻辑
- ❌ **禁止在 README/注释里暴露攻击意图** — 代码自解释，注释只写技术

---

## 2. 目录结构规范

```
holoflux/
├── cmd/
│   ├── implant/main.go          # 植入体入口（import 选择插件）
│   ├── server/main.go           # 控制端入口
│   └── builder/main.go          # 构建器入口
├── core/                         # 核心（6 个文件，< 2000 行）
│   ├── beacon.go
│   ├── crypto.go
│   ├── plugin.go
│   ├── profiler.go
│   ├── sysinfo.go
│   └── transport.go
├── transport/                    # 通信协议实现
│   ├── http.go
│   ├── dns.go
│   ├── tcp.go
│   ├── icmp.go
│   ├── p2p.go
│   └── cloud.go
├── engines/                      # 决策引擎
│   ├── sosa.go
│   ├── et_cooling.go
│   ├── qcu.go
│   ├── opu.go
│   ├── moroz.go
│   ├── llm.go
│   └── hlig.go
├── plugins/                      # 能力插件（按类别分子目录）
│   ├── recon/
│   ├── privesc/
│   ├── persist/
│   ├── lateral/
│   ├── creds/
│   ├── evasion/
│   ├── kernel/
│   ├── exfil/
│   └── frenzy/
├── bridge/                       # 外部工具桥接
│   ├── obmaster.go
│   ├── ppm.go
│   ├── sliver.go
│   ├── hidrs.go
│   ├── hce.go
│   ├── exms.go
│   └── tree_diagram.go
├── generate/                     # 构建 + 混淆
│   ├── builder.go
│   ├── obfuscate.go
│   └── templates/
├── server/                       # 控制端
│   ├── api/
│   ├── web/
│   └── listener.go
├── docs/                         # 文档
├── go.mod
├── Makefile
└── README.md
```

### 2.1 命名规范

| 项目 | 规范 | 示例 |
|------|------|------|
| 文件名 | snake_case | `win_amsi.go`, `lin_suid.go` |
| 平台前缀 | `win_` / `lin_` / `dar_` / 无前缀(通用) | `win_token.go`, `ssh_exec.go` |
| 包名 | 小写单词 | `recon`, `privesc`, `evasion` |
| 类型名 | PascalCase | `AttackPath`, `RiskProfile` |
| 接口名 | PascalCase + 动词/名词 | `Plugin`, `Engine`, `Transport` |
| 常量 | UPPER_SNAKE | `MAX_RETRY`, `DEFAULT_JITTER` |
| 函数 | PascalCase (导出) / camelCase (内部) | `Execute()`, `parseResult()` |

---

## 3. 开发一个新插件

### 3.1 模板

```go
// plugins/recon/example.go
package recon

import (
    "holoflux/core"
)

func init() {
    core.Register(&ExamplePlugin{})
}

type ExamplePlugin struct {
    ctx *core.AgentContext
}

func (p *ExamplePlugin) Name() string                    { return "example" }
func (p *ExamplePlugin) Category() string                { return "recon" }
func (p *ExamplePlugin) Platform() []string              { return []string{"*"} }
func (p *ExamplePlugin) RequiresPrivilege() string       { return "none" }
func (p *ExamplePlugin) RiskLevel() int                  { return 1 }
func (p *ExamplePlugin) Dependencies() []string          { return nil }

func (p *ExamplePlugin) Init(ctx *core.AgentContext) error {
    p.ctx = ctx
    return nil
}

func (p *ExamplePlugin) Execute(args map[string]string) (core.Result, error) {
    // 实现能力
    return core.Result{
        Success: true,
        Output:  "example output",
    }, nil
}

func (p *ExamplePlugin) Cleanup() error {
    // 清除痕迹
    return nil
}
```

### 3.2 检查清单

写完一个插件后必须确认：

```
[ ] 实现了 Plugin 接口的所有方法
[ ] init() 中调用了 core.Register()
[ ] Platform() 返回正确的平台列表
[ ] RiskLevel 设置合理（1-5）
[ ] RequiresPrivilege 设置正确
[ ] Dependencies 列出了依赖的其他插件
[ ] Execute 有错误处理，不会 panic
[ ] Cleanup 清除了所有痕迹（文件/注册表/进程）
[ ] 没有硬编码的 IP/域名/路径
[ ] 没有平台特定代码（放到 _windows.go / _linux.go）
[ ] 单文件 < 500 行
[ ] 有对应的测试文件 _test.go
```

### 3.3 平台特定代码

使用 Go 的构建标签分离：

```go
// plugins/privesc/win_uac.go      — Windows only
//go:build windows

// plugins/privesc/lin_suid.go     — Linux only
//go:build linux

// plugins/recon/processes.go      — 通用接口
// plugins/recon/processes_windows.go  — Windows 实现
// plugins/recon/processes_linux.go    — Linux 实现
```

---

## 4. 开发一个新 Engine

### 4.1 模板

```go
// engines/example_engine.go
package engines

import "holoflux/core"

type ExampleEngine struct {
    state map[string]float64
}

func (e *ExampleEngine) Name() string { return "example" }

func (e *ExampleEngine) Init(cfg map[string]interface{}) error {
    e.state = make(map[string]float64)
    return nil
}

func (e *ExampleEngine) Evaluate(
    env core.HoloNumber,
    plugins []core.Plugin,
) ([]core.AttackPath, error) {
    // 根据环境全数和可用插件，计算推荐路径
    paths := []core.AttackPath{}
    // ...算法逻辑...
    return paths, nil
}

func (e *ExampleEngine) Update(result core.Result) error {
    // 根据执行结果更新内部状态（学习）
    return nil
}
```

### 4.2 数学组件移植规范

从 Python/Rust 移植算法到 Go 时：

| 规则 | 说明 |
|------|------|
| 保留原始公式注释 | `// T(Δ, β₁) = T_max / (1 + max(0,Δ)/ι)` |
| 标注来源 | `// Ported from URP/src/et_cooling.rs` |
| 数值精度用 float64 | Go 的 float64 = Python 的 float = Rust 的 f64 |
| 矩阵运算用 gonum | `gonum.org/v1/gonum/mat` |
| 不要优化可读性 | 先正确，再优化 |

---

## 5. 开发一个新 Bridge

### 5.1 模板

```go
// bridge/example_bridge.go
package bridge

import (
    "os/exec"
    "encoding/json"
)

type ExampleBridge struct {
    path string
}

func (b *ExampleBridge) Name() string { return "example" }

func (b *ExampleBridge) Available() bool {
    _, err := exec.LookPath(b.path)
    return err == nil
}

func (b *ExampleBridge) Execute(cmd string, args ...string) (string, error) {
    fullArgs := append([]string{cmd}, args...)
    out, err := exec.Command(b.path, fullArgs...).Output()
    return string(out), err
}

func (b *ExampleBridge) ParseResult(output string) (map[string]interface{}, error) {
    var result map[string]interface{}
    err := json.Unmarshal([]byte(output), &result)
    return result, err
}
```

### 5.2 Bridge vs Engine 决策

```
需要嵌入植入体（离线运行）？
  ├── 是 → Engine（Go 原生实现）
  └── 否 → Bridge（CLI 调用外部工具）
      ├── 工具在目标机器上？ → Bridge
      └── 工具在控制端？ → Server-side Bridge
```

---

## 6. 核心数据结构

### 6.1 全数（环境编码）

```go
// core/holonumber.go

type HoloNumber struct {
    Dims []float64  // 各维度值
}

// 8 维环境全数
func NewEnvHoloNumber(
    privilege, platform, virtualization, cloud,
    edr, network, kernel, activity float64,
) HoloNumber {
    return HoloNumber{
        Dims: []float64{privilege, platform, virtualization, cloud,
                        edr, network, kernel, activity},
    }
}

// 能量
func (h HoloNumber) Energy() float64 {
    sum := 0.0
    for _, d := range h.Dims {
        sum += d * d
    }
    return sum
}

// 距离
func (h HoloNumber) Distance(other HoloNumber) float64 {
    sum := 0.0
    for i := range h.Dims {
        diff := h.Dims[i] - other.Dims[i]
        sum += diff * diff
    }
    return math.Sqrt(sum)
}
```

### 6.2 攻击路径

```go
type AttackPath struct {
    Steps    []AttackStep
    Weight   float64     // 路径总权重
    Risk     int         // 最大风险等级
    Platform string      // 目标平台
}

type AttackStep struct {
    Plugin   string            // 插件名
    Args     map[string]string // 参数
    Risk     int               // 步骤风险
    Reason   string            // 为什么选这一步
}
```

### 6.3 风险画像

```go
type RiskProfile struct {
    Score         int       // 0-100
    Platform      string
    IsVM          bool
    IsContainer   bool
    CloudProvider string
    EDRProducts   []string
    Privileges    string
    NetworkEgress bool
    ActiveHours   [2]int    // [开始小时, 结束小时]
}
```

### 6.4 Frenzy 基因组

```go
type FrenzyGenome struct {
    ID         string
    Generation int
    PluginIDs  []int     // 携带的插件索引（组合数编码）
    CombIndex  int       // SOSA 组合数索引
    Rarity     float64   // 组合占用度 c_r
    Fitness    float64   // 适应度
    ParentID   string    // 父代 ID
    Mutations  []string  // 突变历史
}
```

---

## 7. 通信协议规范

### 7.1 消息格式

```
[4 bytes: length] [N bytes: AES-GCM encrypted payload]
```

解密后的 payload = JSON：

```json
{
    "id": "uuid",
    "type": "task|result|heartbeat|register",
    "timestamp": 1712908800,
    "data": { ... }
}
```

### 7.2 心跳

```json
{
    "type": "heartbeat",
    "data": {
        "agent_id": "uuid",
        "sysinfo": { "os": "windows", "arch": "amd64", ... },
        "risk_profile": { "score": 45, ... },
        "alive_plugins": ["recon.processes", "evasion.win_amsi"],
        "frenzy_generation": 3
    }
}
```

### 7.3 任务下发

```json
{
    "type": "task",
    "data": {
        "task_id": "uuid",
        "plugin": "privesc.win_uac",
        "args": { "method": "fodhelper" },
        "timeout": 30,
        "risk_override": false
    }
}
```

### 7.4 反心跳检测（HIDRS $\Join$）

心跳间隔必须满足：

$$
\text{jitter} > 0.15 \implies \frac{\sigma(\Delta t)}{\mu(\Delta t)} > 0.15
$$

实现：

```go
func nextBeaconInterval(base time.Duration, jitter float64) time.Duration {
    // jitter ∈ [0.15, 0.5] 确保变异系数 > 15%
    r := rand.Float64()*2 - 1  // [-1, 1]
    return time.Duration(float64(base) * (1 + jitter*r))
}
```

---

## 8. 测试规范

### 8.1 必须测试的

| 项目 | 测试类型 | 说明 |
|------|---------|------|
| 每个插件 | 单元测试 | `_test.go`，mock AgentContext |
| 每个 Engine | 单元测试 | 给定环境→验证输出路径合理 |
| 每个 Transport | 集成测试 | 本地 server + client 双向通信 |
| 核心 Beacon | 集成测试 | 重连/KillDate/任务队列 |
| 加密 | 单元测试 | 加密→解密 round-trip |
| Frenzy 基因 | 单元测试 | 编码→解码→突变→选择 |
| 跨平台编译 | CI | `GOOS=windows/linux/darwin` 全部编译通过 |

### 8.2 禁止的测试

- ❌ 不要测试真实的外部系统（用 mock）
- ❌ 不要在 CI 里跑需要管理员权限的测试
- ❌ 不要在测试里访问真实的 C2 服务器

---

## 9. Git 规范

### 9.1 分支

```
main           — 稳定版，始终可编译
dev            — 开发分支
feat/xxx       — 功能分支
fix/xxx        — 修复分支
plugin/xxx     — 新插件分支
```

### 9.2 Commit 格式

```
<type>: <description>

Types:
  feat     — 新功能/新插件
  fix      — 修复
  perf     — 性能优化
  docs     — 文档
  refactor — 重构
  test     — 测试
  build    — 构建系统
```

### 9.3 代码审查要点

| 检查项 | 理由 |
|--------|------|
| 没有硬编码凭证/地址 | OPSEC |
| 没有 `fmt.Println` 残留 | 生产代码不输出调试信息 |
| 错误都被处理 | 不能 panic |
| 平台特定代码用构建标签 | 跨平台 |
| 单文件不超限 | 可维护 |
| 有清理逻辑 | 反取证 |

---

## 10. 安全红线

### 10.1 绝对禁止

| 行为 | 后果 |
|------|------|
| 在未授权系统上测试 | 违法 |
| 提交真实 C2 地址到 Git | 暴露基础设施 |
| 在代码注释里写攻击意图 | 法律风险 |
| 使用真实恶意软件样本测试 | 感染风险 |
| 禁用 KillDate 机制 | 植入体失控 |

### 10.2 每次提交前自检

```
[ ] 没有硬编码的 IP/域名/密钥
[ ] 没有真实的凭证/token
[ ] KillDate 机制完整
[ ] 法律声明文件存在
[ ] 代码不含攻击性注释
```
