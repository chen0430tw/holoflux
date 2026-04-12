# HoloFlux — 跨平台安全攻防测试框架

## Technical White Paper v0.2

> 2026-04-12
> 授权安全测试 / 红队演练 / 渗透测试 / CTF 竞赛专用

---

## 1. 概述

HoloFlux 是一个模块化、跨平台的安全攻防测试框架。名称来自 Holo（全息/虚像）+ Flux（流动）——植入体如同全息投影，在目标系统中真实运行但无法被传统手段捕捉。

### 1.1 设计哲学

**Mythos 思维：不造轮子，让系统自己成为武器。**

HoloFlux 的每一个攻击步骤都尽可能利用目标系统的**合法功能路径**：
- 提权不写 exploit——用系统自己的 `commit_creds()` 和 token 机制
- 持久化不装 rootkit——用系统自带的计划任务、systemd、WMI
- 横向移动不自研协议——用系统内置的 SSH、WMI、PsExec
- 规避检测不 patch EDR——用系统自己的回调注销机制移除监控

VoidLink 用 AI 从零生成 88,000 行代码。HoloFlux 的目标是用 < 5,000 行胶水代码，组装现有工具和系统机制，达到相同甚至更强的效果。

### 1.2 与现有框架对比

| 特性 | Cobalt Strike | Sliver | VoidLink | **HoloFlux** |
|------|-------------|--------|----------|-------------|
| 语言 | Java/C | Go | Zig | **Go** |
| 开源 | ❌ | ✅ | ❌ | ✅ |
| 平台 | Win 为主 | Win/Lin/Mac | Linux | **Win/Lin/Mac** |
| 内核能力 | 无 | 无 | LKM/eBPF | **BYOVD + eBPF** |
| 安装包分析 | 无 | 无 | 无 | **ppm-engine 15 格式** |
| 自适应攻击 | 手动 | 手动 | ✅ 风险评分 | **✅ CNN + 指向数权重** |
| 自进化蠕虫 | 无 | 无 | SSH worm（固定） | **Frenzy Mode（基因进化）** |
| 密码空间搜索 | 无 | 无 | 无 | **MOROZ 语义坍缩** |
| 攻防一体 | 无 | 无 | 无 | **$\Join$ 对称翻转** |
| 路径优化 | 无 | 无 | 无 | **QCU 相位坍缩涌现** |
| 运行时治理 | 无 | 无 | 有限 | **OPU 三闭环** |
| 数学基础 | 无 | 无 | 无 | **全数 + 指向数 + HDCT** |
| AI 辅助 | 无 | 无 | 开发时用 AI | **运行时 AI 决策（可选）** |
| 插件系统 | BOF | 有限 | 30+ 插件 | **Go interface + Frenzy 基因进化** |
| 代码量 | ~100K | ~80K | 88K | **< 5K 胶水 + 9 个现有项目** |
| 价格 | $3,500/年 | 免费 | 非公开 | **免费** |

---

## 2. 架构

### 2.1 三层架构

```
┌─────────────────────────────────────────────────────────────┐
│                    Layer 3: 控制层 (Operator)                │
│                                                              │
│  ┌──────────────┐  ┌─────────────┐  ┌───────────────────┐  │
│  │ HoloFlux     │  │ ppm-engine  │  │ ObMaster          │  │
│  │ Server       │  │ (样本分析)  │  │ (内核工具箱)      │  │
│  │ + Web UI     │  │ 15 格式     │  │ 68 命令           │  │
│  └──────┬───────┘  └─────────────┘  └───────────────────┘  │
│         │                                                    │
├─────────┼────────────────────────────────────────────────────┤
│         │         Layer 2: 通信层 (Transport)                │
│         │                                                    │
│    ┌────┴────────────────────────────────────┐              │
│    │  Adaptive Multi-Channel Transport       │              │
│    │                                          │              │
│    │  ┌──────┐ ┌─────┐ ┌─────┐ ┌──────────┐│              │
│    │  │HTTPS │ │ DNS │ │ICMP │ │WireGuard ││              │
│    │  └──────┘ └─────┘ └─────┘ └──────────┘│              │
│    │                                          │              │
│    │  ┌──────────┐ ┌────────────────────┐   │              │
│    │  │ P2P Mesh │ │ Cloud API Tunnel   │   │              │
│    │  │ (节点互连)│ │ (S3/GCS 做 C2)    │   │              │
│    │  └──────────┘ └────────────────────┘   │              │
│    └─────────────────────────────────────────┘              │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│                    Layer 1: 植入层 (Implant)                 │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  HoloFlux Agent                                      │    │
│  │                                                       │    │
│  │  ┌────────────┐  ┌──────────────┐  ┌──────────────┐│    │
│  │  │ Core       │  │ Environment  │  │ Plugin       ││    │
│  │  │ (心跳+加密  │  │ Profiler     │  │ Manager      ││    │
│  │  │  +任务队列) │  │ (环境画像)   │  │ (插件调度)   ││    │
│  │  └────────────┘  └──────┬───────┘  └──────┬───────┘│    │
│  │                         │                  │         │    │
│  │  ┌──────────────────────┴──────────────────┴──────┐ │    │
│  │  │              Plugin Registry                    │ │    │
│  │  │  recon │ privesc │ persist │ lateral │ creds   │ │    │
│  │  │  evasion │ kernel │ exfil │ cloud │ worm      │ │    │
│  │  └────────────────────────────────────────────────┘ │    │
│  └─────────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────────┘
```

### 2.2 核心引擎（< 2000 行）

核心只做四件事，其他全部委托给插件：

| 模块 | 职责 | 行数（预估） |
|------|------|-------------|
| `beacon.go` | 心跳、任务队列、重连逻辑 | ~300 |
| `crypto.go` | AES-256-GCM 加密、ECDH 密钥协商 | ~200 |
| `plugin.go` | 插件注册、加载、调度、权限检查 | ~400 |
| `profiler.go` | 环境画像、风险评分、行为调度 | ~500 |
| `transport.go` | 通信抽象层（协议无关） | ~300 |
| **合计** | | **~1700** |

### 2.3 环境画像引擎（Environment Profiler）

借鉴 VoidLink 的风险评分系统，但更进一步——不只是评分，是**环境驱动的决策树**：

```
Agent 启动
  │
  ├── 平台检测 ─── Windows / Linux / macOS
  │
  ├── 权限检测 ─── User / Admin / SYSTEM / root
  │
  ├── 虚拟化检测 ─ Bare Metal / VM / Container / K8s Pod
  │
  ├── 云环境检测 ─ AWS / GCP / Azure / Alibaba / None
  │     └── 自动收集 instance metadata + IAM token
  │
  ├── 安全产品检测 ─ EDR / AV / HIPS / 审计系统
  │     ├── Windows: Defender / CrowdStrike / SentinelOne / Carbon Black
  │     ├── Linux: SELinux / AppArmor / auditd / Falco
  │     └── 检测结果 → 风险评分 (0-100)
  │
  ├── 网络环境检测 ─ 内网拓扑 / 出网能力 / DNS 可用性
  │     └── 决定通信协议：出网 → HTTPS / DNS only → DNS 隧道 / 隔离 → P2P Mesh
  │
  └── 行为画像 ─── CPU/内存/网络基线 → 活跃时段 → 操作窗口
        └── 高风险操作只在低活动时段执行
```

风险评分传递给所有插件：

```go
type RiskProfile struct {
    Score        int      // 0-100, 越高越危险
    Platform     string   // "windows" / "linux" / "darwin"
    IsVM         bool
    IsContainer  bool
    CloudProvider string  // "aws" / "gcp" / "azure" / ""
    EDRProducts  []string // 检测到的安全产品
    Privileges   string   // "user" / "admin" / "system"
    NetworkEgress bool    // 能否出网
    ActiveHours  [2]int   // 活跃时段 [开始, 结束]
}

// 插件根据风险调整行为
func (p *PortScanPlugin) Execute(args map[string]string) (Result, error) {
    if p.ctx.Risk.Score > 70 {
        // 高风险：慢速扫描，随机延迟
        p.delay = randomRange(500, 3000) // ms
        p.technique = "SYN"              // 比 CONNECT 更隐蔽
    } else {
        // 低风险：全速扫描
        p.delay = 0
        p.technique = "CONNECT"
    }
    // ...
}
```

---

## 3. 插件系统

### 3.1 插件接口

```go
type Plugin interface {
    // 元信息
    Name() string
    Category() string              // "recon" / "privesc" / "persist" / ...
    Platform() []string            // ["windows"] / ["linux"] / ["*"]
    RequiresPrivilege() string     // "none" / "admin" / "system" / "root"
    RiskLevel() int                // 1-5, 影响执行时机

    // 生命周期
    Init(ctx *AgentContext) error
    Execute(args map[string]string) (Result, error)
    Cleanup() error
}
```

### 3.2 插件分类

#### Recon（信息收集）— 风险等级 1

| 插件 | 平台 | 功能 |
|------|------|------|
| `processes` | * | 进程树 + 命令行 + 父子关系 |
| `network` | * | 连接/端口/ARP/路由 |
| `users` | * | 用户/组/权限/登录历史 |
| `files` | * | 文件搜索（密码文件/配置/密钥） |
| `services` | Win | 服务列表 + 驱动 |
| `systemd` | Lin | systemd 单元 + 定时器 |
| `cloud_meta` | * | 云 metadata API 自动收集 |
| `screenshot` | * | 截屏 |
| `clipboard` | * | 剪贴板监控 |
| `registry` | Win | 注册表关键路径查询 |

#### Privesc（权限提升）— 风险等级 3

| 插件 | 平台 | 技术 |
|------|------|------|
| `win_uac` | Win | fodhelper / CMSTP / COM 提权 |
| `win_token` | Win | Token steal（ObMaster bridge） |
| `win_potato` | Win | JuicyPotato / PrintSpoofer / GodPotato |
| `win_byovd` | Win | BYOVD 驱动加载 + 内核令牌替换 |
| `lin_suid` | Lin | SUID/capabilities 扫描 + GTFOBins 利用 |
| `lin_sudo` | Lin | sudo 配置错误 + CVE 检测 |
| `lin_kernel` | Lin | 内核漏洞扫描（DirtyPipe/GameOver 等） |
| `lin_docker` | Lin | Docker socket / container escape |

#### Persist（持久化）— 风险等级 2

| 插件 | 平台 | 技术 |
|------|------|------|
| `win_registry` | Win | Run/RunOnce 注册表 |
| `win_schtask` | Win | 计划任务 |
| `win_wmi` | Win | WMI 事件订阅 |
| `win_service` | Win | 服务安装 |
| `win_com` | Win | COM 对象劫持 |
| `lin_cron` | Lin | crontab |
| `lin_systemd` | Lin | 用户 systemd 服务 |
| `lin_bashrc` | Lin | .bashrc/.profile 注入 |
| `lin_ssh` | Lin | authorized_keys 后门 |
| `lin_ld` | Lin | LD_PRELOAD 注入 |

#### Lateral（横向移动）— 风险等级 4

| 插件 | 平台 | 技术 |
|------|------|------|
| `smb_exec` | Win | SMB + PsExec |
| `wmi_exec` | Win | WMI 远程执行 |
| `winrm` | Win | WinRM PowerShell |
| `dcom` | Win | DCOM 远程调用 |
| `ssh_exec` | Lin | SSH 密钥/密码登录 |
| `ssh_worm` | Lin | known_hosts 自动扩散（VoidLink 风格） |
| `proxy` | * | SOCKS5 + 端口转发 |
| `pivot` | * | 多层跳板 |

#### Creds（凭证收集）— 风险等级 4

| 插件 | 平台 | 目标 |
|------|------|------|
| `win_lsass` | Win | LSASS dump（MiniDump + comsvcs.dll） |
| `win_sam` | Win | SAM 数据库 |
| `win_dpapi` | Win | Chrome/Edge/WiFi 密码 |
| `win_vault` | Win | Windows Credential Vault |
| `lin_shadow` | Lin | /etc/shadow |
| `lin_sshkeys` | Lin | SSH 私钥收集 |
| `lin_history` | Lin | bash_history + .env 文件 |
| `lin_proc` | Lin | /proc/*/environ 环境变量 |
| `keylogger` | * | 键盘记录 |

#### Evasion（防御规避）— 风险等级 3

| 插件 | 平台 | 技术 |
|------|------|------|
| `win_amsi` | Win | AmsiScanBuffer patch |
| `win_etw` | Win | EtwEventWrite patch |
| `win_unhook` | Win | ntdll 从磁盘重载 |
| `win_edr_kill` | Win | ObMaster bridge: 清除 EDR 回调 |
| `win_ppid` | Win | Parent PID spoofing |
| `lin_preload` | Lin | LD_PRELOAD 函数劫持 |
| `lin_ebpf` | Lin | eBPF 隐藏进程/端口/文件 |
| `lin_log` | Lin | 清除 wtmp/utmp/auth.log |
| `antidebug` | * | 反调试检测 |
| `timestomp` | * | 文件时间戳伪造 |

#### Kernel（内核操作）— 风险等级 5

| 插件 | 平台 | 技术 |
|------|------|------|
| `win_byovd` | Win | BYOVD 驱动加载（RTCore64） |
| `win_callback` | Win | 清除 Notify/ObCb/CmCb（ObMaster） |
| `win_driver` | Win | 驱动卸载（nuke-driver/pnp-remove） |
| `win_dkom` | Win | 进程隐藏（ActiveProcessLinks 摘链） |
| `lin_lkm` | Lin | LKM rootkit 加载 |
| `lin_ebpf_kit` | Lin | eBPF rootkit |
| `lin_kprobe` | Lin | kprobe/kretprobe 挂钩 |

#### Exfil（数据渗出）— 风险等级 3

| 插件 | 平台 | 方法 |
|------|------|------|
| `dns_exfil` | * | DNS TXT/CNAME 查询编码 |
| `http_exfil` | * | HTTP POST 伪装正常 API 调用 |
| `icmp_exfil` | * | ICMP payload |
| `cloud_exfil` | * | 利用 S3/GCS/Azure Blob |
| `steganography` | * | 图片隐写 |

### 3.3 自动攻击链（Attack Chain Automation）

操作员不需要手动选择每一步。设定**目标**，框架自动规划路径：

```go
// 操作员下发高层指令
chain := AttackChain{
    Objective: "domain_admin",      // 目标：域管理员权限
    Constraints: ChainConstraints{
        MaxRisk:     3,             // 最大风险等级
        TimeWindow:  "02:00-05:00", // 只在凌晨执行
        AvoidEDR:    true,          // 遇到 EDR 先绕过再继续
    },
}

// 框架自动规划：
// 1. [recon] processes + users + network → 发现域控 IP
// 2. [evasion] win_amsi + win_etw → 绕过本机防护
// 3. [creds] win_lsass → 获取域凭证
// 4. [lateral] wmi_exec → 跳到域控
// 5. [privesc] win_token → SYSTEM 权限
// 6. [persist] win_schtask → 域控持久化
```

---

## 4. 通信协议

### 4.1 自适应多通道

```
初次连接：尝试 HTTPS → 失败 → DNS 隧道 → 失败 → ICMP → 失败 → 休眠重试

正常运行：环境画像选择最优通道
  ├── 企业网络（有代理）→ HTTPS 伪装正常 API
  ├── 严格过滤 → DNS TXT 隧道
  ├── 完全隔离 → P2P Mesh（通过已感染节点中继）
  └── 云环境 → 利用云服务 API（S3 对象存储做消息队列）
```

### 4.2 流量伪装

| 协议 | 伪装方式 |
|------|---------|
| HTTPS | 伪装为 CDN 请求（CloudFront/Akamai 域前置） |
| DNS | 编码数据到合法域名的 TXT/CNAME 记录 |
| HTTP | 伪装为 API 调用（JSON body，合法 User-Agent） |
| Cloud | 利用合法 S3/GCS SDK（流量混入正常云操作） |

### 4.3 心跳策略

```go
type BeaconConfig struct {
    Interval    time.Duration  // 基础间隔（默认 60s）
    Jitter      float64        // 随机抖动（0.0-1.0）
    WorkHours   [2]int         // 活跃时段
    SleepHours  [2]int         // 休眠时段（间隔 x10）
    MaxRetry    int            // 最大重试次数
    KillDate    time.Time      // 自毁日期
    AdaptiveMode bool          // 根据目标活动自动调整
}
```

---

## 5. 工具集成

### 5.1 ObMaster Bridge（Windows 内核层）

HoloFlux 不重新实现内核操作——直接调用 ObMaster 的 68 个命令：

| HoloFlux 需求 | ObMaster 命令 |
|--------------|--------------|
| 清除 EDR 回调 | `/notify registry --kill` + `/obcb /disable` + `/ndisable` |
| 加载 BYOVD 驱动 | `/drv-load` |
| 提权到 SYSTEM | `/elevate-pid` + `/elevate-self` |
| 进程隐藏 | EPROCESS DKOM（`/wr64` 操作 ActiveProcessLinks） |
| 驱动卸载 | `/nuke-driver` + `/pnp-remove` |
| 蓝屏分析 | `/bsod --after td` |

### 5.2 ppm-engine Bridge（样本分析）

在目标机器上分析捕获的文件：

| 场景 | ppm 命令 |
|------|---------|
| 识别安装包类型 | `ppm detect <file>` |
| 分析 NSIS 卸载脚本 | `ppm nsis <installer> --filter "service\|driver"` |
| 检测 PyInstaller 打包的工具 | `ppm detect` → PYINSTALLER → 提取入口脚本 |
| 分析目标防护软件 | `ppm analyze <edr_driver.sys>` → 回调/DKOM 模式 |

### 5.3 Sliver 兼容层（可选）

HoloFlux 可以作为 Sliver 的**增强插件**运行，而不是替代品：

```
Sliver Server ←──→ Sliver Beacon ←──→ HoloFlux Plugin Bridge
                                           │
                                           ├── ObMaster（内核）
                                           ├── ppm（分析）
                                           └── HoloFlux Plugins（扩展能力）
```

---

## 6. 构建系统

### 6.1 编译矩阵

```makefile
# 按平台
make agent-windows-amd64
make agent-windows-arm64
make agent-linux-amd64
make agent-linux-arm64
make agent-darwin-amd64
make agent-darwin-arm64

# 按配置
make agent-minimal     # 核心 + sysinfo（~3MB）
make agent-standard    # + recon + privesc + persist（~8MB）
make agent-full        # 所有插件（~15MB）
make agent-stealth     # + garble 混淆 + UPX 压缩

# 控制端
make server
make server-docker
```

### 6.2 混淆

| 层 | 技术 |
|---|------|
| 源码 | [garble](https://github.com/burrowers/garble) — Go 编译时混淆 |
| 字符串 | 编译时 AES 加密，运行时解密 |
| 导入表 | 动态解析（Windows: GetProcAddress，Linux: dlsym） |
| 体积 | UPX / 自研 packer |
| 签名 | 可选：盗用合法证书签名 |

---

## 7. 操作安全（OPSEC）

### 7.1 植入体自保护

| 机制 | 实现 |
|------|------|
| 自毁日期 | KillDate 到期自动清除所有痕迹 |
| 环境检查 | 检测沙箱/调试器/VM → 自动休眠或退出 |
| 内存加密 | 敏感数据使用时解密，用完立即清零 |
| 反取证 | 清除事件日志、bash_history、预取文件 |
| 通信加密 | AES-256-GCM + ECDH 前向保密 |

### 7.2 操作规范

- 所有操作记录操作日志（仅控制端可见）
- 高风险操作（RiskLevel ≥ 4）需操作员二次确认
- 每个植入体有唯一 ID + 加密密钥，互不信任
- 支持紧急撤退：一键清除所有植入体 + 痕迹

---

## 8. 法律声明

**HoloFlux 仅用于以下授权场景：**

1. **渗透测试** — 持有书面授权的安全评估
2. **红队演练** — 企业内部攻防演练
3. **CTF 竞赛** — 合法安全竞赛
4. **安全研究** — 学术和防御性研究
5. **教育培训** — 安全课程教学

**未经授权使用本工具进行攻击是违法行为，开发者不承担任何责任。**

---

## 9. 数学模型

> 详见 `holoflux_attack_chain_model.md`

### 9.1 核心公式

$$
\text{HoloFlux}(t) = \text{OPU}\left(
  \text{QCU}\left(
    T(\Delta, \beta_1) \cdot \vec{D}_{plugins}(t) * \text{SOSA}(\mathbb{H}_{env})
  \right)
  + \text{MOROZ}(\text{cred\_space})
\right)
$$

### 9.2 数学组件来源

| 数学组件 | 来源 | 攻防链职责 |
|---------|------|----------|
| 全数 $\mathbb{H}_n$ | 430 全数理论 | 环境状态编码（n 维特征） |
| 振荡指向数 $\vec{D}(t)$ | 430 指向数理论 | 时间自适应权重（日/周周期） |
| HDCT 维度压缩 | 430 全数维度压缩定理 | 路径筛选 + 能量守恒 |
| $\Join$ 对称运算 | 430 全数理论 | 攻防一体（翻转=防御检测） |
| SOSA 稀疏 Markov | DKTM/spark_seed_sosa.py | 路径自组织 + Frenzy 基因进化 |
| ET-WCN 降温 | URP/et_cooling.rs | 攻击强度自适应收敛 |
| QCU 相位坍缩 | treesea/qcu | 最优路径涌现（替代 Softmax） |
| OPU 三闭环 | APT-Transformer/opu | 资源/摩擦/质量运行时治理 |
| MOROZ 语义坍缩 | MOROZ_package_v5 | 凭证空间搜索 |
| CNN 卷积架构 | 标准深度学习 | 插件-环境匹配 |

### 9.3 Frenzy Mode 公式

单个 Frenzy Bot：

$$
\mathcal{F}^{(n)} = \left( \mathbb{H}_{self}^{(n)},\ \mathbb{G}^{(n)},\ \mathcal{P}^{(n)},\ \vec{D}_{heartbeat}^{(n)}(t) \right)
$$

种群扩散：

$$
\mathcal{F}_{swarm}^{(n+1)} = \text{Select}\left(
  \left\{ \text{Morph}\left(\text{Spawn}(\mathbb{G}_{adapted}^{(n)},\ host_j)\right) \right\}
\right)
$$

变形 = HDCT 维度压缩（砍头不死，能量守恒）：

$$
\text{Morph}: \mathbb{H}_{self}^{full} \xrightarrow{\gamma_{morph}} \mathbb{H}_{self}^{minimal}
$$

### 9.4 VoidLink 对比

| | VoidLink | HoloFlux |
|---|---------|---------|
| 激活函数 | Sigmoid$^{-1}$（软阈值） | ReLU + QCU 坍缩 |
| 路径选择 | 环境硬切换 | Softmax → QCU 涌现 |
| 蠕虫 | SSH 固定递归 | Frenzy 基因进化 + 自然选择 |
| 行为画像 | CPU/net/disk 三周期 | 振荡指向数 + OPU 治理 |
| 攻防 | 纯攻击 | $\Join$ 对称（攻防同模型） |
| 代码量 | 88,000 行（AI 从零生成） | < 5,000 行（9 项目组装） |

---

## 10. Frenzy Mode（自进化蜘蛛蠕虫）

> 命名来源：变形金刚 (2007) Frenzy — 被砍头后变出蜘蛛腿继续渗透五角大楼

### 10.1 生命周期

```
Phase 0: 着陆 → 最小基因组（core + sysinfo + profiler, ~3MB）
Phase 1: 扫描 → 环境全数 + HLIG 拓扑分析
Phase 2: 进化 → SOSA 决定基因突变方向 → 从 C2/邻居获取新插件
Phase 3: 扩散 → 按拓扑中心性优先级感染邻居主机
Phase 4: 变形 → 被检测时 HDCT 压缩（丢功能保核心，能量转移）
```

### 10.2 变形触发

| 变形类型 | 触发 | 动作 |
|---------|------|------|
| 基因突变 | AV 签名匹配 | 重编译换 hash |
| 外壳替换 | 进程被杀 | 注入合法进程 |
| 通道切换 | C2 被阻断 | HTTP → DNS → ICMP → P2P |
| 功能退化 | 资源不足 | 丢大插件，回退最小基因 |
| 假死 | 高风险期 | 停止活动，定时唤醒 |

### 10.3 种群自然选择

$$
\mathbb{G}^{(n+1)} = \text{Select}(\{\mathbb{G}_i^{(n)} \mid s_0^{(i)} > 0\},\ \text{fitness})
$$

多代进化后，种群自动收敛到最适合目标环境的基因组——不是预设的，是涌现的。

---

## 11. 项目生态整合

HoloFlux 不是新项目——是你所有项目的融合：

| # | 项目 | 路径 | HoloFlux 中的角色 |
|---|------|------|------------------|
| 1 | **ObMaster** | D:\ObMaster | Windows 内核工具箱（68 命令） |
| 2 | **ppm-engine** | D:\ParadexMonitor | 15 格式二进制分析 |
| 3 | **HIDRS** | github/hidrs | $\Join$ 翻转：防御→攻击 |
| 4 | **DKTM** | D:\DKTM | SOSA 自组织算法 |
| 5 | **URP** | D:\URP | ET-WCN 降温调度 |
| 6 | **QCU** | D:\treesea\qcu | 相位坍缩路径涌现 |
| 7 | **OPU** | D:\APT-Transformer\va100\opu | 三闭环运行时治理 |
| 8 | **MOROZ** | D:\MOROZ\MOROZ_package_v5 | 语义坍缩凭证搜索 |
| 9 | **Crawler** | D:\crawler-system | Frenzy Mode 蜘蛛蠕虫 |
| 10 | **研究背景** | Desktop\研究背景.txt | 全数 + 指向数 + HDCT 数学基础 |

---

## 12. 路线图

### Phase 1: 核心框架（Week 1-2）
- [ ] Go module 初始化 + 核心引擎（beacon + crypto + plugin）
- [ ] 环境画像引擎（全数编码 + 风险评分）
- [ ] HTTP/DNS transport + 简单控制端
- [ ] 3 个基础插件 + ObMaster bridge
- [ ] Windows + Linux 双平台编译验证

### Phase 2: 攻击能力（Week 3-4）
- [ ] 10 类 60+ 插件实现
- [ ] SOSA 路径自组织 + 组合数编码
- [ ] ET-WCN 降温调度
- [ ] HIDRS $\Join$ 翻转模块（反检测 + 反心跳检测）

### Phase 3: Frenzy Mode（Week 5-6）
- [ ] 蜘蛛蠕虫核心（着陆→扫描→进化→扩散→变形）
- [ ] HLIG 拓扑分析（内网地图构建）
- [ ] 基因进化 + 自然选择
- [ ] MOROZ 凭证搜索集成

### Phase 4: 高级功能（Week 7-8）
- [ ] QCU 路径坍缩引擎
- [ ] OPU 三闭环自治理
- [ ] 自动攻击链（操作员设目标，框架自动规划路径）
- [ ] Web UI + garble 混淆 + 构建系统
- [ ] 全平台测试矩阵

---

## 13. 技术栈

| 组件 | 技术 | 理由 |
|------|------|------|
| 植入体 | Go 1.22+ | 跨平台、单文件、无运行时依赖 |
| 控制端 | Go + React | API + 现代 Web UI |
| 加密 | AES-256-GCM + X25519 | 前向保密 |
| 混淆 | garble | Go 生态最成熟 |
| 通信 | HTTP/2 + DNS + ICMP + P2P | 多通道自适应 |
| 内核(Win) | ObMaster (RTCore64) | 已有 68 命令 |
| 内核(Lin) | eBPF + LKM | 现代 Linux 标准 |
| 分析 | ppm-engine | 已有 15 格式 |
| 路径优化 | QCU | 相位坍缩涌现 |
| 治理 | OPU | 三闭环自治理 |
| 自组织 | SOSA | 稀疏 Markov + 组合数编码 |
| 降温 | ET-WCN | 对称间隙 + Betti 数 |
| 凭证 | MOROZ | 语义坍缩搜索 |
| 蠕虫 | crawler-system $\Join$ | Frenzy Mode |
| 数学 | 全数 + 指向数 + HDCT | 430 原创理论 |
| 构建 | Makefile + Docker | 一键交叉编译 |

---

## 14. 法律声明

**HoloFlux 仅用于以下授权场景：**

1. **渗透测试** — 持有书面授权的安全评估
2. **红队演练** — 企业内部攻防演练
3. **CTF 竞赛** — 合法安全竞赛
4. **安全研究** — 学术和防御性研究
5. **教育培训** — 安全课程教学

**未经授权使用本工具进行攻击是违法行为，开发者不承担任何责任。**

---

## Appendix A. 完整模块分类表

### A.1 核心模块（不可插拔，编译必含）

核心 = 没有它植入体就是死的。全平台通用，< 2000 行。

| 模块 | 文件 | 行数 | 职责 | 理由 |
|------|------|------|------|------|
| Beacon | `core/beacon.go` | ~300 | 心跳、任务队列、重连、KillDate | 没通信 = 失联 |
| Crypto | `core/crypto.go` | ~200 | AES-256-GCM + X25519 ECDH | 没加密 = 裸奔 |
| Plugin Loader | `core/plugin.go` | ~400 | 插件注册、权限检查、调度 | 没加载器 = 没能力 |
| Profiler | `core/profiler.go` | ~500 | 全数环境编码、风险评分、行为画像 | 没画像 = 瞎打 |
| Transport (抽象) | `core/transport.go` | ~300 | 协议无关通信接口 | 所有协议的公共层 |
| Sysinfo | `core/sysinfo.go` | ~100 | OS/arch/user/hostname/PID | C2 注册必需 |

### A.2 传输协议（按需编译，至少选一个）

| 模块 | 文件 | 平台 | 隐蔽性 | 带宽 | 场景 |
|------|------|------|--------|------|------|
| HTTPS | `core/transport/http.go` | * | ★★★★ | 高 | 默认首选，伪装 CDN 请求 |
| DNS 隧道 | `core/transport/dns.go` | * | ★★★★★ | 极低 | 严格过滤环境 |
| TCP/mTLS | `core/transport/tcp.go` | * | ★★★ | 高 | 内网直连 |
| ICMP 隧道 | `core/transport/icmp.go` | * | ★★★★ | 低 | HTTP+DNS 都被封 |
| P2P Mesh | `core/transport/p2p.go` | * | ★★★★★ | 中 | 无出网、节点互联 |
| Cloud API | `core/transport/cloud.go` | * | ★★★★★ | 中 | 利用 S3/GCS 做消息队列 |

### A.3 引擎模块（可选，按需求编译）

高级数学/AI 引擎——给攻击链加"大脑"。

| 模块 | 文件 | 来源项目 | 大小影响 | 职责 |
|------|------|---------|---------|------|
| SOSA | `engines/sosa.go` | DKTM | +50KB | 稀疏 Markov 路径自组织 |
| ET-WCN | `engines/et_cooling.go` | URP | +30KB | 降温调度（攻击强度收敛） |
| QCU Bridge | `engines/qcu.go` | treesea/qcu | +100KB | 相位坍缩路径涌现 |
| OPU | `engines/opu.go` | APT-Transformer | +80KB | 三闭环自治理 |
| MOROZ Bridge | `engines/moroz.go` | MOROZ_package_v5 | +60KB | 凭证空间语义坍缩 |
| LLM Bridge | `engines/llm.go` | — | +20KB | 大模型 API 调用封装 |
| LLM Local | `engines/llm_local.go` | llama.cpp | +2GB | 嵌入式小模型（Frenzy Mode C） |
| HLIG Topo | `engines/hlig.go` | crawler-system | +40KB | 拉普拉斯谱拓扑分析 |

### A.4 插件模块（全部可选，编译时 import 选择）

#### Recon（信息收集）— 风险 1，建议默认包含

| 插件 | 文件 | 平台 | 核心/插件 | 说明 |
|------|------|------|----------|------|
| processes | `plugins/recon/processes.go` | * | 插件 | 进程树 + 命令行 |
| network | `plugins/recon/network.go` | * | 插件 | 连接/端口/ARP/路由 |
| users | `plugins/recon/users.go` | * | 插件 | 用户/组/权限 |
| files | `plugins/recon/files.go` | * | 插件 | 敏感文件搜索 |
| services | `plugins/recon/services.go` | Win | 插件 | 服务 + 驱动列表 |
| systemd | `plugins/recon/systemd.go` | Lin | 插件 | systemd 单元 |
| cloud_meta | `plugins/recon/cloud.go` | * | 插件 | AWS/GCP/Azure metadata |
| screenshot | `plugins/recon/screenshot.go` | * | 插件 | 截屏 |
| clipboard | `plugins/recon/clipboard.go` | * | 插件 | 剪贴板监控 |
| registry | `plugins/recon/registry.go` | Win | 插件 | 注册表查询 |
| docker_enum | `plugins/recon/docker.go` | Lin | 插件 | 容器/K8s 枚举 |

#### Privesc（权限提升）— 风险 3

| 插件 | 文件 | 平台 | 技术 |
|------|------|------|------|
| win_uac | `plugins/privesc/win_uac.go` | Win | fodhelper / CMSTP / COM |
| win_token | `plugins/privesc/win_token.go` | Win | Token steal（ObMaster） |
| win_potato | `plugins/privesc/win_potato.go` | Win | Potato 系列 |
| win_byovd | `plugins/privesc/win_byovd.go` | Win | BYOVD 内核令牌替换 |
| lin_suid | `plugins/privesc/lin_suid.go` | Lin | SUID/capabilities + GTFOBins |
| lin_sudo | `plugins/privesc/lin_sudo.go` | Lin | sudo 配置错误 |
| lin_kernel | `plugins/privesc/lin_kernel.go` | Lin | 内核 CVE 检测 |
| lin_docker | `plugins/privesc/lin_docker.go` | Lin | Docker escape / K8s privesc |

#### Persist（持久化）— 风险 2

| 插件 | 文件 | 平台 | 技术 | 云更新借鉴 |
|------|------|------|------|----------|
| win_registry | `plugins/persist/win_registry.go` | Win | Run/RunOnce | — |
| win_schtask | `plugins/persist/win_schtask.go` | Win | 计划任务 | — |
| win_wmi | `plugins/persist/win_wmi.go` | Win | WMI 事件订阅 | — |
| win_service | `plugins/persist/win_service.go` | Win | 服务安装 | ✅ 空壳 DriverUnload |
| win_com | `plugins/persist/win_com.go` | Win | COM 劫持 | — |
| win_callback | `plugins/persist/win_callback.go` | Win | 注册 ObCb/CmCb 自我保护 | ✅ L1+L2 |
| lin_cron | `plugins/persist/lin_cron.go` | Lin | crontab | — |
| lin_systemd | `plugins/persist/lin_systemd.go` | Lin | 用户 systemd 服务 | — |
| lin_bashrc | `plugins/persist/lin_bashrc.go` | Lin | .bashrc 注入 | — |
| lin_ssh | `plugins/persist/lin_ssh.go` | Lin | authorized_keys 后门 | — |
| lin_ld | `plugins/persist/lin_ld.go` | Lin | LD_PRELOAD | — |

#### Lateral（横向移动）— 风险 4

| 插件 | 文件 | 平台 | 技术 |
|------|------|------|------|
| smb_exec | `plugins/lateral/smb.go` | Win | SMB + PsExec |
| wmi_exec | `plugins/lateral/wmi.go` | Win | WMI 远程执行 |
| winrm | `plugins/lateral/winrm.go` | Win | WinRM |
| dcom | `plugins/lateral/dcom.go` | Win | DCOM |
| ssh_exec | `plugins/lateral/ssh.go` | Lin | SSH 密钥/密码 |
| ssh_worm | `plugins/lateral/ssh_worm.go` | Lin | known_hosts 自动扩散 |
| proxy | `plugins/lateral/proxy.go` | * | SOCKS5 + 端口转发 |
| pivot | `plugins/lateral/pivot.go` | * | 多层跳板 |

#### Creds（凭证收集）— 风险 4

| 插件 | 文件 | 平台 | 目标 |
|------|------|------|------|
| win_lsass | `plugins/creds/win_lsass.go` | Win | LSASS dump |
| win_sam | `plugins/creds/win_sam.go` | Win | SAM 数据库 |
| win_dpapi | `plugins/creds/win_dpapi.go` | Win | Chrome/Edge/WiFi 密码 |
| win_vault | `plugins/creds/win_vault.go` | Win | Credential Vault |
| lin_shadow | `plugins/creds/lin_shadow.go` | Lin | /etc/shadow |
| lin_sshkeys | `plugins/creds/lin_sshkeys.go` | Lin | SSH 私钥 |
| lin_history | `plugins/creds/lin_history.go` | Lin | bash_history + .env |
| lin_proc | `plugins/creds/lin_proc.go` | Lin | /proc/*/environ |
| keylogger | `plugins/creds/keylogger.go` | * | 键盘记录 |
| moroz_crack | `plugins/creds/moroz.go` | * | MOROZ 语义坍缩暴破 |

#### Evasion（防御规避）— 风险 3

| 插件 | 文件 | 平台 | 技术 | HIDRS 反向来源 |
|------|------|------|------|--------------|
| win_amsi | `plugins/evasion/win_amsi.go` | Win | AmsiScanBuffer patch | — |
| win_etw | `plugins/evasion/win_etw.go` | Win | EtwEventWrite patch | — |
| win_unhook | `plugins/evasion/win_unhook.go` | Win | ntdll 从磁盘重载 | — |
| win_edr_kill | `plugins/evasion/win_edr.go` | Win | ObMaster 清 EDR 回调 | ✅ inverse_gfw $\Join$ |
| win_ppid | `plugins/evasion/win_ppid.go` | Win | Parent PID spoofing | — |
| lin_preload | `plugins/evasion/lin_preload.go` | Lin | LD_PRELOAD 劫持 | — |
| lin_ebpf | `plugins/evasion/lin_ebpf.go` | Lin | eBPF 隐藏进程/端口 | — |
| lin_log | `plugins/evasion/lin_log.go` | Lin | 清除日志 | — |
| antidebug | `plugins/evasion/antidebug.go` | * | 反调试 | ✅ cc_detector $\Join$ |
| anti_honeypot | `plugins/evasion/honeypot.go` | * | 蜜罐识别 | ✅ inverse_gfw 反击层 $\Join$ |
| timestomp | `plugins/evasion/timestomp.go` | * | 文件时间戳伪造 | — |

#### Kernel（内核操作）— 风险 5

| 插件 | 文件 | 平台 | 技术 | ObMaster 命令 |
|------|------|------|------|-------------|
| win_byovd | `plugins/kernel/win_byovd.go` | Win | BYOVD 驱动加载 | `/drv-load` |
| win_callback | `plugins/kernel/win_callback.go` | Win | 清 Notify/ObCb/CmCb | `/ndisable` `/disable` `/notify --kill` |
| win_driver | `plugins/kernel/win_driver.go` | Win | nuke-driver + pnp-remove | `/nuke-driver` `/pnp-remove` |
| win_dkom | `plugins/kernel/win_dkom.go` | Win | 进程/驱动隐藏 | `/wr64` EPROCESS 操作 |
| win_protect | `plugins/kernel/win_protect.go` | Win | 注册保护回调 | 云更新 L1-L3 借鉴 |
| lin_lkm | `plugins/kernel/lin_lkm.go` | Lin | LKM rootkit | — |
| lin_ebpf_kit | `plugins/kernel/lin_ebpf.go` | Lin | eBPF rootkit | — |
| lin_kprobe | `plugins/kernel/lin_kprobe.go` | Lin | kprobe 挂钩 | — |

#### Exfil（数据渗出）— 风险 3

| 插件 | 文件 | 平台 | 方法 |
|------|------|------|------|
| dns_exfil | `plugins/exfil/dns.go` | * | DNS TXT/CNAME 编码 |
| http_exfil | `plugins/exfil/http.go` | * | 伪装正常 API POST |
| icmp_exfil | `plugins/exfil/icmp.go` | * | ICMP payload |
| cloud_exfil | `plugins/exfil/cloud.go` | * | S3/GCS/Azure Blob |
| stego | `plugins/exfil/stego.go` | * | 图片隐写 |

#### Frenzy（自进化蠕虫）— 风险 5

| 插件 | 文件 | 平台 | 职责 |
|------|------|------|------|
| frenzy_core | `plugins/frenzy/core.go` | * | 生命周期管理（着陆→扫描→进化→扩散→变形） |
| frenzy_genome | `plugins/frenzy/genome.go` | * | 基因组编码（SOSA 组合数）+ 突变 |
| frenzy_spread | `plugins/frenzy/spread.go` | * | 扩散策略（HLIG 拓扑优先级） |
| frenzy_morph | `plugins/frenzy/morph.go` | * | 变形引擎（HDCT 维度压缩） |
| frenzy_select | `plugins/frenzy/select.go` | * | 自然选择（种群适应度） |
| frenzy_builder | `plugins/frenzy/builder.go` | * | 远程重编译（按环境定制基因组） |

### A.5 Bridge 模块（外部工具桥接）

| 模块 | 文件 | 目标 | 调用方式 |
|------|------|------|---------|
| ObMaster | `bridge/obmaster.go` | ObMaster.exe | CLI exec（68 命令） |
| ppm | `bridge/ppm.go` | ppm-engine | CLI exec（15 格式） |
| Sliver | `bridge/sliver.go` | Sliver C2 | gRPC 兼容层 |
| HIDRS | `bridge/hidrs.go` | HIDRS defense | $\Join$ 翻转调用 |

### A.6 汇总统计

| 类别 | 模块数 | 核心/插件 | 平台 |
|------|--------|---------|------|
| 核心 | 6 | 核心 | * |
| 传输协议 | 6 | 至少选 1 | * |
| 引擎 | 8 | 可选 | * |
| Recon 插件 | 11 | 插件 | 混合 |
| Privesc 插件 | 8 | 插件 | 混合 |
| Persist 插件 | 11 | 插件 | 混合 |
| Lateral 插件 | 8 | 插件 | 混合 |
| Creds 插件 | 10 | 插件 | 混合 |
| Evasion 插件 | 11 | 插件 | 混合 |
| Kernel 插件 | 8 | 插件 | 混合 |
| Exfil 插件 | 5 | 插件 | * |
| Frenzy 插件 | 6 | 插件 | * |
| Bridge | 4 | 可选 | * |
| **总计** | **102** | 6 核心 + 96 可选 | Win/Lin/Mac |

**102 个模块，6 个核心，96 个可选。编译时 import 选择——不用的不编译，零体积开销。**

### A.7 预留接口（未来扩展）

参考 ppm-engine 的扩展模式——ppm 从 4 格式起步，现在 15 格式，每个新格式只需一个 adapter 文件 + detect.py 加一个 if。HoloFlux 同样预留标准接口，未来项目直接插入。

#### A.7.1 Plugin Interface（所有插件的统一接口）

```go
type Plugin interface {
    Name() string
    Category() string            // recon/privesc/persist/lateral/creds/evasion/kernel/exfil/frenzy
    Platform() []string          // ["windows"] / ["linux"] / ["darwin"] / ["*"]
    RequiresPrivilege() string   // "none" / "admin" / "system" / "root"
    RiskLevel() int              // 1-5
    Dependencies() []string      // 依赖的其他插件名（自动加载）

    Init(ctx *AgentContext) error
    Execute(args map[string]string) (Result, error)
    Cleanup() error
}
```

新插件只需实现这个接口 + 在 `init()` 里注册，零侵入。

#### A.7.2 Engine Interface（引擎模块统一接口）

```go
type Engine interface {
    Name() string
    Init(cfg map[string]interface{}) error

    // 路径评估：给定环境 + 可用插件 → 推荐攻击路径
    Evaluate(env HoloNumber, plugins []Plugin) ([]AttackPath, error)

    // 动态调整：根据执行结果更新内部状态
    Update(result Result) error
}
```

SOSA、ET-WCN、QCU、OPU、LLM 都实现这个接口。未来新算法直接插入。

#### A.7.3 Transport Interface（通信协议统一接口）

```go
type Transport interface {
    Name() string
    Connect(server string) error
    Send(data []byte) error
    Recv() ([]byte, error)
    Close() error
    IsAlive() bool
    Stealth() int               // 1-5 隐蔽性评分
    Bandwidth() int             // 估算带宽 (bytes/s)
}
```

新协议（WebSocket、QUIC、Tor hidden service）只需实现这个接口。

#### A.7.4 Bridge Interface（外部工具桥接统一接口）

```go
type Bridge interface {
    Name() string
    Available() bool            // 检查工具是否存在
    Execute(cmd string, args ...string) (string, error)
    ParseResult(output string) (map[string]interface{}, error)
}
```

未来接入新工具（Mimikatz、Rubeus、BloodHound、Certify）只需写一个 Bridge 实现。

#### A.7.5 预留的项目接口槽位

| 槽位 | 接口类型 | 预留给 | 状态 |
|------|---------|-------|------|
| `engines/sosa.go` | Engine | DKTM spark_seed_sosa | ✅ 已设计 |
| `engines/et_cooling.go` | Engine | URP et_cooling | ✅ 已设计 |
| `engines/qcu.go` | Engine | treesea/qcu | ✅ 已设计 |
| `engines/opu.go` | Engine | APT-Transformer/opu | ✅ 已设计 |
| `engines/moroz.go` | Engine | MOROZ_package_v5 | ✅ 已设计 |
| `engines/llm.go` | Engine | Claude API / 本地模型 | ✅ 已设计 |
| `engines/hlig.go` | Engine | crawler-system HLIG | ✅ 已设计 |
| `bridge/obmaster.go` | Bridge | ObMaster 68 命令 | ✅ 已设计 |
| `bridge/ppm.go` | Bridge | ppm-engine 15 格式 | ✅ 已设计 |
| `bridge/hidrs.go` | Bridge | HIDRS $\Join$ 翻转 | ✅ 已设计 |
| `bridge/sliver.go` | Bridge | Sliver C2 | ✅ 已设计 |
| `bridge/bloodhound.go` | Bridge | BloodHound AD 图谱 | 🔲 预留 |
| `bridge/certify.go` | Bridge | Certify ADCS 攻击 | 🔲 预留 |
| `bridge/mimikatz.go` | Bridge | Mimikatz 凭证工具 | 🔲 预留 |
| `bridge/rubeus.go` | Bridge | Rubeus Kerberos 攻击 | 🔲 预留 |
| `engines/gan_morph.go` | Engine | GAN 对抗生成变形 | 🔲 预留 |
| `engines/rl_agent.go` | Engine | 强化学习攻击代理 | 🔲 预留 |
| `plugins/cloud/aws.go` | Plugin | AWS 专用攻击 | 🔲 预留 |
| `plugins/cloud/gcp.go` | Plugin | GCP 专用攻击 | 🔲 预留 |
| `plugins/cloud/azure.go` | Plugin | Azure 专用攻击 | 🔲 预留 |
| `plugins/cloud/k8s.go` | Plugin | K8s 集群攻击 | 🔲 预留 |
| `plugins/iot/mqtt.go` | Plugin | IoT MQTT 协议攻击 | 🔲 预留 |
| `plugins/iot/modbus.go` | Plugin | 工控 Modbus 协议 | 🔲 预留 |
| `plugins/mobile/adb.go` | Plugin | Android ADB 攻击 | 🔲 预留 |
| `plugins/supply_chain/npm.go` | Plugin | npm 供应链投毒检测 | 🔲 预留 |
| `plugins/supply_chain/pypi.go` | Plugin | PyPI 供应链分析 | 🔲 预留 |

#### A.7.6 treesea 五系统全接口预留

ppm-engine 已有 4 个 bridge（exMs/HCE/QCU/URP），对应 treesea 五系统架构。
HoloFlux 继承并扩展这些接口：

| ppm Bridge | treesea 系统 | HoloFlux 用途 |
|-----------|-------------|--------------|
| `qcu_bridge` | QCU 海端求解 | 攻击路径相位坍缩（已设计） |
| `urp_bridge` | URP 分布式调度 | 多植入体任务分片 + ET-WCN 降温（已设计） |
| `hce_bridge` | HCE 统一编排 | 全局攻击链编排 + 实验追踪 |
| `exms_bridge` | exMs ELF 模拟 | Linux 载荷在 Windows 上仿真测试 |
| — | Tree Diagram 总控 | HoloFlux Server 的上层协调 |

```go
// treesea 五系统在 HoloFlux 中的 Bridge 接口

// QCU: 路径坍缩
type QCUBridge interface {
    Bridge
    Collapse(candidates []AttackPath) (AttackPath, float64, error)  // 最优路径 + 置信度
}

// URP: 分布式调度
type URPBridge interface {
    Bridge
    Schedule(tasks []Task, nodes []Node) (map[string][]Task, error)  // 任务分片
    Rebalance(metrics map[string]NodeMetrics) error                   // 负载再均衡
}

// HCE: 统一编排
type HCEBridge interface {
    Bridge
    Orchestrate(objective string, constraints Constraints) (AttackPlan, error)  // 高层目标→完整计划
    Track(planID string) (PlanStatus, error)                                    // 计划执行追踪
    Recover(planID string, failedStep int) (AttackPlan, error)                 // 失败恢复
}

// exMs: ELF 仿真
type ExMsBridge interface {
    Bridge
    Emulate(elfPath string, args []string) (EmulationResult, error)  // 仿真执行 ELF
    Syscall(nr int, args ...uint64) (uint64, error)                  // 系统调用模拟
}

// Tree Diagram: 总控
type TreeDiagramBridge interface {
    Bridge
    RegisterAgent(agent AgentInfo) error                    // 注册植入体
    GetDirective() (Directive, error)                       // 获取全局指令
    ReportStatus(status AgentStatus) error                  // 上报状态
    RequestResource(resType string) (Resource, error)       // 请求资源（新插件/凭证/工具）
}
```

#### A.7.7 去重原则

Engine vs Bridge 不能重复。规则：
- **本地算法** → Engine（Go 原生实现，编译进植入体）
- **外部工具** → Bridge（CLI 调用，不编译进植入体）
- **同一系统不能同时占两个槽位**

| 系统 | 归属 | 理由 |
|------|------|------|
| SOSA | Engine | 纯算法，Go 移植 |
| ET-WCN | Engine | 纯算法，Go 移植 |
| QCU | Engine | 核心路径算法，必须嵌入 |
| OPU | Engine | 核心治理算法，必须嵌入 |
| MOROZ | Engine | 凭证搜索算法，Go 移植 |
| LLM | Engine (本地) 或 Bridge (API) | 按 Mode 选一个 |
| HLIG | Engine | 拓扑算法，Go 移植 |
| ObMaster | Bridge | 外部 CLI 工具 |
| ppm | Bridge | 外部 CLI 工具 |
| Sliver | Bridge | 外部 C2 兼容 |
| HIDRS | Bridge | $\Join$ 翻转调用 |
| HCE | Bridge | 外部编排层 |
| exMs | Bridge | 外部仿真层 |
| Tree Diagram | Bridge | 外部总控 |
| BloodHound | Bridge | 外部 AD 图谱 |
| Mimikatz/Rubeus/Certify | Bridge | 外部凭证工具 |

#### A.7.8 完整接口预留汇总（去重后）

| 类别 | 已设计 | 预留 | 合计 |
|------|--------|------|------|
| 核心 Plugin | 82 | 9 (cloud/iot/mobile/supply_chain) | 91 |
| Engine | 7 (SOSA/ET-WCN/QCU/OPU/MOROZ/LLM/HLIG) | 2 (GAN/RL) | 9 |
| Transport | 6 | 3 (WebSocket/QUIC/Tor) | 9 |
| Bridge | 7 (ObMaster/ppm/Sliver/HIDRS/HCE/exMs/TreeDiagram) | 4 (BloodHound/Mimikatz/Rubeus/Certify) | 11 |
| **总计** | **102** | **18** | **120 个接口槽位（无重复）** |

**ppm 的教训**：从 4 格式到 15 格式，每次加新格式只改 3 个地方（adapter + detect + __main__）。
HoloFlux 从第一天就按 120 个槽位设计——未来加任何能力都是"写一个文件 + 一行 import"。

---

## 15. VoidLink 对比检讨

VoidLink 用 AI 一周从零写了 88,000 行代码。但代码里留着 `Phase X:` 标签、
Phase 7 跳过、Phase 5 重复——AI 分段生成没有整合的痕迹。

**88,000 行不是实力的证明——是没学会 Mythos 思维的代价。**

HoloFlux 用 < 5,000 行胶水代码 + 9 个现有项目的 $\Join$ 组合，覆盖 VoidLink 的全部能力，
额外具备攻防一体、QCU 涌现、OPU 治理、Frenzy 进化这些 VoidLink 完全没有的能力。

**最强的武器不是从零造的——是把身边的一切变成武器。**

---

## 16. 大模型接入

### 16.1 三种接入模式

```
Mode A: 离线辅助（最安全）
  操作员 → 问 LLM "这个环境怎么打" → 拿到建议 → 手动下发命令
  LLM 不接触目标系统，纯咨询角色

Mode B: 在线决策（标准模式）
  HoloFlux Server → 环境画像 JSON → LLM API → 攻击链建议 JSON → Server 审核 → 下发
  LLM 看到环境数据但不直接操作

Mode C: 自治代理（Frenzy 模式）
  Frenzy Bot → 本地小模型 → 实时决策 → 直接执行
  无需 C2 通信，完全自治（断网环境下仍能进化）
```

### 16.2 LLM 在攻防链中的位置

$$
\text{HoloFlux}_{LLM}(t) = \text{OPU}\left(
  \text{LLM}\left(
    \text{QCU}\left(
      T \cdot \vec{D}(t) * \text{SOSA}(\mathbb{H}_{env})
    \right)
  \right)
\right)
$$

LLM 插在 QCU 和 OPU 之间——QCU 给出数学最优路径，LLM 加入**常识判断**：

| QCU 输出 | LLM 修正 | 理由 |
|---------|---------|------|
| "提权用 DirtyPipe" | "目标已打补丁，换 sudo 配置错误" | LLM 知道补丁状态 |
| "横向走 SMB" | "目标是 Linux，改 SSH" | QCU 不区分平台语义 |
| "dump LSASS" | "先确认 PPL 状态" | LLM 知道 PPL 会阻止 |
| "全速扫描" | "凌晨 3 点再跑" | LLM 理解业务时段 |

### 16.3 Prompt 工程

```python
SYSTEM_PROMPT = """
你是 HoloFlux 的攻击路径规划引擎。

环境画像（全数编码）:
{env_holonumber}

可用插件:
{available_plugins}

风险约束:
- 最大风险等级: {max_risk}
- 时间窗口: {time_window}
- 禁止操作: {blacklist}

当前状态:
- 权限: {current_privilege}
- 已感染主机: {infected_hosts}
- 已收集凭证: {credentials}

任务目标: {objective}

输出格式: JSON 攻击链 [{step, plugin, args, risk, reason}]
只输出 JSON，不要解释。
"""
```

### 16.4 本地小模型（Frenzy Mode C）

断网环境下 Frenzy 不能调云端 API。嵌入一个量化后的小模型：

| 模型 | 体积 | 用途 |
|------|------|------|
| Phi-3 mini (Q4) | ~2GB | 通用决策 |
| CodeGemma 2B (Q4) | ~1.5GB | 代码生成/漏洞分析 |
| 自训练 LoRA | ~100MB | 攻防链专用微调 |

嵌入方式：Go 调 llama.cpp（C 库），或 Bun 跑 ONNX Runtime。

**体积 vs 能力的 HDCT 压缩**——不需要 GPT-4 级别的全能力，只需要攻防链决策的最小子集。

---

## 17. 云更新防护思想的 $\Join$ 借鉴

> "虽然学流氓很不好" — 但知己知彼。

在 ObMaster 第六次实战中，我们完整逆向了云更新（YunGengXin）的 9 个驱动 + 49 个用户态组件。
它的防护设计理念虽然用于"限制网咖用户"，但从纯技术角度看极其精妙。

### 17.1 云更新的 7 层防护 → HoloFlux 的 7 层生存

| 云更新防护层 | 技术 | $\Join$ 翻转 → HoloFlux 生存层 |
|------------|------|-------------------------------|
| **L1: ObCallback** | 拦截 OpenProcess，剥夺外部权限 | **自我保护**：注册 ObCallback 保护 Frenzy 进程不被杀 |
| **L2: CmCallback** | 锁定注册表，阻止修改 | **注册表隐藏**：用 CmCallback 隐藏持久化键值 |
| **L3: ImageNotify** | 监控 DLL 加载，拦截非白名单 | **DLL 注入监控**：检测 EDR 注入我们进程的 DLL |
| **L4: APC 注入** | kshut64.dll 注入 + TerminateProcess | **进程注入**：APC 注入载荷到合法进程 |
| **L5: DKOM 隐藏** | ActiveProcessLinks 摘链 | **进程隐藏**：从进程列表中消失 |
| **L6: 空壳 DriverUnload** | 加载不走——卸载函数是空的 | **持久驻留**：我们的驱动也不允许被卸载 |
| **L7: 模块化冗余** | 拆掉 A 模块，B 模块独立接管 | **Frenzy 种群冗余**：杀掉一个，其他继续 |

### 17.2 核心借鉴：模块化冗余

云更新最精妙的设计不是任何单一技术——是**每个模块独立具备完整杀伤能力**：

```
ksafecenter64 被拆掉 → kshutdown64 独立杀 VBox
kshutdown64 被拆掉 → KScsiDisk64 独立开 evil handle
KScsiDisk64 被拆掉 → kcachec64 独立监控进程
全部被拆掉 → 用户态 lwclient64 继续通过网络重装
```

$\Join$ 翻转后 = **Frenzy 种群的冗余设计**：

```
Frenzy A 被杀 → Frenzy B 在另一台主机继续运行
Frenzy B 被杀 → Frenzy C 已经进化成不同基因组，不会被同一签名杀
全部被杀 → C2 重新投递新一代 Frenzy（不同 hash，不同行为模式）
```

### 17.3 "加载不走" → "感染不走"

云更新的 DriverUnload 是空壳——驱动加载后无法被正常卸载。
我们当初为了卸载它，研究了从 `sc stop` 到 `NtUnloadDriver` 到 `PnP remove` 到 `nuke-driver` 的整条路。

现在反过来：**HoloFlux 的持久化模块也应该"感染不走"**。

| 云更新做法 | HoloFlux 对应 |
|----------|-------------|
| DriverUnload = return; | Frenzy 的清除程序 = 假清除（报告已删除，实际休眠） |
| CmCallback 锁注册表 | 监控并阻止 AV 删除我们的注册表键 |
| ObCallback 保护进程 | 监控并阻止 EDR 打开我们的进程 |
| ImageNotify 监控加载 | 检测 EDR 更新（新签名推送）时自动变形 |

### 17.4 B 盘隐藏 → 影子存储

云更新用 krestore64.sys 驱动层过滤隐藏整个 B 盘——普通用户看不到，SYSTEM 权限才能访问。

$\Join$：**HoloFlux 的数据存储也应该对普通用户不可见**：
- Windows：ADS（NTFS Alternate Data Streams）存储载荷
- Linux：隐藏在 `/proc` 或 tmpfs 的伪文件系统中
- 两者：加密存储 + 只在需要时解密到内存

### 17.5 数学建模：冗余度与存活率

设 Frenzy 种群有 $N$ 个实例，每个被检测的概率为 $p$：

$$
P(\text{全灭}) = p^N
$$

$$
P(\text{至少一个存活}) = 1 - p^N
$$

| 实例数 $N$ | 单个检测率 $p=0.5$ | $p=0.8$ | $p=0.95$ |
|-----------|-------------------|---------|----------|
| 1 | 50% 存活 | 20% | 5% |
| 3 | 87.5% | 48.8% | 14.3% |
| 5 | 96.9% | 67.2% | 22.6% |
| 10 | 99.9% | 89.3% | 40.1% |
| 20 | ~100% | 98.8% | 64.2% |

云更新用 9 个驱动实现冗余。Frenzy Mode 用种群实现冗余——**数量就是生存率**。

加上基因多样性（每个 Frenzy 基因组不同），实际 $p$ 对不同实例不一样，存活率更高：

$$
P(\text{全灭}) = \prod_{i=1}^{N} p_i < p^N \quad (\text{当基因多样时})
$$
