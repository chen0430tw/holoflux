# HoloFlux Session Handoff

> 2026-04-12 会话总结（Session 1 + Session 2），交接给下一个 Agent

---

## Session 2 完成的事（2026-04-12 续）

### Metasploit + Zenmap 分析 → 白皮书 v0.3
1. **§1.3 参考框架分析** — Metasploit 7 类模块(4,953个)、Mixin 组合、Datastore 选项、Session 管理、Stager/Stage、NSE 多标签、三阶段执行、Zenmap Scan Profile、RadialNet 解耦
2. **对比表** — 加入 Metasploit 列（6 框架横向对比）
3. **§13 技术栈重写** — 加入语言选型分析（Go vs Zig vs Rust vs C）、零开销抽象解释、Go 交叉编译原理

### 文件结构改造（调研落地）
4. **server/** — `session.go`(181行) + `handler.go`(203行) + `server.go`(99行)
   - BeaconSession + SessionManager + 事件系统（Metasploit 启发）
   - POST /api/beacon 接收心跳返回任务
   - REST API: GET /api/sessions, POST /api/sessions/{id}/task, GET /api/sessions/{id}/tasks
5. **cmd/server/main.go** — teamserver 入口，自动生成 PSK
6. **transport/http/http.go** — HTTP Transport（UA 轮换、TLS、stealth=4）
7. **plugins/recon/** — 3 个基础插件
   - `processes.go` — 进程枚举（wmic/ps，FILTER 选项）
   - `network.go` — 连接/端口/ARP/路由（ss/netstat，SECTION/RESOLVE 选项）
   - `files.go` — 敏感文件搜索（30+ 模式，ROOT/PATTERNS/MAX_DEPTH 选项）
8. **configs/profiles/stealth_recon.yaml** — 低风险侦察预设（Zenmap 启发）
9. **core/plugin.go 更新** — Option struct、Tags()、Options()、ValidateOptions()、FindByTag()
10. **cmd/implant/main.go** — 启用 recon + http transport import

### 编译验证
- `GOOS=windows go build ./...` ✅
- `GOOS=linux go build ./...` ✅

---

## Session 1 完成的事（原始记录）

### ObMaster (D:\ObMaster)
1. **CmCallback --kill 修复** — 链表模式用 LIST_ENTRY unlink 替代写零 Flink（修前蓝屏 0x3B）
2. **PTE 自映射区域拦截** — /sp-test 和 /safepatch 拒绝 MmPteBase..+512GB 范围
3. **读写命令** — /rd8 /rd16 /rd32 /wr8 /wr16 /wr32 全部新增，写命令检查 PTE 可写
4. **/pnp-remove + /pnp-list** — PnP 设备移除，验证用 Kingston U 盘
5. **/nuke-driver** — 超级卸载（清回调→NtUnloadDriver），ksafecenter64 验证 SUCCESS
6. **NSIS 反编译** — 发现厂商用 devcon remove（PnP）卸载驱动
7. **FIELD_GUIDE 大幅更新** — MmPteBase 说明、PnP remove 流程、IOCTL 通道分析
8. **多次 release** — v1.0.0 反复更新，当前包含所有修复

### ppm-engine (D:\ParadexMonitor)
1. **NSIS adapter** — 字符串提取 + 87 opcode 字节码 + Observer 级变量展开
2. **MSI adapter** — pymsi OLE2 解析
3. **Inno Setup adapter** — 签名检测 + LZMA 解压
4. **Setup Factory adapter** — sfextract 库
5. **InstallShield adapter** — 纯 Python 移植 unshield 核心（V5 file_table + V6 linear）
6. **7z SFX adapter** — 7z magic 检测 + py7zr
7. **ISO adapter** — pycdlib 目录树
8. **PyInstaller adapter** — MEI/TOC 解析
9. **MSIX/AppX adapter** — zipfile + manifest
10. **Squirrel adapter** — Electron 安装包，EOCD tail scan
11. **Node.js/Bun SEA adapter** — PE section table 直读 .bun
12. **性能优化** — Squirrel detect 20x / Node SEA detect 35x（读 header 不用 pefile）
13. **analyze 集成** — 所有格式接入 pattern/chain 拓扑分析管线
14. **v0.3.0 发布** — GitHub Release + PyPI

### HoloFlux (D:\holoflux) — 新项目
1. **技术白皮书 v0.2** — docs/whitepaper.md
2. **数学模型** — docs/attack_chain_model.md（附录 A-G，7 个章节）
3. **Agent 开发指南** — docs/agent_guide.md
4. **CLAUDE.md** — 16 项自检 + 4 个反模式
5. **核心骨架** — core/ 6 个文件 ~600 行
6. **植入体入口** — cmd/implant/main.go

---

## HoloFlux 当前状态

### 已完成
- [x] 技术白皮书（架构、对比、102 模块分类、120 接口槽位、VoidLink 检讨）
- [x] 数学模型（CNN + 全数 + 指向数 + HDCT + SOSA + ET-WCN + QCU + OPU + MOROZ）
- [x] Frenzy Mode 数学建模（生命周期、变形=HDCT 压缩、种群自然选择）
- [x] VoidLink 对比建模
- [x] HIDRS $\Join$ 对称整合（7 层防护翻转）
- [x] 云更新防护思想借鉴（模块化冗余、加载不走、B 盘隐藏）
- [x] 大模型接入设计（Mode A/B/C）
- [x] 核心骨架（beacon + crypto + plugin + profiler + sysinfo + transport）
- [x] 4 个统一接口（Plugin / Engine / Transport / Bridge）
- [x] CLAUDE.md + Agent 开发指南
- [x] Go module 初始化 + 目录结构

### 未完成项：ObMaster nuke-driver 修复
**状态**：NtUnloadDriver 返回 SUCCESS 但 MmUnloadSystemImage 没执行（文件仍锁，无法重新加载驱动）。
**详细记录**：`D:\ObMaster\docs\lwclient64_analysis.md` — "nuke-driver v2 测试结果" 章节
**根因**：DeviceObject 引用计数减到 1 但没触发 IopDeleteDevice → MmUnloadSystemImage 被跳过
**正确方向**：nuke-driver 应在清理回调后加入 PnP remove 步骤（`/pnp-remove` 已实现并验证）
**下个会话操作**：读 `D:\ObMaster\docs\lwclient64_analysis.md` + `D:\ObMaster\docs\FIELD_GUIDE.md` 的 nuke-driver 章节

### 下一步（Phase 1 剩余）
- [ ] **修 ObMaster nuke-driver**（加 PnP remove 步骤）
- [x] 创建 GitHub 仓库并推送
- [x] 分析 Metasploit + Zenmap → 白皮书 v0.3
- [x] 实现 HTTP transport
- [x] 实现 server 控制端（session + REST API + beacon handler）
- [x] 实现 3 个基础插件（processes + network + files）
- [x] Windows + Linux 双平台编译验证
- [ ] 实现 ObMaster bridge
- [ ] 单元测试
- [ ] 更多插件（privesc/persist/lateral/creds/evasion/kernel/exfil/frenzy）

### 敏捷开发建议
1. 先写骨架 ✅
2. 分析 Metasploit + Zenmap ✅
3. 创建 GitHub 仓库 ✅
4. HTTP transport + server + 3 基础插件 ✅
5. **ObMaster bridge**（下一步）
6. **开 6-8 个并行 Agent 各写一组插件**
7. 整合 + CLAUDE.md 16 项自检
8. 循环迭代

---

## 关键设计决策（必须保持）

1. **核心 < 2000 行** — 当前 ~600 行，留有余量
2. **胶水代码 < 5000 行** — 能力来自 9 个外部项目
3. **Jitter > 0.15** — beacon.go 第 165 行强制约束
4. **KillDate 机制** — beacon.go 第 131 行检查
5. **编译时选插件** — cmd/implant/main.go 通过 import 控制
6. **平台代码用构建标签** — `//go:build windows` / `//go:build linux`
7. **Engine vs Bridge 不重复** — 本地算法=Engine，外部工具=Bridge

---

## 数学组件来源速查

| 组件 | 文件位置 | 移植到 |
|------|---------|-------|
| 全数 | Desktop/研究背景.txt | core/profiler.go HoloNumber |
| HDCT | Desktop/研究背景.txt | core/profiler.go Compress() |
| 指向数 | Desktop/研究背景.txt | engines/ 权重系统 |
| SOSA | D:\DKTM\dktm\spark_seed_sosa.py | engines/sosa.go |
| ET-WCN | D:\URP\src\et_cooling.rs | engines/et_cooling.go |
| QCU | D:\treesea\qcu | engines/qcu.go |
| OPU | D:\APT-Transformer\va100\opu | engines/opu.go |
| MOROZ | D:\MOROZ\MOROZ_package_v5 | engines/moroz.go |
| HLIG | D:\crawler-system + D:\hidrs_new | engines/hlig.go |
| 反检测 | D:\hidrs_new\hidrs\defense\cc_server_detector.py | core/beacon.go jitter |
| DPI 绕过 | D:\hidrs_new\hidrs\defense\inverse_gfw.py | plugins/evasion/ |

---

## 本次会话的关键 Mythos 教训

1. **驱动卸载**：不手动操作内核结构 → 用 PnP remove（系统自带 pnputil）
2. **NSIS 反编译**：不猜测卸载方式 → 反编译厂商自己的安装包找答案
3. **缺测试样本**：不到处搜索 → 自己造（pyinstaller / 7z cat）
4. **大文件检测**：不用 pefile 全量解析 → 读 PE header 前几百字节
5. **搜索工具**：不盲目 web search → 先问用户手上有什么
6. **88K vs 5K**：不从零造轮子 → 组装现有项目的 $\Join$ 翻转
