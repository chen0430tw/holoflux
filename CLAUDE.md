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
core/         6 文件，核心引擎（beacon + crypto + plugin + profiler + sysinfo + transport）
transport/    通信协议实现（http/dns/tcp/icmp/p2p/cloud）
engines/      决策引擎（sosa/et_cooling/qcu/opu/moroz/llm/hlig）
plugins/      10 类插件（recon/privesc/persist/lateral/creds/evasion/kernel/exfil/frenzy）
bridge/       外部工具桥接（obmaster/ppm/sliver/hidrs/hce/exms/tree_diagram）
```

## 接口

所有扩展通过 4 个接口：
- `Plugin` — 攻击能力（init/execute/cleanup）
- `Engine` — 决策引擎（evaluate/update）
- `Transport` — 通信协议（connect/send/recv）
- `Bridge` — 外部工具（execute/parseResult）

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

## 自检清单（提交前必须全过）
1. [ ] 编译通过：`GOOS=windows go build ./...` + `GOOS=linux go build ./...`
2. [ ] 单元测试通过：`go test ./...`
3. [ ] 没有硬编码 IP/域名/凭证
4. [ ] 没有 fmt.Println 残留
5. [ ] 所有错误都被处理（不能 panic）
6. [ ] 平台特定代码用构建标签 (//go:build)
7. [ ] 单文件 < 500 行（插件）/ < 800 行（引擎）
8. [ ] Plugin 接口全部方法已实现
9. [ ] init() 中调用了 Register()
10. [ ] Cleanup() 清除所有痕迹
11. [ ] RiskLevel 设置合理
12. [ ] Dependencies 列出依赖
13. [ ] KillDate 机制完整
14. [ ] 心跳 jitter > 0.15
15. [ ] 法律声明文件存在
16. [ ] git commit 格式正确 (feat/fix/perf/docs/refactor/test/build)

## 已知反模式（HIDRS 项目血泪教训，必读）

### 反模式 1: 调研-实现脱节
**现象**：花时间调研论文/源码，但写出的代码完全没体现调研内容。注释里满是架构图和参考文献，实现是 stub。
**本项目特别危险**：数学模型文档定义了全数、指向数、HDCT、SOSA、ET-WCN 等公式。如果 Engine 实现只是 `return []`，那就是这个反模式。
**预防**：Engine 代码必须有真实的数学计算。如果 profiler.go 定义了 HoloNumber，engines/sosa.go 就必须真的用 SparseMarkov 做状态推进，不能只 return mock data。

### 反模式 2: 偷懒实现（6 种形态）
1. `logger.Info("执行了XXX")` 冒充实现
2. `return Result{}` 空壳
3. `panic("not implemented")` 占位永远不填
4. Mock 作为默认路径（`useMock=true` 没有 `false` 分支）
5. `time.Sleep()` 冒充处理
6. 硬编码假数据

**检测命令**：
```bash
# Go 版本
grep -rn 'return Result{}' plugins/
grep -rn 'panic.*not impl' .
grep -rn 'time.Sleep' plugins/ | grep -v test
grep -rn 'TODO\|FIXME\|HACK' core/ engines/
```

### 反模式 3: 虚假修复
**现象**：插件代码写好了但调用链断裂——Plugin 注册了但 init() 没被执行，Execute() 参数名和 TaskData 不匹配，Bridge 实现了但没人调用。
**检测**：写完任何功能后，从 `cmd/implant/main.go` 开始追踪完整路径到目标插件。

### 反模式 4: 先入为主
**现象**：看到全数就说"不过是向量"，看到 SOSA 就说"不过是 Markov 链"。
**本项目规则**：这些数学组件来自用户的原创研究。不评价其学术价值，只确保代码正确实现了公式。

## 自检清单补充说明

第 13 项（调研-实现一致性）的具体操作：
```bash
# 如果白皮书声称有 QCU 坍缩，验证代码路径：
grep -rn "QCU\|Collapse\|qcu" engines/
# 应该找到真实的坍缩算法，不是 TODO

# 如果声称有 HDCT 压缩，验证：
grep -rn "Compress\|HDCT\|gamma" core/profiler.go
# 应该找到能量守恒的归一化因子

# 如果声称有反心跳检测，验证：
grep -rn "jitter\|0.15" core/beacon.go
# 应该找到 jitter > 0.15 的强制约束
```

## 文档
- docs/whitepaper.md — 技术白皮书 v0.2
- docs/attack_chain_model.md — 数学模型（附录 A-G）
- docs/agent_guide.md — 完整开发指南
