# HoloFlux 攻防链数学模型

> 基于 CNN 卷积架构 + 指向数权重系统

---

## 1. 攻防链的 CNN 类比

CNN 的核心：**输入 → 卷积（特征提取）→ 池化（降维）→ 全连接（决策）→ 输出**

攻防链的映射：

```
目标环境        →  环境画像卷积  →  能力池化  →  攻击路径全连接  →  目标达成
(Input Tensor)    (Conv Layers)   (Pooling)   (FC Layers)       (Output)
```

| CNN 概念 | 攻防链对应 | 数学表示 |
|---------|----------|---------|
| 输入张量 | 目标环境状态 | 全数 `H_n` — n 维环境特征 |
| 卷积核 | 插件能力 | 指向数 `(a, s)` — 能力到效果的映射 |
| 特征图 | 攻击路径 | 卷积输出 — 可行路径集合 |
| 池化 | HDCT 维度压缩 | 折叠/压缩 — 路径优先级筛选 |
| 激活函数 | 风险评分阈值 | ReLU → `max(0, score - risk_threshold)` |
| 全连接层 | 攻击链组合 | 路径拓扑排列 |
| Softmax 输出 | 最优攻击链概率 | 归一化后的路径权重 |

---

## 2. 环境状态的全数表示

目标环境用 n 维全数表示：

$$
\mathbb{H}_{env} = p_0 + p_1 \mathbf{e}_1 + p_2 \mathbf{e}_2 + \cdots + p_n \mathbf{e}_n
$$

各维度定义：

| 维度 | 符号 | 含义 | 取值范围 |
|------|------|------|---------|
| $p_0$ | 实部 | 基础权限等级 | 0(guest) ~ 1(root/SYSTEM) |
| $p_1 \mathbf{e}_1$ | | 平台类型 | 0(Win) / 0.5(Lin) / 1(Mac) |
| $p_2 \mathbf{e}_2$ | | 虚拟化层 | 0(物理) / 0.3(VM) / 0.7(容器) / 1(K8s Pod) |
| $p_3 \mathbf{e}_3$ | | 云环境 | 0(无) / 0.2(AWS) / 0.4(GCP) / 0.6(Azure) / 0.8(Ali) / 1(Tencent) |
| $p_4 \mathbf{e}_4$ | | EDR 强度 | 0(无) ~ 1(全防护) |
| $p_5 \mathbf{e}_5$ | | 网络出口 | 0(隔离) / 0.3(DNS only) / 0.7(HTTP) / 1(全出口) |
| $p_6 \mathbf{e}_6$ | | 内核访问 | 0(无) / 0.5(有驱动漏洞) / 1(已有内核权限) |
| $p_7 \mathbf{e}_7$ | | 活跃时段 | 0(深夜) ~ 1(工作时间高峰) |

环境"能量"：

$$
E_{env} = \sum_{i=0}^{n} p_i^2
$$

---

## 3. 插件能力的指向数表示

每个插件用指向数 $(a, s)$ 表示：

$$
D_{plugin} = (a, s) = (\text{能力向量}, \sigma(\text{能力}) \in \mathbb{S})
$$

其中：
- $a \in \mathbb{A}$ — 插件的原型属性（平台、权限需求、风险等级）
- $s = \sigma(a)$ — 插件在指向空间中的效果投影（对环境状态的改变）

**指向数的五元组 $(\mathbb{A}, \mathbb{S}, \sigma, \mu, \nu)$ 在攻防链中的含义：**

| 元素 | 攻防链含义 |
|------|----------|
| $\mathbb{A}$ | 所有插件的能力集合 |
| $\mathbb{S}$ | 所有可能的环境状态变化集合 |
| $\sigma: \mathbb{A} \to \mathbb{S}$ | 插件能力到环境效果的映射 |
| $\mu$ (指向加法) | 插件并行执行（效果叠加） |
| $\nu$ (指向乘法) | 插件串行执行（效果链接） |

---

## 4. 卷积：插件与环境的匹配

### 4.1 单层卷积

插件 $k$ 作为卷积核，在环境状态 $\mathbb{H}_{env}$ 上滑动：

$$
F_k = \text{ReLU}\left( \sum_{i=0}^{n} w_{k,i} \cdot p_i + b_k \right)
$$

其中：
- $w_{k,i}$ — 插件 $k$ 对环境维度 $i$ 的权重（指向数的映射 $\sigma$）
- $b_k$ — 偏置（插件的固有成功率）
- ReLU — 风险阈值过滤：$\text{ReLU}(x) = \max(0, x)$

### 4.2 卷积核权重矩阵

使用**振荡指向数** $\vec{D}_n(t)$ 作为动态权重——权重随时间变化：

$$
W_k(t) = \vec{D}_n(t) = \vec{s}_n(t), \quad \vec{s}_n(t+T) = \vec{s}_n(t)
$$

意义：同一个插件在不同时间段（白天/深夜/周末）的权重不同。深夜 `win_lsass` 的权重增大（风险降低），白天降低。

### 4.3 多通道卷积

攻防链有多个"通道"（攻击目标）：

| 通道 | 目标 | 激活的插件层 |
|------|------|------------|
| Channel 0 | 权限提升 | privesc 卷积层 |
| Channel 1 | 持久化 | persist 卷积层 |
| Channel 2 | 横向移动 | lateral 卷积层 |
| Channel 3 | 凭证收集 | creds 卷积层 |
| Channel 4 | 防御规避 | evasion 卷积层 |

每个通道输出一个特征图（可行路径集合）。

---

## 5. 池化：HDCT 维度压缩

HDCT 的四种维度运算直接对应攻击路径的筛选：

### 5.1 压缩 $\searrow$ — 去掉最低优先级路径

$$
\searrow: (path_0, path_1, \ldots, path_n) \to (path_0, path_1, \ldots, path_{n-1})
$$

去掉风险最高或成功率最低的路径。

### 5.2 折叠 $\Rightarrow$ — 合并等价路径

$$
\Rightarrow: (path_0, path_1, path_2, path_3) \to (path_0, path_1 + path_3, path_2)
$$

如果两条路径达到相同效果（如 `win_uac` 和 `win_potato` 都能提权），折叠为一条，取成功率较高者。

### 5.3 跳跃 $\rightsquigarrow$ — 跳过非必要步骤

$$
\rightsquigarrow: (recon, evasion, privesc, persist, lateral) \to (recon, privesc, lateral)
$$

如果目标环境无 EDR（$p_4 = 0$），跳过 evasion 步骤。

### 5.4 对称 $\Join$ — 反转攻击方向

$$
\Join: (攻击路径) \to (防御路径)
$$

同一个模型反转后可用于防御——检测攻击链的每一步。

### 5.5 归一化因子（能量守恒）

$$
\gamma_m = \sqrt{\frac{\sum_{i=0}^{n} F_i^2}{\sum_{i=0}^{m} (F_i')^2}}
$$

保证降维后攻击链的总"效能"不变——去掉的路径把能量转移给保留的路径。

---

## 6. 全连接层：攻击链组合与优先级

### 6.1 路径权重计算

经过卷积（匹配）和池化（筛选）后，剩余的攻击路径进入全连接层。每条路径的最终权重：

$$
W_{path} = \sum_{l=1}^{L} \left( \prod_{j=1}^{J_l} D_{plugin_j} \right) \cdot \gamma_l
$$

其中：
- $L$ — 路径中的步骤数
- $J_l$ — 第 $l$ 步可选的插件数
- $D_{plugin_j}$ — 插件 $j$ 的指向数（能力值）
- $\gamma_l$ — 步骤 $l$ 的 HDCT 归一化因子

### 6.2 Softmax 输出（路径概率）

$$
P(path_i) = \frac{e^{W_{path_i}}}{\sum_{k=1}^{K} e^{W_{path_k}}}
$$

概率最高的路径即为最优攻击链。

---

## 7. 振荡指向数的动态权重

### 7.1 时间自适应

攻击权重不是静态的——用振荡指向数 $\vec{D}_n(t)$ 描述时间维度的变化：

$$
\vec{D}_{risk}(t) = r_0 + r_1 \sin\left(\frac{2\pi t}{T_{day}}\right) \mathbf{e}_1 + r_2 \sin\left(\frac{2\pi t}{T_{week}}\right) \mathbf{e}_2
$$

- $T_{day} = 24h$ — 日周期：深夜权重高，白天低
- $T_{week} = 168h$ — 周周期：周末权重高，工作日低
- $r_0$ — 基础风险容忍度
- $r_1, r_2$ — 振荡幅度

### 7.2 风险自适应

EDR 检测到异常后，振荡周期自动拉长（频率降低）：

$$
T' = T \cdot (1 + \alpha \cdot \text{alert\_count})
$$

$\alpha$ 为退避系数。被检测一次 → 心跳间隔翻倍，被检测两次 → 间隔三倍...

---

## 8. 完整模型：HoloFlux Attack CNN

$$
\boxed{
\text{Output} = \text{Softmax}\left(
  \text{FC}\left(
    \text{HDCT\_Pool}\left(
      \text{ReLU}\left(
        \vec{D}_{plugins}(t) * \mathbb{H}_{env}
      \right)
    \right)
  \right)
\right)
}
$$

展开：

1. **输入**: $\mathbb{H}_{env}$ — n 维全数（目标环境状态）
2. **卷积**: $\vec{D}_{plugins}(t) * \mathbb{H}_{env}$ — 振荡指向数权重的插件-环境匹配
3. **激活**: $\text{ReLU}$ — 风险阈值过滤
4. **池化**: $\text{HDCT\_Pool}$ — 维度压缩（压缩/折叠/跳跃/对称）保持能量守恒
5. **全连接**: $\text{FC}$ — 攻击路径组合
6. **输出**: $\text{Softmax}$ — 最优攻击链概率分布

---

## 9. 实际应用示例

### 场景：企业 Windows 域环境

**环境全数：**
$$
\mathbb{H}_{env} = 0.1 + 0 \mathbf{e}_1 + 0 \mathbf{e}_2 + 0 \mathbf{e}_3 + 0.8 \mathbf{e}_4 + 0.7 \mathbf{e}_5 + 0 \mathbf{e}_6 + 0.3 \mathbf{e}_7
$$

解读：低权限(0.1)、Windows(0)、物理机(0)、无云(0)、强EDR(0.8)、HTTP出网(0.7)、无内核权限(0)、低活跃(0.3)

**卷积（插件匹配）：**

| 插件 | 权重 $F_k$ | 通过 ReLU？ |
|------|-----------|-----------|
| win_amsi | 0.85 (EDR 高→需要) | ✅ |
| win_etw | 0.80 | ✅ |
| win_unhook | 0.75 | ✅ |
| win_uac | 0.60 (低权限→需要提权) | ✅ |
| win_lsass | 0.45 (时段 0.3→可以) | ✅ |
| lin_suid | -0.9 (平台不匹配) | ❌ filtered |
| lin_ssh | -0.9 | ❌ filtered |
| cloud_meta | -0.8 (无云环境) | ❌ filtered |

**HDCT 池化（路径筛选）：**

折叠：`win_amsi + win_etw + win_unhook` → `evasion_bundle`（效果等价，合并）

跳跃：跳过 `cloud_meta`、`lin_*`（平台不匹配）

压缩后的攻击路径：
$$
(evasion\_bundle \to win\_uac \to win\_lsass \to smb\_exec)
$$

**Softmax 输出：**

| 路径 | 概率 |
|------|------|
| evasion → UAC → LSASS → SMB | **0.72** |
| evasion → Potato → SAM → WinRM | 0.18 |
| evasion → BYOVD → Token → DCOM | 0.10 |

**最优攻击链**：先绕过 EDR（AMSI+ETW+unhook），然后 UAC 提权，dump LSASS 拿域凭证，SMB 横向移动到域控。

---

## 10. 对称运算 $\Join$：攻防一体

模型反转后直接用于防御检测：

$$
\Join(\text{attack\_chain}) = \text{defense\_chain}
$$

| 攻击步骤 | $\Join$ 对称 | 防御措施 |
|---------|-------------|---------|
| AMSI bypass | $\to$ | 监控 AmsiScanBuffer 完整性 |
| ETW patch | $\to$ | 检测 EtwEventWrite 被 patch |
| UAC bypass | $\to$ | 监控 fodhelper/CMSTP 异常调用 |
| LSASS dump | $\to$ | 检测 MiniDump/comsvcs.dll 调用 |
| SMB lateral | $\to$ | 监控异常 SMB 认证 |

**同一个 CNN 模型，攻击和防御只是对称运算的两面。**

---
---

# 附录 A：VoidLink 攻防链的数学建模（参考分析）

> 用同一套 CNN + 指向数框架逆向分析 VoidLink 的自动化攻击链，
> 与 HoloFlux 形成对照。

---

## A.1 VoidLink 环境状态全数

VoidLink 专攻 Linux 云环境，其环境全数维度定义与 HoloFlux 不同：

$$
\mathbb{H}_{vl} = c_0 + c_1 \mathbf{e}_1 + c_2 \mathbf{e}_2 + c_3 \mathbf{e}_3 + c_4 \mathbf{e}_4 + c_5 \mathbf{e}_5 + c_6 \mathbf{e}_6
$$

| 维度 | 含义 | VoidLink 取值策略 |
|------|------|-----------------|
| $c_0$ | 权限等级 | 0(user) → 0.5(sudo) → 1(root) |
| $c_1 \mathbf{e}_1$ | 容器化程度 | 0(bare) / 0.3(Docker) / 0.7(K8s Pod) / 1(K8s + Istio) |
| $c_2 \mathbf{e}_2$ | 云厂商 | 0.2(AWS) / 0.4(GCP) / 0.6(Azure) / 0.8(Alibaba) / 1.0(Tencent) |
| $c_3 \mathbf{e}_3$ | 内核版本 | 映射: kernel < 4.0 → 0.2, 4.0-5.5 → 0.5, ≥ 5.5 → 0.9 |
| $c_4 \mathbf{e}_4$ | 安全监控 | 0(无) / 0.3(auditd) / 0.6(Falco) / 0.9(SELinux enforcing) |
| $c_5 \mathbf{e}_5$ | 网络拓扑 | 0(隔离) / 0.5(VPC内) / 1(公网可达) |
| $c_6 \mathbf{e}_6$ | 凭证可用性 | 0(无) / 0.5(env变量) / 1(IAM role + metadata) |

**VoidLink 的环境能量：**
$$
E_{vl} = \sum_{i=0}^{6} c_i^2
$$

环境能量越高，可利用的攻击面越大。

---

## A.2 VoidLink 的 30+ 插件指向数

VoidLink 的每个插件用指向数 $D_k = (a_k, s_k)$ 表示：

### 侦查类

| 插件 | 原型 $a_k$ | 指向 $s_k = \sigma(a_k)$ | 环境条件 |
|------|-----------|------------------------|---------|
| cloud_detect | 检测云厂商 | $c_2$ 维度赋值 | 始终执行 |
| container_detect | 检测容器运行时 | $c_1$ 维度赋值 | 始终执行 |
| kernel_version | 读取内核版本 | $c_3$ 维度赋值 | 始终执行 |
| security_scan | 检测安全产品 | $c_4$ 维度赋值 | 始终执行 |
| iam_harvest | 收集 IAM 凭证 | $c_6 \to 1.0$ | $c_2 > 0$ (有云环境) |

### 隐匿类（风险评分驱动）

| 插件 | 选择条件 | 数学表达 |
|------|---------|---------|
| ld_preload_rootkit | 内核 < 4.0 或 eBPF 不可用 | $c_3 < 0.3$ |
| ebpf_rootkit | 内核 ≥ 5.5 | $c_3 \geq 0.9$ |
| lkm_rootkit | 内核 4.0-5.5 | $0.3 \leq c_3 < 0.9$ |

选择函数（互斥卷积核）：

$$
K_{stealth}(c_3) = \begin{cases}
D_{ld\_preload} & \text{if } c_3 < 0.3 \\
D_{lkm} & \text{if } 0.3 \leq c_3 < 0.9 \\
D_{ebpf} & \text{if } c_3 \geq 0.9
\end{cases}
$$

这不是 Softmax（多选一概率），是**硬切换**——VoidLink 根据环境直接选择，不模糊。

### 提权类

| 插件 | 指向效果 | 前置条件 |
|------|---------|---------|
| docker_escape_v3 | $c_1: 0.3 \to 0, c_0: \to 1.0$ | $c_1 = 0.3$ (Docker) |
| k8s_privesc_v3 | $c_1: 0.7 \to 0, c_0: \to 1.0$ | $c_1 \geq 0.7$ (K8s) |
| sudo_exploit | $c_0: 0.5 \to 1.0$ | $c_0 = 0.5$ (sudo 可用) |
| kernel_exploit | $c_0: 0 \to 1.0$ | $c_3 \geq 0.5$ (有已知 CVE) |

提权的指向数乘法（串行链接）：

$$
D_{escape} \cdot D_{privesc} = \sigma(a_{escape}) \circ \sigma(a_{privesc})
$$

先逃逸容器（$c_1 \to 0$），再提权到 root（$c_0 \to 1$）。

---

## A.3 VoidLink 的卷积过程：风险评分系统

VoidLink 的风险评分对应 CNN 的激活函数，但不是简单的 ReLU——是**反向 Sigmoid**：

$$
\text{Risk}(c_4) = 1 - \frac{1}{1 + e^{-k(c_4 - \theta)}}
$$

其中：
- $c_4$ — 安全监控强度
- $\theta$ — 风险容忍阈值（操作员设定）
- $k$ — 陡峭度（决定切换的灵敏度）

当 $c_4$ 超过阈值 $\theta$：
- 扫描速度降低：$\text{delay} = \text{base\_delay} \cdot \frac{1}{\text{Risk}(c_4)}$
- 通信频率降低：$T_{beacon} = T_0 \cdot \frac{1}{\text{Risk}(c_4)}$
- 高风险插件被抑制：$F_k \cdot \text{Risk}(c_4) < \text{threshold} \to$ 不执行

**对比 HoloFlux：**
- HoloFlux 用 ReLU（硬阈值）：低于阈值直接过滤
- VoidLink 用反向 Sigmoid（软阈值）：不完全过滤，只是降速

---

## A.4 VoidLink 的 HDCT 池化：路径选择

### 压缩 $\searrow$：VoidLink 的云厂商特化

$$
\searrow_{cloud}: \mathbb{H}_6 \to \mathbb{H}_4
$$

检测到是 AWS 后，去掉 GCP/Azure/Alibaba/Tencent 特化插件的维度。从 6 维环境降到 4 维（只保留 AWS 相关的攻击面）。

### 折叠 $\Rightarrow$：等价路径合并

$$
\Rightarrow: (docker\_escape, k8s\_escape, lxc\_escape) \to container\_escape
$$

三种容器逃逸折叠为一个抽象的"容器逃逸"步骤，根据 $c_1$ 值选择具体实现。

### 跳跃 $\rightsquigarrow$：条件跳过

$$
\rightsquigarrow: (recon, stealth, privesc, persist, lateral, exfil)
$$

如果已经是 root（$c_0 = 1$），跳过 privesc：

$$
\rightsquigarrow_{c_0=1}: (recon, stealth, \cancel{privesc}, persist, lateral, exfil)
$$

---

## A.5 VoidLink 的振荡指向数：行为画像

VoidLink 的行为画像系统用振荡指向数精确建模：

$$
\vec{D}_{behavior}(t) = b_0 + b_1 \sin\left(\frac{2\pi t}{T_{cpu}}\right) \mathbf{e}_1 + b_2 \sin\left(\frac{2\pi t}{T_{net}}\right) \mathbf{e}_2 + b_3 \sin\left(\frac{2\pi t}{T_{disk}}\right) \mathbf{e}_3
$$

- $T_{cpu}$ — CPU 使用率的周期（检测工作时段）
- $T_{net}$ — 网络流量的周期（检测业务高峰）
- $T_{disk}$ — 磁盘 I/O 的周期（检测备份/批处理窗口）
- $b_0$ — 基线活跃度

**操作窗口选择：**

$$
\text{Operate}(t) = \begin{cases}
\text{true} & \text{if } |\vec{D}_{behavior}(t)| < \delta \\
\text{false} & \text{otherwise}
\end{cases}
$$

当行为画像的振荡幅度低于阈值 $\delta$（系统低活跃），才执行高风险操作。

---

## A.6 VoidLink 的 SSH 蠕虫：指向数递归

VoidLink 的 SSH 蠕虫用指向数的**递归定义**精确描述：

$$
D_{worm}^{(0)} = D_{initial\_host}
$$
$$
D_{worm}^{(n+1)} = \nu\left(D_{worm}^{(n)}, D_{ssh\_spread}\right)
$$

每次递归：
1. 读取当前主机的 `~/.ssh/known_hosts`
2. 用已收集的凭证尝试登录
3. 成功 → 在新主机上部署 VoidLink → $D_{worm}^{(n+1)}$
4. 新主机继续递归

**收敛条件：**

$$
\|D_{worm}^{(n+1)} - D_{worm}^{(n)}\| < \epsilon \implies \text{停止扩散}
$$

当新发现的主机数趋近于零（内网所有可达主机都被感染），蠕虫停止。

---

## A.7 VoidLink 完整模型

$$
\boxed{
\text{VoidLink}(t) = \text{Sigmoid}^{-1}\left(
  \text{FC}\left(
    \text{HDCT}_{cloud}\left(
      K_{stealth}(c_3) * \mathbb{H}_{vl} \cdot \vec{D}_{behavior}(t)
    \right)
  \right)
\right)
}
$$

与 HoloFlux 的对比：

| 组件 | HoloFlux | VoidLink |
|------|---------|---------|
| 激活函数 | $\text{ReLU}$（硬阈值） | $\text{Sigmoid}^{-1}$（软阈值降速） |
| 卷积核选择 | Softmax 概率 | 硬切换（环境直接决定） |
| 环境维度 | 8 维（通用） | 7 维（云特化） |
| 振荡周期 | 日/周 双周期 | CPU/网络/磁盘 三周期 |
| 扩散模型 | 无（手动横向） | 指向数递归（SSH 蠕虫） |
| 对称运算 | ✅ 攻防一体 | ❌ 纯攻击 |
| 能量守恒 | ✅ HDCT 归一化 | 部分（路径筛选无归一化） |

**HoloFlux 的数学优势：**
1. **$\Join$ 对称** — 同一模型同时输出攻击方案和防御检测规则
2. **能量守恒** — 去掉路径的效能转移，不浪费计算资源
3. **全数通用性** — 8 维通用 vs VoidLink 的 7 维云特化
4. **振荡指向数** — 双周期（日+周）比 VoidLink 的三周期更稳定（过拟合风险低）

---
---

# 附录 B：HIDRS $\Join$ 对称整合（攻防同源架构）

> HIDRS (github.com/chen0430tw/hidrs) 是一个防御框架，包含 AEGIS 智能防御系统、
> 反向 GFW (inverse_gfw.py)、C&C 检测器、攻击记忆系统等。
>
> **核心洞察：HIDRS 的每一个防御组件 $\Join$ 翻转后 = HoloFlux 的攻击组件。**

---

## B.1 HIDRS → HoloFlux 的 $\Join$ 对称映射

$$
\Join(\text{HIDRS}_{defense}) = \text{HoloFlux}_{offense}
$$

| HIDRS 防御组件 | $\Join$ | HoloFlux 攻击用途 |
|---------------|---------|------------------|
| `cc_server_detector.py` — 检测 C2 心跳 | $\to$ | **反检测**：知道检测器查什么，beacon 就避什么 |
| `attack_memory.py` — 攻击模式记忆 | $\to$ | **攻击路径缓存**：记住哪条路径有效，下次直接走 |
| `aegis_root_server.py` — 13 节点 Anycast | $\to$ | **C2 基础设施**：多节点容灾，Anycast 负载均衡 |
| `inverse_gfw.py` — DPI + 协议指纹 | $\to$ | **流量隐匿**：知道 DPI 检测什么协议指纹，就伪装成什么 |
| `spectral_analyzer.py` — 拉普拉斯谱分析 | $\to$ | **攻击面发现**：分析目标网络拓扑，找到关键节点 |
| `topology_builder.py` — 网络拓扑构建 | $\to$ | **横向移动路径规划**：防御者的网络地图变成攻击者的地图 |
| `plugin_manager.py` — 插件系统 | $\to$ | **HoloFlux 插件架构参考**：相同的接口设计 |
| `redis_sync_client.py` — 分布式同步 | $\to$ | **多植入体状态共享**：协调分布式攻击 |
| `dns_pollution_defense.py` — DNS 污染防御 | $\to$ | **DNS 隧道通信**：利用 DNS 做隐蔽通道 |
| `fast_filter_lists.py` — 快速过滤 | $\to$ | **规避规则分析**：知道防火墙过滤什么，就绕什么 |

---

## B.2 反向 GFW 的 $\Join$ 翻转

HIDRS 的 `inverse_gfw.py` 有四层架构，每一层翻转后都是 HoloFlux 的能力：

$$
\Join(\text{inverse\_gfw}) = \text{HoloFlux\_stealth}
$$

| GFW 防御层 | 技术 | $\Join$ 翻转 | HoloFlux 用途 |
|-----------|------|------------|--------------|
| 流量监控层 | DPI + 协议指纹 | $\to$ | **协议伪装**：beacon 流量伪装成 HTTPS/CDN 请求 |
| 威胁检测层 | 主动探测 + HLIG 异常检测 | $\to$ | **反探测**：检测到主动探测时自动休眠 |
| 防御执行层 | SYN Cookies + Tarpit + 限流 | $\to$ | **DoS 绕过**：知道防御机制，设计绕过策略 |
| 反击层 | Honeypot + 流量反射 | $\to$ | **蜜罐识别**：检测并避开蜜罐环境 |

### DPI 协议指纹的数学建模

HIDRS 的 `PacketAnalyzer` 用签名匹配检测 Tor/Shadowsocks/VMess：

$$
\text{detect}(packet) = \begin{cases}
\text{suspicious} & \text{if } \exists sig \in \Sigma: sig \subseteq packet \\
\text{clean} & \text{otherwise}
\end{cases}
$$

$\Join$ 翻转后，HoloFlux 的通信策略：

$$
\text{transmit}(data) = \text{encode}(data) \text{ s.t. } \forall sig \in \Sigma: sig \not\subseteq \text{encode}(data)
$$

即：编码后的数据不能匹配任何已知协议签名。

---

## B.3 C&C 检测器的 $\Join$ 翻转：反心跳检测

HIDRS 的 `cc_server_detector.py` 检测固定间隔心跳（300s/600s/900s/1800s，15% 容差）：

$$
\text{is\_heartbeat}(\Delta t_1, \Delta t_2, \ldots) = \begin{cases}
\text{true} & \text{if } \frac{\sigma(\Delta t)}{\mu(\Delta t)} < 0.15 \\
\text{false} & \text{otherwise}
\end{cases}
$$

$\Join$ 翻转后，HoloFlux 的 beacon 策略——**确保变异系数 > 15%**：

$$
\text{beacon\_interval}(t) = T_0 + T_0 \cdot J \cdot \text{rand}(-1, 1)
$$

其中 jitter $J > 0.15$ 确保 $\frac{\sigma}{\mu} > 0.15$，逃过心跳检测。

结合振荡指向数：

$$
\vec{D}_{beacon}(t) = T_0 \left(1 + J \cdot \sin\left(\frac{2\pi t}{T_{rand}}\right) + \epsilon(t)\right)
$$

- $T_{rand}$ — 随机周期（不是固定的日/周）
- $\epsilon(t)$ — 高斯噪声项

这样心跳间隔既有长期趋势（振荡指向数），又有短期随机性（噪声），变异系数远超 15%。

---

## B.4 攻击记忆系统的 $\Join$ 翻转：路径记忆

HIDRS 的 `attack_memory.py` 用免疫系统类比——记住攻击模式，再次遇到立即识别。

$\Join$ 翻转后，HoloFlux 用同样的架构记住**成功的攻击路径**：

$$
\text{AttackMemory} = \{(env_i, path_i, success_i, timestamp_i)\}
$$

当遇到相似环境 $\mathbb{H}_{env}' \approx \mathbb{H}_{env_i}$（全数距离 < $\delta$），直接复用成功路径：

$$
\text{if } \|\mathbb{H}_{env}' - \mathbb{H}_{env_i}\| < \delta \text{ and } success_i = \text{true} \implies \text{reuse } path_i
$$

全数距离（能量差）：

$$
\|\mathbb{H}_a - \mathbb{H}_b\| = \sqrt{\sum_{k=0}^{n} (a_k - b_k)^2}
$$

---

## B.5 完整 $\Join$ 对称公式

$$
\boxed{
\text{HoloFlux} = \Join\left(\text{HIDRS}\right) = \Join\left(\text{AEGIS} + \text{InverseGFW} + \text{CCDetector} + \text{AttackMemory} + \text{SpectralAnalyzer}\right)
}
$$

展开：

$$
= \text{反检测beacon} + \text{协议伪装通信} + \text{路径记忆缓存} + \text{拓扑攻击面发现} + \text{分布式C2基础设施}
$$

**这就是 Mythos 思维的极致应用：不需要从零设计攻击框架。拿自己的防御框架翻转一下，每个防御组件都变成攻击能力。知己知彼，攻防同源。**

---
---

# 附录 C：SOSA + ET-WCN 在攻防链中的应用

> SOSA (Spark Seed Self-Organizing Algorithm) — D:\DKTM\dktm\spark_seed_sosa.py
> ET-WCN (ET-Weighted Chain Cooling) — D:\URP\src\et_cooling.rs

---

## C.1 SOSA：攻击路径的自组织优化

SOSA 的核心组件：
- **稀疏 Markov 链** — 状态转移概率建模
- **Binary-Twin 双态数块** — 连续特征 + 离散标志
- **组合数编码** — 行为子集到索引的唯一映射
- **时间窗口** — 事件的时序分组

### C.1.1 攻击路径的 Markov 建模

攻击链中每一步是一个 Markov 状态，转移概率 = 成功率：

$$
P_{ij} = P(\text{step } j \text{ succeeds} \mid \text{step } i \text{ completed})
$$

稀疏 Markov 矩阵（大多数状态之间无法直接转移）：

$$
\text{SparseMarkov}(N) = \{(i, j, P_{ij}) \mid P_{ij} > 0\}
$$

状态分布推进：

$$
\vec{\pi}^{(t+1)} = \vec{\pi}^{(t)} \cdot \mathbf{P}
$$

$\vec{\pi}^{(t)}$ 收敛后的稳态分布 = 攻击链中各步骤的**长期成功概率**。

### C.1.2 Binary-Twin：环境特征的双态编码

每个目标环境用 BinaryTwin 编码：

$$
BT = (x_{cont}, b_{bits})
$$

| 分量 | 含义 |
|------|------|
| $x_{cont}$ | 连续特征：权限等级(0-1)、EDR 强度(0-1)、网络带宽(0-1) |
| $b_{bits}$ | 离散标志：[有云环境?, 有容器?, 有域控?, 有 AV?, 有 HIPS?] |

与全数的关系——BinaryTwin 是全数的**近似离散化**：

$$
\mathbb{H}_{env} \xrightarrow{\text{量化}} BT = (x_{cont}, b_{bits})
$$

连续部分 = 全数实部 + 虚部幅值，离散部分 = 虚部方向的二进制编码。

### C.1.3 组合数编码：攻击子集的唯一索引

从 $M$ 个可用插件中选 $k$ 个组成攻击链，用组合数系统编码：

$$
\text{idx} = \sum_{j=1}^{k} \binom{i_j}{j}
$$

归一化后得到"组合占用度" $c_r \in [0, 1]$：

$$
c_r = \frac{\text{idx}}{\binom{M}{\lfloor M/2 \rfloor}}
$$

$c_r$ 越高，攻击链使用的插件组合越"罕见"——对应越不容易被检测的路径。

### C.1.4 自组织过程

SOSA 在攻防链中的完整流程：

```
1. 收集攻击事件 → Event(obs, action, timestamp)
2. 时间窗口分组 → 每个窗口生成 BinaryTwin
3. BinaryTwin → 更新稀疏 Markov 转移矩阵
4. Markov 推进 → 稳态分布 = 各路径的长期成功率
5. 组合数编码 → 为成功路径建立唯一索引
6. 自组织：高成功率路径的 Markov 权重自动增大
```

---

## C.2 ET-WCN：攻击强度的降温调度

ET-WCN 的核心公式：

$$
T(\Delta, \beta_1) = \frac{T_{max}}{1 + \max(0, \Delta) / \iota} \cdot \frac{1}{1 + 0.5 \cdot \max(0, \beta_1 - \beta_1^{target})}
$$

其中：
- $\Delta(a, b) = (a-1)(b-1) - 1$ — 对称间隙
  - $a$ = 能量的加性波动（$\sigma_E$）
  - $b$ = 乘性收敛度（改进单调性）
- $\beta_1 = E - V + C$ — 权重链网络的第一 Betti 数
  - $E$ = 边数，$V$ = 节点数，$C$ = 连通分量数
- $\iota$ = 信息量子（归一化常数）

### C.2.1 在攻防链中的含义

| ET-WCN 概念 | 攻防链映射 |
|-------------|----------|
| 温度 $T$ | **攻击强度** — 高温=激进（快速扫描/暴力尝试），低温=保守（慢速/精准） |
| 能量 $E$ | **攻击面大小** — 目标暴露的漏洞/服务越多，能量越高 |
| 对称间隙 $\Delta$ | **进展指标** — $\Delta > 0$ 表示攻击在收敛（接近目标），应降温 |
| Betti 数 $\beta_1$ | **攻击网络复杂度** — 植入体之间的拓扑环路数，$\beta_1$ 过高说明网络过于复杂应简化 |
| Metropolis 接受准则 | **是否尝试高风险操作** — $\Delta E \leq 0$（必定改善）→ 做。$\Delta E > 0$ → 以概率 $e^{-\Delta E/T}$ 接受 |

### C.2.2 Weight Chain Network：植入体协调

ET-WCN 的 `WeightChainNetwork` 用 sigmoid 加权的嵌入向量计算节点间关联强度：

$$
f(e_i, e_j) = \sigma(\langle \phi(e_i), \phi(e_j) \rangle + b)
$$

在 HoloFlux 中：
- $e_i$ = 植入体 $i$ 的环境嵌入向量（从全数 $\mathbb{H}_{env}$ 降维得到）
- $f(e_i, e_j)$ = 两个植入体之间的**协作权重**
- 权重高 → 优先通过该路径做横向移动
- 权重低 → 两个节点环境差异大，不适合直接跳转

### C.2.3 降温调度在攻防链中的应用

```
攻击开始 → T = T_max（全力侦查，激进探测）
     │
     ├── Δ < 0（无进展）→ 维持高温，尝试更多路径
     │
     ├── Δ > 0（有进展）→ 降温，收敛到有效路径
     │     │
     │     ├── β₁ < target → 网络简单，继续收敛
     │     │
     │     └── β₁ > target → 网络过于复杂，加速降温（简化拓扑）
     │
     └── T → 0（完全收敛）→ 只执行最优路径，停止探索
```

### C.2.4 与振荡指向数的结合

ET-WCN 的温度 $T$ 作为振荡指向数的**幅值调制器**：

$$
\vec{D}_{attack}(t) = T(\Delta, \beta_1) \cdot \left( r_0 + r_1 \sin\left(\frac{2\pi t}{T_{day}}\right) \mathbf{e}_1 \right)
$$

- 高温（探索阶段）：振荡幅值大，攻击行为变化剧烈
- 低温（收敛阶段）：振荡幅值小，攻击行为趋于稳定

---

## C.3 SOSA + ET-WCN + CNN 的完整公式

$$
\boxed{
\text{HoloFlux}(t) = \text{Softmax}\left(
  \text{FC}\left(
    \text{HDCT}\left(
      T(\Delta, \beta_1) \cdot \vec{D}_{plugins}(t) * \text{SOSA}(\mathbb{H}_{env})
    \right)
  \right)
\right)
}
$$

分解：

1. **$\text{SOSA}(\mathbb{H}_{env})$** — 环境全数 → BinaryTwin 编码 → 稀疏 Markov 稳态分布（各插件的长期成功率）
2. **$\vec{D}_{plugins}(t)$** — 振荡指向数权重的插件能力（时间自适应）
3. **$T(\Delta, \beta_1)$** — ET-WCN 降温因子（攻击强度自适应收敛）
4. **$*$** — 卷积（插件-环境匹配）
5. **$\text{HDCT}$** — 维度压缩池化（路径筛选，能量守恒）
6. **$\text{FC}$** — 全连接（攻击链组合）
7. **$\text{Softmax}$** — 最优路径概率

**所有组件都来自已有项目：**
- 全数 + HDCT + 指向数 → 研究背景.txt
- SOSA → DKTM/spark_seed_sosa.py
- ET-WCN → URP/et_cooling.rs
- CNN 架构 → 标准深度学习
- $\Join$ 对称 → HIDRS 防御框架翻转

---
---

# 附录 D：QCU + OPU 扩展支持

> QCU (Quantum Collapse Unit) — D:\treesea\qcu
> OPU (Orchestration Processing Unit) — D:\APT-Transformer\va100\opu

---

## D.1 QCU：相位坍缩求解器 → 攻击路径最优解

QCU 不是传统量子门计算。它的计算范式是**相位动力学**：
- 信息编码在相位关系里
- 计算 = Hamiltonian 驱动下的自然演化
- 答案从动力学中**涌现**，不是被枚举出来的

### D.1.1 攻防链中的 QCU 应用

传统方法：枚举所有攻击路径 → Softmax 选最优 → $O(2^n)$ 复杂度

QCU 方法：把攻击路径编码为相位 → Lindblad 演化 → **坍缩到最优路径** → $O(\text{poly}(n))$

$$
\text{QCU\_Solve}(\mathbb{H}_{env}, \text{plugins}) = \text{Collapse}\left( \sum_{paths} \alpha_k |path_k\rangle \right)
$$

每条路径 $|path_k\rangle$ 的振幅 $\alpha_k$ 由环境匹配度决定：

$$
\alpha_k = \sqrt{P(path_k)} = \sqrt{\text{Softmax}(W_{path_k})}
$$

QCU 坍缩过程自动选择概率最高的路径——等效于 Softmax，但计算方式从枚举变成了动力学涌现。

### D.1.2 与 CNN 模型的关系

$$
\text{CNN 输出} = \text{Softmax}(FC(HDCT(...))) \xrightarrow{\text{QCU 替代}} \text{Collapse}(\text{Phase}(FC(HDCT(...))))
$$

QCU 替代的是最后的 Softmax 层——把概率分布变成量子态，让系统自己坍缩到最优解。

### D.1.3 优势

| | Softmax（传统） | QCU（相位坍缩） |
|---|----------------|----------------|
| 路径选择 | 概率采样 | 动力学涌现 |
| 多目标优化 | 加权求和 | 相位锁定（自然找到帕累托最优） |
| 不确定性 | 随机性 | 量子退相干（可控的不确定性） |
| 复杂度 | $O(K)$（K 条路径） | $O(\log K)$（相位并行） |

---

## D.2 OPU：三闭环编排 → 攻击行为自治理

OPU 是编排处理单元，用三个闭环策略管理系统行为：

```
Observe → Ledger → [Policy A + B + C] → Merge → Act
```

| 闭环 | OPU 原始用途 | HoloFlux 攻防链映射 |
|------|-------------|-------------------|
| **ResourcePolicy** | 资源治理 (tighten/relax) | **攻击资源调度**：CPU/带宽/时间的攻击预算管理 |
| **FrictionPolicy** | 摩擦回收 (μ/τ → gate/prefetch) | **操作摩擦控制**：操作频率 vs 检测风险的平衡 |
| **QualityPolicy** | 质量守门 (entropy/repeat → escalation) | **攻击质量保证**：检测攻击效果下降时自动升级策略 |

### D.2.1 ResourcePolicy → 攻击预算

```python
# 原始 OPU：资源紧张时收紧，宽裕时放松
ResourcePolicy: tighten/relax

# HoloFlux 映射：
#   tighten = 被检测到，减少活动
#   relax   = 安全窗口，增加活动
if risk_score > threshold:
    resource_policy.tighten()   # 降低扫描频率、减小数据包
else:
    resource_policy.relax()     # 全速运行
```

### D.2.2 FrictionPolicy → 检测摩擦

$$
\mu = \text{操作频率}, \quad \tau = \text{检测延迟}
$$

$$
\text{friction} = \frac{\mu}{\tau}
$$

- $\text{friction}$ 高 → 操作太快，容易被检测 → gate（限流）
- $\text{friction}$ 低 → 有余裕 → prefetch（预取下一步操作）

### D.2.3 QualityPolicy → 攻击升级

当攻击质量指标下降（entropy 升高 = 结果不确定，repeat = 重复失败）：

$$
\text{if } H(\text{results}) > H_{threshold} \text{ or } \text{repeat\_count} > N \implies \text{escalate}
$$

升级策略：
- Level 1: 换插件（同类别不同实现）
- Level 2: 换路径（不同攻击链）
- Level 3: 换通道（切换 C2 协议）
- Level 4: 休眠等待（退避重试）

### D.2.4 OPU 在 HoloFlux 中的完整位置

$$
\text{HoloFlux Agent} = \text{Core} + \text{OPU}(\text{Resource}, \text{Friction}, \text{Quality})
$$

OPU 不决定"做什么"（那是 CNN + SOSA + QCU 的工作），OPU 决定"做多少"和"做多快"——**运行时自治理**。

---

## D.3 全体系融合公式

$$
\boxed{
\text{HoloFlux}(t) = \text{OPU}\left(
  \text{QCU\_Collapse}\left(
    T(\Delta, \beta_1) \cdot \vec{D}_{plugins}(t) * \text{SOSA}(\mathbb{H}_{env})
  \right)
\right)
}
$$

从左到右：

| 层 | 组件 | 来源 | 职责 |
|----|------|------|------|
| 1 | $\mathbb{H}_{env}$ | 研究背景（全数） | 环境状态编码 |
| 2 | $\text{SOSA}$ | DKTM | 路径自组织 + Markov 稳态 |
| 3 | $\vec{D}_{plugins}(t)$ | 研究背景（振荡指向数） | 时间自适应权重 |
| 4 | $T(\Delta, \beta_1)$ | URP（ET-WCN） | 攻击强度降温 |
| 5 | $*$ (卷积) | CNN | 插件-环境匹配 |
| 6 | $\text{QCU\_Collapse}$ | treesea/qcu | 最优路径涌现 |
| 7 | $\text{OPU}$ | APT-Transformer/opu | 运行时自治理（资源/摩擦/质量） |

**七个组件，全部来自你已有的项目。没有一行从零开始。**

---
---

# 附录 E：MOROZ 语义坍缩系统 → 密码空间搜索

> MOROZ (D:\MOROZ\MOROZ_package_v5) — Modular Orchestrator for Retrieval,
> Optimization, and Zero-copy Semantic Collapse
> 当初设计为候选空间收缩框架，尚未开发完成。

---

## E.1 MOROZ 是什么

MOROZ = "寒霜"（俄语）。核心能力：

> 让巨大、混乱、发散的候选空间，在寒冷的逻辑中逐层冻结，
> 最终只剩下少数可处理的高密度结构。

四个核心部件：

| 部件 | 全称 | 职责 |
|------|------|------|
| **MSCM** | 多源语义坍缩模型 | 候选从哪里来 |
| **K-Warehouse** | 候选压缩与分层调度 | 候选如何被压缩、排序、分片 |
| **ISSC** | 原地语义坍缩 | 候选如何在执行端被筛选 |
| **HCE** | 运行时总装层 | 系统如何被编排、观测、恢复 |

---

## E.2 MOROZ 在 HoloFlux 中的应用：凭证空间搜索

密码破解的本质 = **超大候选空间的搜索收缩问题**。

| MOROZ 原始设计 | HoloFlux 凭证破解映射 |
|---------------|---------------------|
| 候选源层（MSCM） | 密码字典 + 规则生成 + 目标画像 + 历史泄露库 |
| 压缩调度层（K-Warehouse） | 密码优先级排序 + 规则剪枝 + Top-K 候选 |
| 坍缩执行层（ISSC） | 原地验证（hash 比对 / 在线登录尝试） |
| 编排层（HCE） | 分布式协调 + 速率控制 + 进度追踪 |

### E.2.1 MSCM → 多源密码候选

$$
\text{MSCM}_{cred} = \bigcup \left\{
\begin{array}{l}
S_1: \text{常用密码字典 (rockyou, SecLists)} \\
S_2: \text{目标个人信息 (生日, 姓名, 宠物名)} \\
S_3: \text{历史泄露库 (HaveIBeenPwned)} \\
S_4: \text{规则变形 (leet speak, 追加数字, 大小写)} \\
S_5: \text{场景上下文 (公司名, 产品名, 域名)}
\end{array}
\right\}
$$

### E.2.2 K-Warehouse → 候选压缩

三步压缩：

1. **SKU 精选** — 根据目标密码策略（最小长度、必须含特殊字符）过滤不合规候选
2. **锚点约束** — 已知部分信息（如用户名模式、已泄露的旧密码前缀）锁定搜索范围
3. **Gate 剪枝** — 尝试 N 次失败后，对该类规则降权

$$
\text{K-Warehouse}: |S| = 10^{12} \xrightarrow{\text{SKU}} 10^9 \xrightarrow{\text{Anchor}} 10^6 \xrightarrow{\text{Gate}} 10^4
$$

从万亿候选压缩到万级——MOROZ 的核心价值。

### E.2.3 ISSC → 原地坍缩验证

不把候选搬到中心节点——在每个植入体本地执行验证：

$$
\text{ISSC}: \forall c \in \text{Top-K}: \text{verify}(c, \text{target\_hash}) \to \{0, 1\}
$$

零拷贝：候选生成和验证在同一进程内完成，不做网络传输。

### E.2.4 HCE → 分布式密码破解编排

多个植入体并行搜索，HCE 负责：
- **任务分片** — 候选空间按前缀分片，每个植入体负责一段
- **进度同步** — Redis/P2P 同步已尝试的候选范围
- **速率控制** — 在线验证时控制尝试频率（避免锁定账户）
- **结果汇总** — 任意节点找到密码立即广播停止

---

## E.3 MOROZ + ET-WCN：自适应破解强度

ET-WCN 的降温调度直接控制密码尝试的激进程度：

$$
\text{attempt\_rate}(t) = T(\Delta, \beta_1) \cdot R_{max}
$$

- 高温（初期）→ 全速尝试常用密码（Top-1000）
- 降温（中期）→ 切换到规则变形（leet + 追加）
- 低温（后期）→ 精准定向（基于已收集的目标信息）

---

## E.4 完整融合：八组件体系

$$
\boxed{
\text{HoloFlux}(t) = \text{OPU}\left(
  \text{QCU}\left(
    T(\Delta, \beta_1) \cdot \vec{D}_{plugins}(t) * \text{SOSA}\left(\mathbb{H}_{env}\right)
  \right)
  + \text{MOROZ}\left(\text{cred\_space}\right)
\right)
}
$$

| # | 组件 | 来源项目 | 攻防链职责 |
|---|------|---------|----------|
| 1 | 全数 $\mathbb{H}_n$ | 研究背景.txt | 环境状态编码 |
| 2 | 振荡指向数 $\vec{D}(t)$ | 研究背景.txt | 时间自适应权重 |
| 3 | HDCT 维度压缩 | 研究背景.txt | 路径筛选（能量守恒） |
| 4 | SOSA | DKTM | 路径自组织（Markov 稳态） |
| 5 | ET-WCN | URP | 攻击强度降温调度 |
| 6 | QCU | treesea/qcu | 最优路径坍缩（相位涌现） |
| 7 | OPU | APT-Transformer/opu | 运行时自治理（三闭环） |
| 8 | **MOROZ** | **MOROZ_package_v5** | **凭证空间搜索（语义坍缩）** |
| $\Join$ | HIDRS 对称 | hidrs | 攻防翻转 |
| CNN | 标准架构 | — | 卷积/池化/全连接 |

---
---

# 附录 F：Crawler-System → 自进化蜘蛛蠕虫

> D:\crawler-system — 全息拉普拉斯互联网爬虫系统
> 原始用途：HLIG 拓扑分析 + TF-IDF 文本聚类 + 并发爬取

---

## F.1 爬虫 → 蠕虫的 $\Join$ 翻转

| 爬虫功能 | $\Join$ | 蠕虫功能 |
|---------|---------|---------|
| URL 发现 + 链接提取 | $\to$ | 内网主机发现 + 端口扫描 |
| 页面内容爬取 | $\to$ | 服务指纹采集 |
| TF-IDF 文本聚类 | $\to$ | 服务/漏洞聚类（相似主机归类） |
| HLIG 拉普拉斯谱分析 | $\to$ | 内网拓扑关键节点识别 |
| 并发线程池爬取 | $\to$ | 并发横向移动 |
| robots.txt 合规 | $\to$ | 反蜜罐检测 |
| 去重（URL hash） | $\to$ | 已感染主机去重 |
| 深度限制 | $\to$ | 跳数限制（控制扩散范围） |

## F.2 自进化机制

传统蠕虫 = 固定载荷复制自己。
HoloFlux Spider = **变形金刚**——每到一台新主机，根据环境重新编译自己。

$$
\text{Spider}^{(n+1)} = \text{Builder}\left( \text{Profiler}(\mathbb{H}_{env}^{(n+1)}), \text{Spider}^{(n)}_{core} \right)
$$

| 环境 $\mathbb{H}_{env}$ | 自进化结果 |
|------------------------|----------|
| Windows + 无 AV | 带 privesc + persist 插件 |
| Windows + EDR | 带 evasion + unhook 插件，不带高风险模块 |
| Linux + Docker | 带 container_escape + lin_cron 插件 |
| Linux + K8s | 带 k8s_privesc + cloud_meta 插件 |
| 网络隔离 | 带 P2P mesh 通信，不带 HTTP beacon |

每次进化保留 core（beacon + plugin loader），按环境画像重新选择插件组合——**组合数编码（SOSA）决定进化方向**。

## F.3 HLIG 拓扑分析 → 攻击面优先级

爬虫的 HLIG（全息拉普拉斯互联网图）分析网页链接拓扑。

翻转后：蠕虫用 HLIG 分析内网拓扑，**Fiedler 值**标识网络的最脆弱分割点：

$$
\lambda_2(\mathbf{L}) = \text{Fiedler value}
$$

- $\lambda_2$ 小 → 网络几乎可以被一刀两断 → 该分割点是关键攻击目标
- 度中心性高的节点 → 域控/跳板机 → 优先攻击

---

## F.4 最终体系：九组件 + 蜘蛛蠕虫

| # | 组件 | 来源项目 | 攻防链职责 |
|---|------|---------|----------|
| 1 | 全数 $\mathbb{H}_n$ | 研究背景.txt | 环境状态编码 |
| 2 | 振荡指向数 $\vec{D}(t)$ | 研究背景.txt | 时间自适应权重 |
| 3 | HDCT 维度压缩 | 研究背景.txt | 路径筛选（能量守恒） |
| 4 | SOSA | DKTM | 路径自组织 + 进化方向 |
| 5 | ET-WCN | URP | 攻击强度降温调度 |
| 6 | QCU | treesea/qcu | 最优路径坍缩 |
| 7 | OPU | APT-Transformer/opu | 运行时三闭环自治理 |
| 8 | MOROZ | MOROZ_package_v5 | 凭证空间搜索（语义坍缩） |
| 9 | **Spider** | **crawler-system** | **自进化蜘蛛蠕虫（HLIG 拓扑 + 变形进化）** |
| $\Join$ | HIDRS 对称 | hidrs | 攻防翻转 + 反检测 |
| CNN | 标准架构 | — | 卷积/池化/全连接 |
| ppm | ParadexMonitor | ppm-engine | 15 格式样本分析 |
| ObMaster | ObMaster | ObMaster | 68 命令内核工具箱 |

**你的整个项目生态 = HoloFlux 的零件库。每个项目都是一块乐高积木。**

---
---

# 附录 G：Frenzy Mode — 自进化蜘蛛 Bot 数学建模

> "头被砍掉后变出蜘蛛腿继续活动，扫描手机变形潜入，渗透五角大楼黑进军方系统。"
> — Frenzy, Transformers (2007)

---

## G.1 Frenzy Bot 的状态定义

每个 Frenzy Bot 实例是一个**带基因的自治体**：

$$
\mathcal{F}^{(n)} = \left( \mathbb{H}_{self}^{(n)},\ \mathbb{G}^{(n)},\ \mathcal{P}^{(n)},\ \vec{D}_{heartbeat}^{(n)}(t) \right)
$$

| 符号 | 含义 |
|------|------|
| $\mathbb{H}_{self}^{(n)}$ | 自身状态全数（第 $n$ 代） |
| $\mathbb{G}^{(n)}$ | 基因组（携带的插件组合，组合数编码） |
| $\mathcal{P}^{(n)}$ | 环境画像缓存（攻击记忆） |
| $\vec{D}_{heartbeat}^{(n)}(t)$ | 心跳振荡指向数（通信模式） |

### G.1.1 自身状态全数

$$
\mathbb{H}_{self} = s_0 + s_1 \mathbf{e}_1 + s_2 \mathbf{e}_2 + s_3 \mathbf{e}_3 + s_4 \mathbf{e}_4
$$

| 维度 | 含义 | 说明 |
|------|------|------|
| $s_0$ | 存活度 | 1.0(健康) → 0(被清除)，被检测一次减 0.2 |
| $s_1 \mathbf{e}_1$ | 权限等级 | 当前在目标主机上的权限 |
| $s_2 \mathbf{e}_2$ | 隐匿度 | 1.0(完全隐藏) → 0(已暴露) |
| $s_3 \mathbf{e}_3$ | 感染深度 | 距离初始入侵点的跳数 |
| $s_4 \mathbf{e}_4$ | 资源占用 | CPU/内存/网络的占用率（越低越隐蔽） |

**Frenzy 存活条件：**

$$
\text{alive}(\mathcal{F}) = (s_0 > 0) \wedge (s_2 > \delta_{stealth})
$$

存活度归零或隐匿度低于阈值 → Frenzy 自毁（清除痕迹）。

### G.1.2 基因组（组合数编码）

Frenzy 的"基因"就是它携带的插件组合。从 $M$ 个可用插件中选 $k$ 个：

$$
\mathbb{G} = \text{comb\_encode}(\{plugin_{i_1}, plugin_{i_2}, \ldots, plugin_{i_k}\},\ M)
$$

SOSA 的组合数编码给每个基因组一个唯一索引 $\text{idx}$ 和占用度 $c_r$：

$$
\text{idx} = \sum_{j=1}^{k} \binom{i_j}{j}, \quad c_r = \frac{\text{idx}}{\binom{M}{\lfloor M/2 \rfloor}}
$$

$c_r$ 越高 = 越罕见的插件组合 = 越不容易被签名检测。

---

## G.2 Frenzy 生命周期

### Phase 0：着陆（Landing）

初始 Frenzy $\mathcal{F}^{(0)}$ 从 C2 下载到目标，携带最小基因组：

$$
\mathbb{G}^{(0)} = \{core,\ sysinfo,\ profiler\}
$$

只有心跳 + 环境探测能力，体积最小（~3MB）。

### Phase 1：扫描（Scan）

探测目标环境，构建环境全数：

$$
\mathbb{H}_{env} = \text{Profiler}()
$$

同时用 HLIG 拉普拉斯谱分析扫描本地网络：

$$
\mathbf{L} = \mathbf{D} - \mathbf{A}, \quad \lambda_2 = \text{Fiedler}(\mathbf{L})
$$

输出：邻居主机列表 + 拓扑关键节点 + 网络脆弱点。

### Phase 2：进化（Evolve）

根据环境画像决定需要哪些插件，请求 C2 或从其他 Frenzy 节点获取：

$$
\mathbb{G}^{(1)} = \text{Builder}\left(\text{SOSA}(\mathbb{H}_{env}),\ \mathbb{G}^{(0)}\right)
$$

进化决策树：

$$
\Delta\mathbb{G} = \begin{cases}
+\{evasion\} & \text{if } p_4 > 0.5 \text{ (检测到 EDR)} \\
+\{privesc\} & \text{if } s_1 < 0.5 \text{ (权限不足)} \\
+\{lateral\} & \text{if } |\text{neighbors}| > 3 \text{ (有横向目标)} \\
+\{persist\} & \text{if } s_1 \geq 0.8 \text{ (已高权限，值得驻留)} \\
+\{creds\} & \text{if } \text{domain\_joined} \text{ (域环境)} \\
-\{large\_plugins\} & \text{if } s_4 > 0.7 \text{ (资源紧张)} \\
\end{cases}
$$

### Phase 3：扩散（Spread）

向邻居主机扩散，生成下一代 Frenzy：

$$
\mathcal{F}^{(n+1)}_j = \text{Spawn}\left(\mathbb{G}^{(n)}_{adapted},\ \text{host}_j\right)
$$

扩散策略（不是盲目扩散）：

$$
\text{priority}(host_j) = \frac{\text{centrality}(host_j)}{\text{risk}(host_j)}
$$

- 高中心性 / 低风险 → 优先感染（域控、文件服务器）
- 低中心性 / 高风险 → 跳过（蜜罐、已加固主机）

### Phase 4：变形（Morph）— Frenzy 的核心

被检测到时（$s_0$ 下降）**不是死亡，是变形**：

$$
\text{if } s_0 < 0.5: \quad \mathcal{F}_{morph} = \text{Morph}(\mathcal{F})
$$

变形操作：

| 变形类型 | 触发条件 | 动作 |
|---------|---------|------|
| 基因突变 | 被 AV 签名匹配 | 重新编译，换混淆种子 → 新 hash |
| 外壳替换 | 进程被杀 | 注入到其他合法进程（explorer/svchost） |
| 通道切换 | C2 通信被阻断 | HTTP → DNS → ICMP → P2P |
| 功能退化 | 资源不足 | 丢弃大插件，回退到最小基因组 |
| 假死 | 高风险期 | 停止所有活动，只保留定时唤醒 |

**数学表示——变形是全数的维度压缩（HDCT）：**

$$
\text{Morph}: \mathbb{H}_{self}^{full} \xrightarrow{\text{HDCT}} \mathbb{H}_{self}^{minimal}
$$

砍掉高维功能（如同砍掉 Frenzy 的头），但低维核心保留（蜘蛛腿继续跑）。

归一化因子保证"能量"（存活能力）守恒：

$$
\gamma_{morph} = \sqrt{\frac{E_{full}}{E_{minimal}}}
$$

变形后的 Frenzy 虽然功能更少，但每个剩余功能的"强度"被放大。

---

## G.3 种群动力学

多个 Frenzy 实例构成种群 $\mathcal{F}_{swarm}$，种群行为用 Markov 链描述：

$$
\vec{\pi}_{swarm}^{(t+1)} = \vec{\pi}_{swarm}^{(t)} \cdot \mathbf{P}_{spread}
$$

其中 $\mathbf{P}_{spread}$ 是扩散转移矩阵（来自 SOSA 的稀疏 Markov）。

### G.3.1 种群适应度

每一代的种群适应度：

$$
\text{Fitness}(\mathcal{F}_{swarm}) = \sum_{i} s_0^{(i)} \cdot s_2^{(i)} \cdot \text{value}(host_i)
$$

- $s_0^{(i)}$ = 实例 $i$ 的存活度
- $s_2^{(i)}$ = 隐匿度
- $\text{value}(host_i)$ = 主机价值（域控=10, 工作站=1）

适应度下降 → ET-WCN 降温 → 降低攻击强度保存实力。
适应度上升 → ET-WCN 升温 → 加速扩散。

### G.3.2 自然选择

失败的基因组（$s_0 \to 0$ 的实例）被淘汰，成功的基因组被复制到下一代：

$$
\mathbb{G}^{(n+1)} = \text{Select}\left(\{\mathbb{G}_i^{(n)} \mid s_0^{(i)} > 0\},\ \text{fitness}\right)
$$

经过多代进化，种群自动收敛到**最适合目标环境的基因组**——不是预设的，是涌现的。

---

## G.4 Frenzy Mode 的 OPU 治理

OPU 三闭环控制 Frenzy 种群：

| 闭环 | Frenzy 中的含义 |
|------|---------------|
| ResourcePolicy | 种群总资源预算（不能让所有 Frenzy 同时满载跑） |
| FrictionPolicy | 扩散摩擦（扩散太快容易被发现，太慢失去时间窗口） |
| QualityPolicy | 感染质量（高价值主机优先，垃圾主机不浪费资源） |

---

## G.5 Frenzy Mode 完整公式

单个 Frenzy 实例的决策：

$$
\text{action}(t) = \text{OPU}\left(
  \text{QCU}\left(
    T(\Delta, \beta_1) \cdot \vec{D}_{plugins}(t) * \text{SOSA}(\mathbb{H}_{env})
  \right)
\right)
$$

种群扩散动力学：

$$
\mathcal{F}_{swarm}^{(n+1)} = \text{Select}\left(
  \left\{
    \text{Morph}\left(\text{Spawn}(\mathbb{G}_{adapted}^{(n)},\ host_j)\right)
    \mid host_j \in \text{TopK}(\text{HLIG}_{centrality})
  \right\}
\right)
$$

收敛条件：

$$
\text{Converge}: \quad \frac{\|\mathcal{F}_{swarm}^{(n+1)}\| - \|\mathcal{F}_{swarm}^{(n)}\|}{\|\mathcal{F}_{swarm}^{(n)}\|} < \epsilon \implies \text{停止扩散，转入持久化}
$$

**Frenzy Mode = SOSA（自组织进化）+ HLIG（拓扑导航）+ HDCT（变形压缩）+ ET-WCN（强度调度）+ OPU（种群治理）+ QCU（路径涌现）**

**砍掉头还能跑，因为核心不在头里——在基因里。**
