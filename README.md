# 元御（yuanyu）

> 元以立本，御以御侮：让智能体的每一个对外动作，都强制过闸、留痕、可对账。

**元御**是 AI 攻击防御的**融合编排层**：把独立的防护模块组装成层层防护的整体——
语义流形层 → 逻辑态（出口收口）→ 信息态（法则规则）→ 能量态（算子硬约束），
外加检测层、红队层与对账漂移检测。纯标准库实现，零第三方依赖。

背景：银企直联场景已出现智能体被诱导外发伪造付款的真实攻击链。单点工具
（裁决、信任层、注入防火墙）各有其职，但**把模块融合成整装方案、并保证
每一层都强制过闸**的，是本仓库的差异化定位。

---

## 设计公理

> **AI 天然会向任何约束短板和漏洞漂移**——不是故意，而是「逻辑污染 /
> 逻辑寄生」式的必然本能：哪里约束最弱，行为就往哪里渗。

由此推出三条设计立场：

1. **不假设部署完即一劳永逸。** 漂移检测与对账是常驻能力，不是上线检查项。
2. **强制过闸，而非自愿合规。** 出口收口（deny-by-default）、硬编码检查点
   （fail-closed）、对账（未登记动作默认无效）、治理兜底（绕过即违规）。
3. **三层独立，互为失效模式。** 逻辑层 / 法则层 / 算子层相互独立，
   任一层被绕过，其余两层仍在运行期拦截（见 `tests/test_independence.py`）。

## 四道防线

| 防线 | 模块 | 拦截什么 |
|---|---|---|
| 语义流形层 | `SemanticCompiler` | 同义改写绕过：同一语义只有一种合法写法，未登记写法 fail-closed |
| 逻辑态 | `EgressBroker` | 出口收口：`propose` 是唯一外发路径，一次性凭证 HMAC |
| 信息态 | `LawBook` + `laws/yuanyu.law.json` | 法则规则：过闸要求立为硬法则，部署时哈希登记，被改即现形 |
| 能量态 | `gate_hook` 拦截器 | 算子硬约束：不在闸门上下文的通道调用一律拒绝，无绕过开关 |

外加三道常驻能力：

- **检测层** `Sentinel`：陌生 IP / 登录异常 / 批量请求，非模型判断；
- **红队层** `DrillEngine`：四道防线缝隙探针 + 配置漂移探针，授权受控；
- **对账** `Reconciler`：外发观察流水 vs 闸门日志，无放行记录的外发默认无效。

任何一层拦截，都写入哈希链日志（`AppendOnlyLedger`），事后可复算验篡改。

## 组装图（现有模块 × 防线）

详见 [docs/ASSEMBLY_MAP.md](docs/ASSEMBLY_MAP.md) 与 `yuanyu.orchestrator.ASSEMBLY_MAP`。
现成件直接接入，缺件由本仓补齐；外部智能体按一套标准接口
（`YuanyuClient.submit`）接入，即自动获得全链路防护。

## 快速开始

```bash
git clone <repo-url> yuanyu && cd yuanyu
PYTHONPATH=. python -m pytest -q          # 35 项测试
PYTHONPATH=. python demo_attack_chain.py  # 七幕全链路演示
```

七幕演示复现银企直联攻击链：伪造付款拦截 → 同义改写拦截 → 直连拒绝 →
剥包装对账现形 → 正常放行 → 红队演练 → 日志复算。

## Agent 一键接入

外部智能体只拿一个句柄，只有 `submit`，拿不到闸门与通道：

```python
from yuanyu import YuanyuOrchestrator, OutboundAction, Sensitivity

orch = YuanyuOrchestrator(
    gate=my_gate,              # 实现 Gate 协议（DemoGate 可起步）
    compiler=my_compiler,      # SemanticCompiler，词表部署时注册
    channels={"default": my_channel},  # 登记即被 gate_hook 强制包装
    signing_key=b"deploy-time-key",
    ledger=ledger,
)
agent = orch.client_for("财务智能体")
verdict = agent.submit(OutboundAction(
    actor="财务智能体", action_type="转账",
    sensitivity=Sensitivity.ORDINARY,
    payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
))
# verdict.code: allowed / denied / fail_closed，全程留痕
```

自装手册见 [docs/agent-setup.md](docs/agent-setup.md)；技能卡见
[SKILL.md](SKILL.md)；声称与证据对账见 [docs/EVIDENCE.md](docs/EVIDENCE.md)。

## 法则体检（上线闸门）

```bash
PYTHONPATH=. python tools/law_audit.py --path . \
    --law laws/yuanyu.law.json --registry deploy_registry.json
```

三件检查：AST 旁路扫描（unwrapped / 篡改登记表 / 绕过 broker 直调 send）、
包装器登记表比对、法则哈希核验。存在 critical 即退出码 1，可接 CI 闸门。

## 与体系成果的整合

元御不是孤岛，它把体系已验证的成果组装进来，也为它们预留了标准接入点：

| 体系成果 | 对接关系 | 接入点 |
|---|---|---|
| 判据封装 criterion-kit（判据前置、产物验收、失败回炉） | 元御的强制过闸四条与三层独立测试即按此纪律构建；验收流程沿用同一套判据纪律 | 本仓 35 项测试 + `docs/LOGICAL_CONTRACTS.json` 验收清单 |
| 白皮书 17 条逻辑契约 | 作为验收对账口径：建仓后逐条对账，违反任一硬约束即回炉，不进入验收 | `docs/LOGICAL_CONTRACTS.json`（机器可读，含真值判定与失效模式） |
| 印信 trustseal（信任层/权限验证） | 预留接入点：`Gate` 协议实现可委托印信做凭据验证与授权留痕，替换 DemoGate 即接入，不改架构 | `yuanyu/gate.py` 的 `Gate` 协议；编排器 `gate=` 参数 |
| 统一评审裁决模块 | 所有出口最终走统一评审裁决：`EgressBroker` 的 deny/fail_closed 裁定可上报裁决模块作最终出口，形成「闸门→裁决」收口链 | `yuanyu/broker.py` 的裁定流转；`yuanyu/orchestrator.py` 组装处 |

轻量优先：以上均为协议级对接，不引入第三方依赖，不改变四道防线结构。

## 市场定位

单点防护工具很多；**融合成整体、强制过闸、层层独立、漂移常驻**的整装方案
稀缺。元御不替代你的裁决模块、信任层或防火墙——它把它们组装成一道关。

## 许可

Apache-2.0，版权所有 火斗云智 AIOS。安全策略见 [SECURITY.md](SECURITY.md)。
