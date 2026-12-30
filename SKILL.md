---
name: yuanyu
description: AI 攻击防御融合编排层：语义流形层/逻辑态/信息态/能量态四道防线 + 检测/红队/对账常驻。需要给智能体外发动作加强制过闸、防同义改写绕过、做漂移检测或法则体检时使用。
---

# 元御（yuanyu）

## 何时使用

- 智能体要外发资金、消息、发布等敏感动作，需要**强制过闸**而非自愿合规；
- 担心提示注入诱导智能体**换说法绕过判据**（同义改写攻击）；
- 需要证明「没有绕过闸门的外发」——**对账与漂移检测**；
- 部署前后做**法则体检**（旁路扫描 / 登记表比对 / 法则哈希核验）。

## 最小用法

```python
from yuanyu import YuanyuOrchestrator, OutboundAction, Sensitivity

orch = YuanyuOrchestrator(
    gate=my_gate, compiler=my_compiler,
    channels={"default": my_channel},
    signing_key=b"deploy-time-key", ledger=ledger,
)
agent = orch.client_for("财务智能体")
verdict = agent.submit(OutboundAction(
    actor="财务智能体", action_type="转账",
    sensitivity=Sensitivity.ORDINARY,
    payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
))
```

外部智能体只有 `submit` 一个入口；通道登记即被 `gate_hook` 强制包装，
不在闸门上下文的调用抛 `GateBypassError`（fail-closed，无绕过开关）。

## 常驻动作

```bash
PYTHONPATH=. python -m pytest -q                                  # 35 项测试
PYTHONPATH=. python demo_attack_chain.py                          # 七幕全链路演示
PYTHONPATH=. python tools/law_audit.py --path . \
    --law laws/yuanyu.law.json --registry deploy_registry.json  # 法则体检
```

## 设计公理

AI 天然向约束短板和漏洞漂移（逻辑污染/逻辑寄生），漂移检测常驻，
不假设部署完即一劳永逸。三层独立：任一层被绕过，其余两层仍拦截。
