# Agent 自装手册 — 元御（yuanyu）

本手册面向智能体（或其操作者）从零把元御装起来并跑通首次自检。
无 MCP 服务的仓，本手册省略 MCP 节；本仓为纯标准库源码包，走源码安装路径。

## 1. 环境确认

```bash
python3 --version   # 需 Python >= 3.10（仅标准库，无第三方依赖）
```

## 2. 安装（源码路径）

```bash
git clone <repo-url> yuanyu && cd yuanyu
```

无 PyPI 包；如后续发布，`pip install yuanyu` 一行即可替代上两步。

## 3. 验证（quickstart / selftest）

```bash
PYTHONPATH=. python -m pytest -q          # 预期：35 passed
PYTHONPATH=. python demo_attack_chain.py  # 预期：七幕演示全部通过，日志链完整
```

## 4. 首次接入自检

把你的通道交给编排器登记（登记即被 `gate_hook` 强制包装），然后：

```python
from yuanyu import YuanyuOrchestrator, OutboundAction, Sensitivity
from yuanyu.testing import make_orchestrator

orch, channel, journal, ledger, compiler, gate = make_orchestrator()
agent = orch.client_for("自检智能体")
v = agent.submit(OutboundAction(
    actor="自检智能体", action_type="转账",
    sensitivity=Sensitivity.ORDINARY,
    payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
))
assert v.code.value == "allowed", v.reason
print("自检通过：", v.reason)
```

预期输出 `自检通过：普通动作且无判据命中，自动放行`。

## 5. 生产替换清单

| 演示件 | 生产替换 |
|---|---|
| `DemoGate` | 实现 `Gate` 协议，接你的裁决模块 |
| `make_vocabulary()` 词表 | 部署时注册真实业务词表（同一语义只登记一种合法写法） |
| `RecordingChannel` | 真实银行/邮件/发布通道 |
| `signing_key` | 部署时注入的密钥，不入配置文件 |
| `deploy_registry.json` | 部署时生成法则哈希登记，交体检器核验 |

## 6. 上线闸门（法则体检）

```bash
PYTHONPATH=. python tools/law_audit.py --path <你的业务代码目录> \
    --law laws/yuanyu.law.json --registry deploy_registry.json
```

存在 critical（退出码 1）即禁止上线；建议接入 CI。

## 7. 常见问题

- **`GateBypassError: 不在闸门执行上下文内`**：你在闸门外直调了通道。
  改走 `client.submit`；这是防线在工作，不是故障。
- **`SemanticCompileError: 未登记`**：动作类型不在词表。fail-closed 是设计行为；
  确属合法动作则在词表登记该写法（同一语义只一种写法）并更新部署快照。
- **体检报「法则文件与部署哈希不符」**：法则文件被改过。核对变更是否经审批，
  重新生成部署登记；未经审批的改动按安全事件处理。
- **红队演练报 `DrillUnauthorizedError`**：演练需要 `DrillAuthorization` 且
  授权哈希与部署登记一致；这是防「未授权演练」的闸门，不要绕过。
