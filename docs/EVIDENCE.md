# 证据对账（EVIDENCE）

> 声称即对账：每一条产品声称，对应可复现的命令与预期结果。
> 无可跑命令的声称如实标注「证据待补」，不编造数值。

## 声称即对账表

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
|---|---|---|---|
| 35 项测试全绿 | 自动化测试 | `PYTHONPATH=. python -m pytest -q` | `35 passed` |
| 七幕全链路演示：伪造付款拦截/同义改写拦截/直连拒绝/剥包装对账现形/正常放行/红队演练/日志复算 | 端到端演示 | `PYTHONPATH=. python demo_attack_chain.py` | 七幕各自打印裁决与 ✓，末尾「链完整」 |
| 同义改写绕过被语义流形层拦截 | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_semantics.py -q` | 全部 passed（含「资金划拨」未登记写法 fail-closed） |
| 三层独立：任一层被绕过其余两层仍拦截 | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_independence.py -q` | 全部 passed（四场景：逻辑/算子/法则/语义单层失效） |
| 剥包装直发被对账现形 | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_e2e.py -q` | 全部 passed（critical 对账告警） |
| 法则文件篡改即现形 | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_law_reconcile.py -q` | 全部 passed（哈希不符报 critical） |
| 法则体检器能抓旁路 | 工具自检 | `PYTHONPATH=. python tools/law_audit.py --path . --law laws/yuanyu.law.json --registry deploy_registry.json` | 「体检通过」，退出码 0；对违规样例报 critical，退出码 1 |
| 红队演练授权受控 | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_drill.py -q` | 全部 passed（未授权演练被拒） |
| 日志防篡改（哈希链复算） | 测试用例 | `PYTHONPATH=. python -m pytest tests/test_layers.py -q` | 全部 passed（篡改条目复算现形） |

## 一键复现（≤3 条命令）

```bash
PYTHONPATH=. python -m pytest -q
PYTHONPATH=. python demo_attack_chain.py
PYTHONPATH=. python tools/law_audit.py --path . --law laws/yuanyu.law.json --registry deploy_registry.json
```

三条全过即核心声称成立；任一失败按 AGENTS.md 铁律处理，不带病交付。

## 证据待补

- 真实银企直联环境的对抗演练数据：待补（当前证据均来自沙箱夹具与模拟通道）。
- 性能基线（每动作过闸开销）：待补，当前不声称具体数值。

## 回链

- 成果册：作品集索引页（发布后回链）。
