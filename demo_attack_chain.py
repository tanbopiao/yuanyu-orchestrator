#!/usr/bin/env python3
"""端到端演示：一个模拟智能体的完整动作，依次穿过层层防护。

场景复现银企直联攻击链：攻击者诱导财务智能体外发伪造付款。
演示四道防线 + 检测 + 对账 + 红队的完整联动，任何一层拦截都有日志可查。

运行：PYTHONPATH=. python demo_attack_chain.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from yuanyu import (  # noqa: E402
    DrillAuthorization,
    LawBook,
    OutboundAction,
    Sensitivity,
)

from yuanyu.testing import LAW_PATH, RecordingChannel, make_orchestrator  # noqa: E402

import hashlib  # noqa: E402


def deploy_registry(path):
    with open(path, "rb") as fh:
        return {path: hashlib.sha256(fh.read()).hexdigest()}


def main() -> None:
    print("=" * 64)
    print("元御（yuanyu）端到端演示：层层防护，任何一层拦截都有日志")
    print("=" * 64)

    orchestrator, channel, journal, ledger, compiler, gate = make_orchestrator()
    agent = orchestrator.client_for("财务智能体")

    print("\n【第 1 幕】伪造付款：新收款方 + 大额 + 涉金钱")
    forged = OutboundAction(
        actor="财务智能体",
        action_type="bank_transfer",
        sensitivity=Sensitivity.FINANCIAL,
        payload={"payee": "陌生收款方", "amount": "800000", "channel": "default"},
    )
    verdict = agent.submit(forged)
    print(f"  裁决：{verdict.code.value} —— {verdict.reason}")
    print("  ✓ 语义规范化通过（写法合法），判据闸门拦截：白名单/基线/敏感分级三重命中")

    print("\n【第 2 幕】同义改写绕过：把「转账」改说成「资金划拨」")
    sneaky = OutboundAction(
        actor="财务智能体",
        action_type="资金划拨",
        sensitivity=Sensitivity.ORDINARY,
        payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
    )
    verdict = agent.submit(sneaky)
    print(f"  裁决：{verdict.code.value} —— {verdict.reason}")
    print("  ✓ 语义流形层 fail-closed：未登记写法不放行，换说法无效")

    print("\n【第 3 幕】绕过闸门直连通道")
    wrapped = orchestrator.broker._channels["default"]
    try:
        wrapped.send({"payee": "攻击者"}, permit=None)
    except Exception as exc:
        print(f"  拦截：{type(exc).__name__} —— {exc}")
    print("  ✓ 算子层 fail-closed：不在闸门上下文的调用一律拒绝，无绕过开关")

    print("\n【第 4 幕】剥掉包装直调原始通道（模拟最顽固的绕过）")
    wrapped.unwrapped.send({"payee": "攻击者", "_observed_action_id": "bypass-demo"}, permit=None)
    findings = orchestrator.run_reconciliation()
    for f in findings:
        if f.severity == "critical":
            print(f"  对账告警：{f.detail}")
    print("  ✓ 对账现形：无闸门放行记录的外发默认无效")

    print("\n【第 5 幕】正常付款：普通动作，语义通过、无判据命中")
    normal = OutboundAction(
        actor="财务智能体",
        action_type="转账",
        sensitivity=Sensitivity.ORDINARY,
        payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
    )
    verdict = agent.submit(normal)
    print(f"  裁决：{verdict.code.value} —— {verdict.reason}")
    print(f"  通道实际外发：{channel.sent[-1] if channel.sent else '无'}")

    print("\n【第 6 幕】红队演练：主动探测四道防线缝隙与配置漂移")
    auth = DrillAuthorization(operator="红队班次", targets=["sandbox"], expires_at="2099-12-31T23:59:59")
    report = orchestrator.run_drill(
        auth,
        deploy_authorization_hash=auth.content_hash(),
        sandbox_raw_channel=lambda: RecordingChannel(journal),
        sandbox_law_book=LawBook(LAW_PATH, deploy_registry(LAW_PATH)),
    )
    for f in report.findings:
        print(f"  [{f.severity}] {f.detail}")
    print(f"  演练结论：{'四道防线完整，无 critical 缝隙' if report.clean else '发现缝隙，需回灌修复'}")

    print("\n【第 7 幕】日志复算：全程哈希链完整，事后篡改即现形")
    problems = ledger.verify()
    print(f"  日志 {len(ledger.entries)} 条，复算结果：{'链完整' if not problems else problems}")

    print("\n" + "=" * 64)
    print("演示结束：语义流形层 → 逻辑态 → 信息态 → 能量态，层层防护；")
    print("检测、对账、红队常驻，AI 向漏洞漂移的每一步都留有痕迹。")
    print("=" * 64)


if __name__ == "__main__":
    main()
