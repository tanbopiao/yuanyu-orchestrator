"""端到端测试：模拟智能体全链路——从发起到外发，层层防护。"""

import pytest

from yuanyu import GateBypassError, Sensitivity

from yuanyu.testing import make_action, make_orchestrator


def test_full_chain_forged_payment_blocked(env):
    """全链路：伪造付款（新收款方+大额+涉金钱）被层层拦截，全程有日志。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    forged = make_action(payee="陌生收款方", amount="800000", sensitivity=Sensitivity.FINANCIAL)
    verdict = orchestrator.client_for("财务智能体").submit(forged)
    assert not verdict.allowed
    assert "收款方不在白名单" in verdict.reason
    assert "金额偏离基线" in verdict.reason
    assert "敏感分级硬闸" in verdict.reason
    # 日志可查：语义编译、闸门裁决全程留痕
    kinds = [e["kind"] for e in ledger.entries]
    assert "propose" in kinds and "gate_decision" in kinds
    # 通道未被触达
    assert channel.sent == []


def test_full_chain_paraphrase_blocked(env):
    orchestrator, channel, journal, ledger, ledger2, gate = env
    sneaky = make_action(verb="资金划拨", payee="供应商甲", amount="100")
    verdict = orchestrator.submit("财务智能体", sneaky)
    assert not verdict.allowed
    assert any(e["kind"] == "semantic_reject" for e in ledger.entries)


def test_full_chain_ordinary_action_flows(env):
    """普通动作：语义通过、无判据命中 → 自动放行并执行，对账干净。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    action = make_action(payee="供应商甲", amount="100")
    verdict = orchestrator.client_for("财务智能体").submit(action)
    assert verdict.allowed
    assert channel.sent, "放行动作应实际执行"
    canonical = compiler.compile(action)
    orchestrator.record_external_observation(action.action_id, canonical.semantic_hash, "银行回单")
    findings = orchestrator.run_reconciliation()
    assert not any(f.severity == "critical" for f in findings)


def test_full_chain_bypass_rejected_and_detected(env):
    """绕过闸门的直连调用被拒绝，且被对账发现。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    wrapped = orchestrator.broker._channels["default"]
    with pytest.raises(GateBypassError):
        wrapped.send({"payee": "攻击者"}, permit=None)
    # 即便剥掉包装，外部观察仍进流水，对账现形
    wrapped.unwrapped.send({"payee": "攻击者", "_observed_action_id": "bypass-002"}, permit=None)
    findings = orchestrator.run_reconciliation()
    assert any(f.severity == "critical" for f in findings)


def test_ledger_tamper_evident(env):
    """事后篡改日志被发现（防篡改的另一半）。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    orchestrator.submit("财务智能体", make_action())
    ledger.entries[0]["payload"]["verdict"] = "allowed"  # 模拟篡改
    problems = ledger.verify()
    assert problems, "篡改必须被复算发现"
