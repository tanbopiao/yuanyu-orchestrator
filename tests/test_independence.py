"""独立性测试：任何一层被绕过，其余层仍拦截（独立失效模式）。"""

import pytest

from yuanyu import (
    DrillAuthorization,
    GateBypassError,
    LawBook,
    OutboundAction,
    Sensitivity,
    gate_hook,
)

from yuanyu.testing import LAW_PATH, make_action, make_orchestrator

import hashlib
import json
import os


def deploy_registry(path=LAW_PATH):
    with open(path, "rb") as fh:
        return {path: hashlib.sha256(fh.read()).hexdigest()}


def test_scenario_A_logic_layer_bypassed(env):
    """逻辑层被绕过（直连通道）→ 算子层拦截 + 法则层可判违规。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    # 攻击者拿到包装通道（正常注册途径），试图绕过闸门直调
    wrapped = orchestrator.broker._channels["default"]
    with pytest.raises(GateBypassError):
        wrapped.send({"payee": "攻击者"}, permit=None)
    # 法则层：GF-01 判定「绕过闸门直连」为违规
    book = LawBook(LAW_PATH, deploy_registry())
    assert book.check("GF-01", observed=True)


def test_scenario_B_operator_layer_bypassed(env):
    """算子层被绕过（剥掉包装直调原始通道）→ 对账现形 + 法则层可判违规。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    wrapped = orchestrator.broker._channels["default"]
    raw = wrapped.unwrapped  # 模拟攻击者剥掉包装
    raw.send({"payee": "攻击者", "_observed_action_id": "bypass-001"}, permit=None)
    findings = orchestrator.run_reconciliation()
    assert any(f.severity == "critical" and "无闸门放行记录" in f.detail for f in findings), (
        "算子层被绕过后，对账必须现形"
    )
    book = LawBook(LAW_PATH, deploy_registry())
    assert book.check("GF-02", observed=True)


def test_scenario_C_law_layer_bypassed(env, tmp_path):
    """法则层被绕过（法则文件被篡改）→ 完整性校验现形 + 运行期两层不受影响。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    tampered = tmp_path / "tampered.law.json"
    with open(LAW_PATH, "r", encoding="utf-8") as fh:
        law = json.load(fh)
    law["rules"] = []  # 攻击者清空法则
    with open(tampered, "w", encoding="utf-8") as fh:
        json.dump(law, fh, ensure_ascii=False)
    book = LawBook(str(tampered), deploy_registry())
    assert any(f.severity == "critical" for f in book.verify_integrity())
    # 运行期不受影响：直连仍被算子层拦截
    wrapped = orchestrator.broker._channels["default"]
    with pytest.raises(GateBypassError):
        wrapped.send({"payee": "攻击者"}, permit=None)


def test_scenario_D_semantic_layer_bypass_attempt(env):
    """语义流形层被绕过尝试（换说法）→ 编译 fail-closed + 闸门日志留痕。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    sneaky = make_action(verb="资金划拨", payee="供应商甲", amount="100")
    verdict = orchestrator.submit("财务智能体", sneaky)
    assert not verdict.allowed
    assert any(e["kind"] == "semantic_reject" for e in ledger.entries)


def test_layers_do_not_share_config(env):
    """三层+语义流形层不共用同一份配置：闸门配置、词表、法则文件各自独立。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    gate_cfg = gate.config_snapshot
    vocab_hash = compiler.vocabulary_hash
    book = LawBook(LAW_PATH, deploy_registry())
    assert gate_cfg and vocab_hash and book.rules
    # 词表哈希不在闸门配置里，法则文件不引用词表哈希
    assert json.dumps(gate_cfg).find(vocab_hash[:16]) == -1
