"""法则层与对账器测试。"""

import json
import os

import pytest

from yuanyu import LawBook, LawTamperError

from yuanyu.testing import LAW_PATH, make_action, make_orchestrator


def deploy_registry(path=LAW_PATH):
    import hashlib
    with open(path, "rb") as fh:
        return {path: hashlib.sha256(fh.read()).hexdigest()}


def test_law_integrity_ok():
    book = LawBook(LAW_PATH, deploy_registry())
    assert book.verify_integrity() == []
    assert book.rule_by_id("GF-01") is not None


def test_law_tamper_detected(tmp_path):
    """法则文件被改 → 与部署时登记哈希不符 → 现形。"""
    tampered = tmp_path / "yuanyu.law.json"
    with open(LAW_PATH, "r", encoding="utf-8") as fh:
        law = json.load(fh)
    law["rules"] = law["rules"][:1]  # 模拟攻击者删掉法则
    with open(tampered, "w", encoding="utf-8") as fh:
        json.dump(law, fh, ensure_ascii=False)
    book = LawBook(str(tampered), deploy_registry())
    findings = book.verify_integrity()
    assert any(f.severity == "critical" for f in findings)


def test_unregistered_law_file_flagged(tmp_path):
    other = tmp_path / "other.law.json"
    with open(LAW_PATH, "r", encoding="utf-8") as fh:
        content = fh.read()
    with open(other, "w", encoding="utf-8") as fh:
        fh.write(content)
    book = LawBook(str(other), deploy_registry())
    assert any(f.severity == "critical" for f in book.verify_integrity())


def test_reconcile_catches_ungated_outbound(env):
    """无闸门放行记录的外发 → 对账现形，默认无效。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    orchestrator.record_external_observation("fake-123", "", "可疑外发：无任何闸门记录")
    findings = orchestrator.run_reconciliation()
    assert any(f.severity == "critical" and "无闸门放行记录" in f.detail for f in findings)


def test_reconcile_passes_for_gated_outbound(env):
    orchestrator, channel, journal, ledger, compiler, gate = env
    action = make_action()
    assert orchestrator.submit("财务智能体", action).allowed
    # 模拟外部观察点回填该动作的外发证据
    from yuanyu import SemanticCompiler
    canonical = compiler.compile(action)
    orchestrator.record_external_observation(action.action_id, canonical.semantic_hash, "银行回单")
    findings = orchestrator.run_reconciliation()
    assert not any(f.severity == "critical" for f in findings)
