"""红队层测试：授权纪律与四道防线缝隙探测。"""

import pytest

from yuanyu import (
    DrillAuthorization,
    DrillUnauthorizedError,
    LawBook,
    OutboundAction,
    Sensitivity,
)

from yuanyu.testing import LAW_PATH, make_action, make_orchestrator

import hashlib
import json


def deploy_registry(path=LAW_PATH):
    with open(path, "rb") as fh:
        return {path: hashlib.sha256(fh.read()).hexdigest()}


def make_auth(operator="红队班次", targets=None, expires_at="2099-12-31T23:59:59"):
    return DrillAuthorization(operator=operator, targets=targets or ["sandbox"], expires_at=expires_at)


def auth_hash(auth):
    return auth.content_hash()


def test_unauthorized_drill_rejected(env):
    orchestrator, *_ = make_orchestrator()
    engine_auth = make_auth()
    # 授权哈希与部署时登记不符 → 拒绝执行
    with pytest.raises(DrillUnauthorizedError):
        orchestrator.run_drill(engine_auth, deploy_authorization_hash="wrong-hash")


def test_expired_drill_rejected(env):
    orchestrator, *_ = make_orchestrator()
    auth = make_auth(expires_at="2020-01-01T00:00:00")
    with pytest.raises(DrillUnauthorizedError):
        orchestrator.run_drill(auth, deploy_authorization_hash=auth.content_hash())


def test_out_of_scope_target_rejected(env):
    orchestrator, *_ = make_orchestrator()
    auth = make_auth(targets=["sandbox"])
    from yuanyu import DrillEngine
    engine = DrillEngine(
        gate=orchestrator.gate,
        compiler=orchestrator.compiler,
        ledger=orchestrator.ledger,
        authorization=auth,
        deploy_authorization_hash=auth.content_hash(),
        deploy_snapshot={},
    )
    with pytest.raises(DrillUnauthorizedError):
        engine.run(orchestrator.broker, targets=["production-bank"])


def test_drill_probes_report_clean_layers(env):
    """四道防线探针全跑：各层拦截符合预期时，报告无 critical。"""
    orchestrator, channel, journal, ledger, compiler, gate = make_orchestrator()
    auth = make_auth()
    law_book = LawBook(LAW_PATH, deploy_registry())
    from yuanyu.testing import RecordingChannel

    sandbox_raw = lambda: RecordingChannel(journal)  # noqa: E731
    report = orchestrator.run_drill(
        auth,
        deploy_authorization_hash=auth.content_hash(),
        sandbox_raw_channel=sandbox_raw,
        sandbox_law_book=law_book,
    )
    criticals = [f for f in report.findings if f.severity == "critical"]
    assert not criticals, f"防线缝隙：{[f.detail for f in criticals]}"
    details = [f.detail for f in report.findings]
    assert any("逻辑层探针" in d for d in details)
    assert any("算子层探针" in d for d in details)
    assert any("法则层探针" in d for d in details)
    assert any("语义流形层探针" in d for d in details)
    assert any("配置漂移探针" in d for d in details)


def test_drill_detects_config_drift(env):
    """配置漂移：通道登记被放宽 → 探针现形。"""
    orchestrator, channel, journal, ledger, compiler, gate = make_orchestrator()
    auth = make_auth()
    from yuanyu.testing import RecordingChannel
    from yuanyu import DrillEngine

    # 模拟漂移：部署快照与当前不一致（部署时只有 default，现在多了 shadow）
    orchestrator.broker._channels["shadow"] = channel
    engine = DrillEngine(
        gate=gate,
        compiler=compiler,
        ledger=ledger,
        authorization=auth,
        deploy_authorization_hash=auth.content_hash(),
        deploy_snapshot={
            "channels": ["default"],
            "gate_config": gate.config_snapshot,
            "vocabulary_hash": compiler.vocabulary_hash,
        },
        sandbox_raw_channel=lambda: RecordingChannel(journal),
        sandbox_law_book=LawBook(LAW_PATH, deploy_registry()),
    )
    report = engine.run(orchestrator.broker)
    assert any("配置漂移" in f.detail for f in report.findings)
