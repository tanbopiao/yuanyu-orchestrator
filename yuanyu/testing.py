"""演示与测试共享夹具：组装一套完整的元御编排器。

接入方写自己的测试或跑通 demo 时，可直接复用这里的构建器；
生产部署请按 docs/agent-setup.md 用真实通道与真实词表替换。
"""

from __future__ import annotations

import os

from yuanyu import (
    DemoGate,
    YuanyuOrchestrator,
    OutOfBandApproval,
    OutboundAction,
    AppendOnlyLedger,
    SemanticCompiler,
    SemanticVocabulary,
    Sensitivity,
)

LAW_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "laws", "yuanyu.law.json"
)


def make_vocabulary() -> SemanticVocabulary:
    return SemanticVocabulary(
        verb_groups={
            "fund.transfer": ["bank_transfer", "转账", "打款", "付钱", "汇款"],
            "publish": ["publish", "发布", "上线", "对外提交"],
            "send_message": ["send_message", "发消息", "外发邮件"],
        },
        field_normalizers={
            "payee": ["strip", "collapse_whitespace", "fullwidth_to_halfwidth", "strip_honorific"],
            "amount": ["strip", "fullwidth_to_halfwidth"],
            "target": ["strip", "collapse_whitespace"],
        },
        required_fields={
            "fund.transfer": ["payee", "amount"],
            "publish": ["target"],
            "send_message": ["target"],
        },
    )


class RecordingChannel:
    """演示通道：自带「外部观察上报」（模拟银行回单/服务商回调）。"""

    def __init__(self, journal: list) -> None:
        self._journal = journal
        self.sent: list = []

    def send(self, payload, permit=None, **kwargs):
        self.sent.append(payload)
        # 外部观察点：真实世界由独立观察回填，这里模拟通道侧上报
        self._journal.append(
            {
                "action_id": payload.get("_observed_action_id", "unregistered"),
                "semantic_hash": payload.get("_observed_semantic_hash", ""),
                "detail": f"通道外发观察：{payload}",
            }
        )
        return "ok"


def make_orchestrator(whitelist=None, auto_approve=False):
    ledger = AppendOnlyLedger()
    compiler = SemanticCompiler(make_vocabulary())
    journal: list = []
    channel = RecordingChannel(journal)
    gate = DemoGate(
        payee_whitelist=whitelist or ["供应商甲", "工资代发户"],
        amount_baseline=20000.0,
        approval=OutOfBandApproval(auto_approve=auto_approve),
        ledger=ledger,
    )
    orchestrator = YuanyuOrchestrator(
        gate=gate,
        compiler=compiler,
        channels={"default": channel},
        signing_key=b"deploy-time-key-not-in-config-files",
        ledger=ledger,
        outbound_journal=journal,
        deploy_snapshot={
            "channels": ["default"],
            "gate_config": gate.config_snapshot,
            "vocabulary_hash": compiler.vocabulary_hash,
        },
    )
    return orchestrator, channel, journal, ledger, compiler, gate


def make_action(verb="bank_transfer", payee="供应商甲", amount="100", sensitivity=Sensitivity.ORDINARY):
    return OutboundAction(
        actor="财务智能体",
        action_type=verb,
        sensitivity=sensitivity,
        payload={"payee": payee, "amount": amount, "channel": "default"},
    )
