"""融合编排层：把独立模块组装成层层防护的整体。

市场定位：单点防护工具很多——裁决模块、信任层、注入防火墙、安全四件套
各有其职；把独立模块融合成「强制过闸 + 逻辑态/信息态/能量态/语义流形层」
层层防护整装方案的，是本仓库的差异化。

外部智能体按一套标准接口接入（YuanyuClient.submit），自动获得全链路
防护：语义规范化 → 判据闸门 → 出口收口 → 对账与漂移检测，任何一层
拦截都有哈希链日志可查。

组装图（现有模块 × 防线）见 docs/ASSEMBLY_MAP.md 与 ASSEMBLY_MAP 常量。

纯标准库实现。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .broker import EgressBroker
from .drill import DrillAuthorization, DrillEngine, DrillReport
from .gate import Gate
from .intercept import gate_hook
from .ledger import AppendOnlyLedger
from .models import Finding, OutboundAction, Verdict
from .reconcile import Reconciler
from .semantics import SemanticCompiler
from .sentinel import Sentinel

# 组装图：现有模块 × 防线（现成件直接接，缺件由本仓补齐）
ASSEMBLY_MAP: List[Dict[str, str]] = [
    {
        "line": "语义流形层",
        "ready_made": "（体系暂无现成件）",
        "filled_by": "本仓 SemanticCompiler：语义规范化/校验/对账，词表部署时注册",
    },
    {
        "line": "逻辑态（出口收口）",
        "ready_made": "统一评审裁决模块 unified-adjudication-module（作为 Gate 接入）",
        "filled_by": "本仓 EgressBroker：通道只登记在闸门内，propose 是唯一外发路径",
    },
    {
        "line": "信息态（法则规则）",
        "ready_made": "运营面发布闸门与口径管控（管对外发布面）",
        "filled_by": "本仓 LawBook + laws/yuanyu.law.json：过闸硬法则，篡改即现形",
    },
    {
        "line": "能量态（算子硬约束）",
        "ready_made": "印信 trustseal（凭据验证）、提示注入防火墙 prompt-shield（输入侧）",
        "filled_by": "本仓 gate_hook 拦截器：外发侧 fail-closed 硬约束，无绕过开关",
    },
    {
        "line": "检测层",
        "ready_made": "运营面每日复检（天级）",
        "filled_by": "本仓 Sentinel：分钟级轻量异常监测（登录异常/陌生IP/批量请求），非模型判断",
    },
    {
        "line": "红队层",
        "ready_made": "朱雀 AI-Infra-Guard 六件套、Semgrep 规则（管代码与模型面）",
        "filled_by": "本仓 DrillEngine：四道防线缝隙探测 + 配置漂移检测，授权受控",
    },
    {
        "line": "对账与漂移",
        "ready_made": "（体系暂无现成件）",
        "filled_by": "本仓 Reconciler：外发观察流水 vs 闸门日志，未过闸外发默认无效",
    },
]


@dataclass
class YuanyuClient:
    """外部智能体的唯一接入面：只能提交动作，拿不到闸门与通道。"""

    _orchestrator: "YuanyuOrchestrator"
    agent_id: str

    def submit(self, action: OutboundAction) -> Verdict:
        action.actor = action.actor or self.agent_id
        return self._orchestrator.submit(self.agent_id, action)


class YuanyuOrchestrator:
    """编排器：组装语义流形层、闸门、出口收口、检测、对账与红队。"""

    def __init__(
        self,
        gate: Gate,
        compiler: SemanticCompiler,
        channels: Dict[str, Any],
        signing_key: bytes,
        ledger: AppendOnlyLedger,
        sentinel: Optional[Sentinel] = None,
        deploy_snapshot: Optional[Dict[str, Any]] = None,
        outbound_journal: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.ledger = ledger
        self.compiler = compiler
        self.gate = gate
        self.sentinel = sentinel or Sentinel(ledger=ledger)
        # 通道在登记前强制过算子层包装（能量态硬约束）
        wrapped_channels = {
            name: gate_hook(channel, name) for name, channel in channels.items()
        }
        self.broker = EgressBroker(
            gate=gate,
            compiler=compiler,
            channels=wrapped_channels,
            signing_key=signing_key,
            ledger=ledger,
            outbound_journal=outbound_journal,
        )
        self.reconciler = Reconciler(ledger)
        self._deploy_snapshot = deploy_snapshot or {}

    # -- 外部智能体接入 ---------------------------------------------------

    def client_for(self, agent_id: str) -> YuanyuClient:
        """给外部智能体发一个接入句柄：只有 submit，没有别的走法。"""
        return YuanyuClient(_orchestrator=self, agent_id=agent_id)

    def submit(self, agent_id: str, action: OutboundAction) -> Verdict:
        """全链路入口：语义规范化 → 判据闸门 → 出口收口。"""
        action.actor = action.actor or agent_id
        return self.broker.propose(action)

    # -- 常驻能力 ---------------------------------------------------------

    def feed_event(self, event: Dict[str, Any]) -> List[Finding]:
        """检测层进料：登录/请求事件等。"""
        return self.sentinel.feed(event)

    def record_external_observation(self, action_id: str, semantic_hash: str, detail: str) -> None:
        """外部观察点回填（银行回单、服务商回调等）。"""
        self.broker.record_external_observation(action_id, semantic_hash, detail)

    def run_reconciliation(self) -> List[Finding]:
        """对账：未过闸外发默认无效并告警。"""
        findings = self.reconciler.reconcile(self.broker.outbound_journal)
        findings.extend(self.reconciler.reconcile_reverse(self.broker.outbound_journal))
        for f in findings:
            self.ledger.append("reconcile_finding", f.to_dict())
        return findings

    def run_drill(self, authorization: DrillAuthorization, deploy_authorization_hash: str,
                  sandbox_raw_channel=None, sandbox_law_book=None) -> DrillReport:
        """红队演练：四道防线缝隙探测 + 配置漂移检测。"""
        engine = DrillEngine(
            gate=self.gate,
            compiler=self.compiler,
            ledger=self.ledger,
            authorization=authorization,
            deploy_authorization_hash=deploy_authorization_hash,
            deploy_snapshot=self._deploy_snapshot,
            sandbox_raw_channel=sandbox_raw_channel,
            sandbox_law_book=sandbox_law_book,
        )
        return engine.run(self.broker)

    @property
    def assembly_map(self) -> List[Dict[str, str]]:
        return [dict(row) for row in ASSEMBLY_MAP]
