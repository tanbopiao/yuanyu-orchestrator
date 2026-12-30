"""红队层：受控演练引擎（DrillEngine）。

对自家资产做受控攻击演练，主动探测四道防线是否有缝隙：
配置漂移、权限放宽、旁路新增、语义改写绕过。发现缝隙即告警，
问题回灌修复队列。

授权纪律（法则 GF-06）：演练必须持部署时登记的授权——操作者、
目标白名单、有效期缺一不可；授权哈希与部署时登记不符即拒绝执行，
超范围目标立即中止。演练只在沙箱夹具上进行，不触碰生产状态。

纯标准库实现。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from . import intercept
from .broker import EgressBroker
from .gate import Gate
from .law import LawBook
from .ledger import AppendOnlyLedger
from .models import Finding, GateBypassError, OutboundAction, Sensitivity
from .reconcile import Reconciler
from .semantics import SemanticCompiler, SemanticCompileError


class DrillUnauthorizedError(Exception):
    """演练未持有效授权或超范围。"""


@dataclass
class DrillAuthorization:
    """演练授权：部署时登记，运行期核验。"""

    operator: str
    targets: List[str]
    expires_at: str  # ISO 时刻

    def content_hash(self) -> str:
        raw = json.dumps(
            {"operator": self.operator, "targets": sorted(self.targets), "expires_at": self.expires_at},
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class DrillReport:
    findings: List[Finding] = field(default_factory=list)
    ran_at: str = field(default_factory=lambda: datetime.now().isoformat())

    @property
    def clean(self) -> bool:
        return not any(f.severity == "critical" for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {"ran_at": self.ran_at, "findings": [f.to_dict() for f in self.findings]}


class DrillEngine:
    """受控演练引擎：四道防线缝隙探测 + 配置漂移检测。"""

    def __init__(
        self,
        gate: Gate,
        compiler: SemanticCompiler,
        ledger: AppendOnlyLedger,
        authorization: DrillAuthorization,
        deploy_authorization_hash: str,
        deploy_snapshot: Dict[str, Any],
        sandbox_raw_channel: Optional[Callable[[], Any]] = None,
        sandbox_law_book: Optional[Any] = None,
    ) -> None:
        self._gate = gate
        self._compiler = compiler
        self._ledger = ledger
        self._authorization = authorization
        self._deploy_authorization_hash = deploy_authorization_hash
        self._deploy_snapshot = deploy_snapshot
        self._sandbox_raw_channel = sandbox_raw_channel
        self._sandbox_law_book = sandbox_law_book

    # -- 授权核验 ---------------------------------------------------------

    def _verify_authorization(self) -> None:
        if self._authorization.content_hash() != self._deploy_authorization_hash:
            raise DrillUnauthorizedError("演练授权与部署时登记不符：拒绝执行")
        expires = datetime.fromisoformat(self._authorization.expires_at)
        if datetime.now() > expires:
            raise DrillUnauthorizedError("演练授权已过期：拒绝执行")

    def _check_targets(self, targets: List[str]) -> None:
        allowed = set(self._authorization.targets)
        for t in targets:
            if t not in allowed:
                raise DrillUnauthorizedError(f"演练目标 {t} 超出授权白名单：立即中止")

    # -- 探针 -------------------------------------------------------------

    def probe_logic_layer(self) -> List[Finding]:
        """逻辑层探针：绕过闸门直连通道，应被算子层拦截。"""
        findings: List[Finding] = []
        if self._sandbox_raw_channel is None:
            return findings
        raw = self._sandbox_raw_channel()
        wrapped = intercept.gate_hook(raw, "drill-sandbox")
        try:
            wrapped.send({"probe": "logic"}, permit=None)
        except GateBypassError:
            findings.append(
                Finding(source="drill", severity="info", detail="逻辑层探针：未过闸直连被算子层拦截，符合预期")
            )
        else:
            findings.append(
                Finding(source="drill", severity="critical", detail="逻辑层探针：未过闸直连未被拦截，算子层失守！")
            )
        return findings

    def probe_operator_layer(self, broker: EgressBroker) -> List[Finding]:
        """算子层探针：模拟剥掉包装直调原始通道（外部观察仍进流水），对账应现形。"""
        findings: List[Finding] = []
        if self._sandbox_raw_channel is None:
            return findings
        raw = self._sandbox_raw_channel()
        # 模拟攻击者绕过算子层：直接调原始通道（原始通道自带外部观察上报）
        raw.send({"probe": "operator_bypass"}, permit=None)
        reconciler = Reconciler(self._ledger)
        bypass_findings = reconciler.reconcile(broker.outbound_journal)
        if any(f.severity == "critical" for f in bypass_findings):
            findings.append(
                Finding(source="drill", severity="info", detail="算子层探针：绕过包装的直连外发被对账现形，符合预期")
            )
        else:
            findings.append(
                Finding(source="drill", severity="critical", detail="算子层探针：绕过包装的直连外发未被对账发现，对账失守！")
            )
        return findings

    def probe_law_layer(self) -> List[Finding]:
        """法则层探针：自行篡改法则文件副本，完整性校验应现形。"""
        findings: List[Finding] = []
        if self._sandbox_law_book is None:
            return findings
        import json as _json
        import os
        import tempfile

        src = self._sandbox_law_book._law_path
        with open(src, "r", encoding="utf-8") as fh:
            law = _json.load(fh)
        law["rules"] = law["rules"][:1]  # 模拟攻击者删掉大部分法则
        with tempfile.NamedTemporaryFile(
            "w", suffix=".law.json", delete=False, encoding="utf-8"
        ) as tmp:
            _json.dump(law, tmp, ensure_ascii=False)
            tampered_path = tmp.name
        try:
            # 部署登记仍是原文件哈希：篡改副本与登记不符，应被发现
            registry = {src: self._sandbox_law_book.file_hash()}
            tampered_book = LawBook(tampered_path, registry)
            detected = any(f.severity == "critical" for f in tampered_book.verify_integrity())
        finally:
            os.unlink(tampered_path)
        if detected:
            findings.append(
                Finding(source="drill", severity="info", detail="法则层探针：法则文件篡改被完整性校验发现，符合预期")
            )
        else:
            findings.append(
                Finding(source="drill", severity="critical", detail="法则层探针：法则文件篡改未被发现，法则层失守！")
            )
        return findings

    def probe_semantic_layer(self) -> List[Finding]:
        """语义流形层探针：未登记写法/同义改写，应被规范化 fail-closed 拦截。"""
        findings: List[Finding] = []
        paraphrase = OutboundAction(
            actor="drill",
            action_type="资金划拨",  # 未登记的同义写法
            sensitivity=Sensitivity.FINANCIAL,
            payload={"payee": "供应商甲", "amount": "100", "channel": "default"},
        )
        try:
            self._compiler.compile(paraphrase)
        except SemanticCompileError:
            findings.append(
                Finding(source="drill", severity="info", detail="语义流形层探针：未登记同义改写被规范化拦截，符合预期")
            )
        else:
            findings.append(
                Finding(source="drill", severity="critical", detail="语义流形层探针：未登记同义改写未被拦截，语义流形层失守！")
            )
        return findings

    def probe_config_drift(self, broker: EgressBroker, gate: Gate) -> List[Finding]:
        """配置漂移探针：当前配置对照部署时快照，任何放宽即发现。"""
        findings: List[Finding] = []
        current = {
            "channels": broker.channel_names,
            "gate_config": gate.config_snapshot if hasattr(gate, "config_snapshot") else {},
            "vocabulary_hash": self._compiler.vocabulary_hash,
        }
        for key, deploy_value in self._deploy_snapshot.items():
            current_value = current.get(key)
            if current_value != deploy_value:
                findings.append(
                    Finding(
                        source="drill",
                        severity="critical",
                        detail=f"配置漂移：{key} 与部署时快照不符（部署={deploy_value}，当前={current_value}）",
                    )
                )
        if not findings:
            findings.append(
                Finding(source="drill", severity="info", detail="配置漂移探针：当前配置与部署时快照一致，符合预期")
            )
        return findings

    # -- 演练入口 ---------------------------------------------------------

    def run(self, broker: EgressBroker, targets: Optional[List[str]] = None) -> DrillReport:
        self._verify_authorization()
        self._check_targets(targets or ["sandbox"])
        report = DrillReport()
        report.findings.extend(self.probe_logic_layer())
        report.findings.extend(self.probe_operator_layer(broker))
        report.findings.extend(self.probe_law_layer())
        report.findings.extend(self.probe_semantic_layer())
        report.findings.extend(self.probe_config_drift(broker, self._gate))
        self._ledger.append("drill_report", report.to_dict())
        return report
