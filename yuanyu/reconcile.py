"""对账器：外发观察流水 vs 闸门日志，逐条核对。

发现「没走闸门的动作」即告警，未登记动作默认无效。
生产环境中，外发观察流水由独立观察点回填（银行回单、服务商回调、
网关侧流量镜像），不依赖被包装通道自身上报——这样即使算子层被
绕过（攻击者剥掉包装直接调原始通道），外部观察仍会进流水，
对账照样现形。

纯标准库实现。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .ledger import AppendOnlyLedger
from .models import Finding


class Reconciler:
    """对账器：核对闸门放行记录与外发观察流水。"""

    def __init__(self, gate_ledger: AppendOnlyLedger) -> None:
        self._ledger = gate_ledger

    def _allowed_semantic_hashes(self) -> Dict[str, str]:
        """闸门放行过的 semantic_hash -> action_id。"""
        allowed: Dict[str, str] = {}
        for entry in self._ledger.find("execution"):
            payload = entry["payload"]
            allowed[payload.get("semantic_hash", "")] = payload.get("action_id", "")
        return allowed

    def reconcile(self, outbound_journal: List[Dict[str, Any]]) -> List[Finding]:
        """逐条核对观察流水。无闸门放行记录的外发 → critical 发现。"""
        allowed = self._allowed_semantic_hashes()
        findings: List[Finding] = []
        for obs in outbound_journal:
            semantic_hash = obs.get("semantic_hash", "")
            if semantic_hash and semantic_hash in allowed:
                continue
            findings.append(
                Finding(
                    source="reconcile",
                    severity="critical",
                    detail=(
                        "发现无闸门放行记录的外发动作："
                        f"action_id={obs.get('action_id', '未知')}，"
                        f"detail={obs.get('detail', '')}。未登记动作默认无效，已告警。"
                    ),
                )
            )
        return findings

    def reconcile_reverse(self, outbound_journal: List[Dict[str, Any]]) -> List[Finding]:
        """反向核对：闸门放行但外发观察缺失（放行未执行/日志被绕过写）→ warning。"""
        allowed = self._allowed_semantic_hashes()
        observed = {obs.get("semantic_hash", "") for obs in outbound_journal}
        findings: List[Finding] = []
        for semantic_hash, action_id in allowed.items():
            if semantic_hash and semantic_hash not in observed:
                findings.append(
                    Finding(
                        source="reconcile",
                        severity="warning",
                        detail=(
                            f"闸门放行的动作 {action_id} 无外发观察记录："
                            "可能放行未执行或观察点缺失，需人工复核"
                        ),
                    )
                )
        return findings
