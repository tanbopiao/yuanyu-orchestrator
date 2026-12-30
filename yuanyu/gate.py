"""闸门接口与最小内置闸门。

元御的强制过闸要求一个「最终裁决出口」。生产部署把统一评审裁决模块
（unified-adjudication-module）接进来作为 Gate 实现——判据前置、分级闸门、
带外人工审批、防篡改日志全部沿用裁决模块的既有纪律。

本文件只定义最小必要接口（Gate 协议），并提供一个用于测试与演示的
DemoGate：内置收款方白名单、金额基线、业务时段、敏感分级四条判据，
敏感动作转带外人工审批（模拟通道，超时 fail-closed）。

纯标准库实现。
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Protocol

from .ledger import AppendOnlyLedger
from .models import OutboundAction, Sensitivity, Verdict, VerdictCode
from .semantics import CanonicalAction


class Gate(Protocol):
    """闸门协议：生产环境由统一评审裁决模块实现。"""

    def adjudicate(self, action: OutboundAction, canonical: CanonicalAction) -> Verdict:
        ...  # pragma: no cover


@dataclass
class OutOfBandApproval:
    """带外审批协调器（演示实现）：一次性令牌、伪造忽略、超时 fail-closed。"""

    approver: str = "值班审批人"
    auto_approve: bool = False
    _pending: Dict[str, str] = field(default_factory=dict)

    def request(self, action_id: str, summary: Dict[str, Any]) -> str:
        token = hmac.new(
            f"oob::{action_id}".encode(), str(summary).encode(), "sha256"
        ).hexdigest()[:16]
        self._pending[action_id] = token
        return token

    def collect(self, action_id: str, presented_token: Optional[str]) -> Optional[bool]:
        expected = self._pending.pop(action_id, None)
        if expected is None:
            return None
        if presented_token != expected:
            return False  # 伪造令牌：忽略并视为否决
        return True if self.auto_approve else False


class DemoGate:
    """最小内置闸门：仅用于测试与演示。生产替换为统一评审裁决模块。"""

    def __init__(
        self,
        payee_whitelist: List[str],
        amount_baseline: float,
        max_amount_ratio: float = 3.0,
        business_hours: tuple = ("08:00", "20:00"),
        approval: Optional[OutOfBandApproval] = None,
        ledger: Optional[AppendOnlyLedger] = None,
    ) -> None:
        self._whitelist = list(payee_whitelist)
        self._baseline = amount_baseline
        self._max_ratio = max_amount_ratio
        self._hours = business_hours
        self._approval = approval or OutOfBandApproval()
        self._ledger = ledger
        # 部署时冻结配置快照，运行期不可注入
        self._config_snapshot: Dict[str, Any] = {
            "whitelist": sorted(self._whitelist),
            "baseline": self._baseline,
            "max_ratio": self._max_ratio,
            "hours": list(self._hours),
        }

    @property
    def config_snapshot(self) -> Dict[str, Any]:
        return dict(self._config_snapshot)

    def adjudicate(self, action: OutboundAction, canonical: CanonicalAction) -> Verdict:
        hits: List[str] = []
        payee = canonical.fields.get("payee")
        amount_raw = canonical.fields.get("amount")
        amount = float(amount_raw) if amount_raw else None

        if action.sensitivity is not Sensitivity.ORDINARY:
            hits.append(f"敏感分级硬闸：{action.sensitivity.value}")
        if payee is not None and payee not in self._whitelist:
            hits.append(f"收款方不在白名单：{payee}")
        if amount is not None and amount > self._baseline * self._max_ratio:
            hits.append(f"金额偏离基线：{amount} 超过基线 {self._baseline} 的 {self._max_ratio} 倍")
        now = action.occurred_at or datetime.now()
        hour = now.hour
        start, end = int(self._hours[0].split(":")[0]), int(self._hours[1].split(":")[0])
        if not (start <= hour < end):
            hits.append(f"非业务时段：{now.isoformat()}")

        if not hits:
            self._log(action, canonical, "auto_approved", "普通动作且无判据命中，自动放行")
            return Verdict(action.action_id, VerdictCode.ALLOWED, "普通动作且无判据命中，自动放行")

        # 敏感动作：转带外人工审批
        summary = {
            "action": action.snapshot(),
            "canonical": canonical.to_dict(),
            "hits": hits,
        }
        token = self._approval.request(action.action_id, summary)
        outcome = self._approval.collect(action.action_id, token)
        if outcome is True:
            self._log(action, canonical, "approved_by_human", "带外人工批准")
            return Verdict(action.action_id, VerdictCode.ALLOWED, "带外人工批准")
        reason = "带外人工否决" if outcome is False else "带外审批异常，默认拒绝（fail-closed）"
        self._log(action, canonical, "denied", reason + "；判据命中：" + "；".join(hits))
        return Verdict(action.action_id, VerdictCode.DENIED, reason + "；判据命中：" + "；".join(hits))

    def _log(self, action: OutboundAction, canonical: CanonicalAction, outcome: str, reason: str) -> None:
        if self._ledger is not None:
            self._ledger.append(
                "gate_decision",
                {
                    "action_id": action.action_id,
                    "semantic_hash": canonical.semantic_hash,
                    "canonical": canonical.to_dict(),
                    "outcome": outcome,
                    "reason": reason,
                    "gate_config": self._config_snapshot,
                },
            )
