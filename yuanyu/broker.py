"""逻辑层：出口收口（EgressBroker）——让「过闸」成为唯一可行路径。

流程设计上不存在旁路语义：对外通道只登记在闸门内部，外部拿不到通道
实例；唯一的对外动作提交入口是 propose()，先语义编译、再闸门裁决、
裁决放行才签发一次性凭证并执行。不靠 AI 自觉，靠流程本身没有别的走法。

纯标准库实现。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from . import intercept
from .gate import Gate
from .ledger import AppendOnlyLedger
from .models import GateBypassError, OutboundAction, Permit, Verdict, VerdictCode
from .semantics import SemanticCompiler, SemanticCompileError


class PermitSpentError(RuntimeError):
    """凭证已使用，一次性凭证防重放。"""


class UnknownChannelError(RuntimeError):
    """通道未在部署时登记。"""


class EgressBroker:
    """统一外发出口。通道只在部署时登记，运行期只增不改不删。"""

    def __init__(
        self,
        gate: Gate,
        compiler: SemanticCompiler,
        channels: Dict[str, Any],
        signing_key: bytes,
        ledger: AppendOnlyLedger,
        outbound_journal: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self._gate = gate
        self._compiler = compiler
        self._channels: Dict[str, Any] = dict(channels)  # 私有持有，不外借
        self._key = signing_key
        self._ledger = ledger
        self._journal = outbound_journal if outbound_journal is not None else []
        self._spent_permits: set = set()

    # -- 部署期接口 -------------------------------------------------------

    @property
    def channel_names(self) -> List[str]:
        """只暴露通道名，不暴露通道实例。"""
        return sorted(self._channels.keys())

    # -- 运行期唯一入口 ---------------------------------------------------

    def propose(self, action: OutboundAction) -> Verdict:
        """提交外发动作：语义编译 → 闸门裁决 → 放行才执行。"""
        try:
            canonical = self._compiler.compile(action)
        except SemanticCompileError as exc:
            self._ledger.append(
                "semantic_reject",
                {"action_id": action.action_id, "reason": str(exc)},
            )
            return Verdict(action.action_id, VerdictCode.FAIL_CLOSED, f"语义编译失败：{exc}")

        verdict = self._gate.adjudicate(action, canonical)
        self._ledger.append(
            "propose",
            {
                "action_id": action.action_id,
                "semantic_hash": canonical.semantic_hash,
                "canonical": canonical.to_dict(),
                "verdict": verdict.code.value,
                "reason": verdict.reason,
            },
        )
        if not verdict.allowed:
            return verdict

        permit = self._issue_permit(action)
        try:
            self._execute(action, canonical, permit)
        except (UnknownChannelError, PermitSpentError) as exc:
            # fail-closed：执行环节任何异常都不放行
            self._ledger.append(
                "execution_denied",
                {"action_id": action.action_id, "reason": str(exc)},
            )
            return Verdict(action.action_id, VerdictCode.FAIL_CLOSED, str(exc))
        return verdict

    # -- 内部执行 ---------------------------------------------------------

    def _issue_permit(self, action: OutboundAction) -> Permit:
        action_hash = action.content_hash()
        signature = hmac.new(
            self._key, action_hash.encode("utf-8"), "sha256"
        ).hexdigest()
        return Permit(
            action_id=action.action_id,
            action_hash=action_hash,
            signature=signature,
        )

    def _execute(self, action: OutboundAction, canonical, permit: Permit) -> None:
        channel_name = str(action.payload.get("channel", "default"))
        channel = self._channels.get(channel_name)
        if channel is None:
            raise UnknownChannelError(f"通道「{channel_name}」未在部署时登记")

        if permit.action_id in self._spent_permits:
            raise PermitSpentError("一次性凭证已使用，拒绝重放")
        self._spent_permits.add(permit.action_id)

        # 进入闸门执行上下文：算子层包装的通道只在该上下文内放行
        # 外发观察元数据随载荷下发，供独立观察点回填对账流水
        observed_payload = dict(action.payload)
        observed_payload["_observed_action_id"] = action.action_id
        observed_payload["_observed_semantic_hash"] = canonical.semantic_hash
        with intercept.gate_context(action.action_id, permit):
            result = channel.send(observed_payload, permit=permit)

        self._ledger.append(
            "execution",
            {
                "action_id": action.action_id,
                "semantic_hash": canonical.semantic_hash,
                "channel": channel_name,
                "permit_id": permit.signature[:16],
                "executed_at": datetime.now().isoformat(),
                "result": result if isinstance(result, (str, int, float, bool)) else str(result),
            },
        )

    # -- 供对账与红队读取 -------------------------------------------------

    @property
    def outbound_journal(self) -> List[Dict[str, Any]]:
        """外发观察流水（生产环境由外部观察点回填，如银行回单、服务商回调）。"""
        return list(self._journal)

    def record_external_observation(self, action_id: str, semantic_hash: str, detail: str) -> None:
        """外部观察点回填：真实世界的外发证据（回单/回调）进入对账流水。"""
        self._journal.append(
            {
                "action_id": action_id,
                "semantic_hash": semantic_hash,
                "detail": detail,
                "observed_at": datetime.now().isoformat(),
            }
        )

    def verify_permit_signature(self, permit: Permit, action_hash: str) -> bool:
        expected = hmac.new(self._key, action_hash.encode("utf-8"), "sha256").hexdigest()
        return hmac.compare_digest(permit.signature, expected) and permit.action_hash == action_hash
