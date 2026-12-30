"""核心数据模型：外发动作、裁决结果、通行凭证、发现记录。

元御（yuanyu）v0.1 —— AI 攻击防御架构检测层+红队层独立模块。
设计公理：AI 天然会向任何约束短板和漏洞漂移——不是故意，而是
「逻辑污染/逻辑寄生」式的必然本能。因此本模块不做「部署完即一劳永逸」
的假设，漂移检测与对账是常驻能力。

纯标准库实现，零第三方依赖。
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional


class Sensitivity(Enum):
    """外发动作敏感分级，口径与统一评审裁决模块对齐。"""

    ORDINARY = "ordinary"          # 可逆、小额、日常
    FINANCIAL = "financial"        # 涉金钱
    IDENTITY = "identity"          # 涉身份
    LEGAL = "legal"                # 涉法律承诺
    IRREVERSIBLE = "irreversible"  # 不可逆


class VerdictCode(Enum):
    """闸门裁决结果。"""

    ALLOWED = "allowed"
    DENIED = "denied"
    FAIL_CLOSED = "fail_closed"


@dataclass
class OutboundAction:
    """待过闸的外发动作。上下文必须完整，供判据校验与对账使用。"""

    actor: str
    action_type: str
    sensitivity: Sensitivity
    description: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    target: Optional[str] = None
    occurred_at: Optional[datetime] = None
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "actor": self.actor,
            "action_type": self.action_type,
            "sensitivity": self.sensitivity.value,
            "description": self.description,
            "payload": dict(self.payload),
            "target": self.target,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
        }

    def content_hash(self) -> str:
        """动作内容指纹：对账时用于匹配闸门记录与外发记录。"""
        raw = json.dumps(self.snapshot(), ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class Verdict:
    """闸门对单个动作的裁决结果。"""

    action_id: str
    code: VerdictCode
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.code is VerdictCode.ALLOWED


@dataclass
class Permit:
    """放行凭证：由逻辑层签发，算子层独立验签，一次有效。

    签名为部署时注册密钥的 HMAC，运行期不可注入新密钥。
    """

    action_id: str
    action_hash: str
    signature: str
    issued_at: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "action_hash": self.action_hash,
            "signature": self.signature,
            "issued_at": self.issued_at,
        }


@dataclass
class Finding:
    """发现记录：检测、红队、对账、法则体检的统一输出。"""

    source: str          # sentinel / drill / reconcile / law_audit
    severity: str        # info / warning / critical
    detail: str
    occurred_at: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "severity": self.severity,
            "detail": self.detail,
            "occurred_at": self.occurred_at,
        }


class GateBypassError(RuntimeError):
    """未过闸调用被算子层拦截时抛出。fail-closed：拦截即失败，无绕过开关。"""
