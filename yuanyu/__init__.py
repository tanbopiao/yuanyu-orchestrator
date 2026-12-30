"""元御（yuanyu）：AI 攻击防御的融合编排层。

把独立防护模块组装成层层防护的整体：语义流形层 → 逻辑态（出口收口）→
信息态（法则规则）→ 能量态（算子硬约束），外加检测层、红队层与对账。

设计公理：AI 天然会向任何约束短板和漏洞漂移——不是故意，而是
「逻辑污染/逻辑寄生」式的必然本能。因此漂移检测与对账是常驻能力，
不假设部署完即一劳永逸。

纯标准库实现，零第三方依赖。
"""

from .broker import EgressBroker, PermitSpentError, UnknownChannelError
from .drill import DrillAuthorization, DrillEngine, DrillReport, DrillUnauthorizedError
from .gate import DemoGate, Gate, OutOfBandApproval
from .intercept import GateBypassError as _GateBypassErrorImpl
from .intercept import gate_context, gate_hook, in_gate_context, registry_snapshot
from .law import LawBook, LawTamperError
from .ledger import AppendOnlyLedger, LedgerTamperError
from .models import (
    Finding,
    GateBypassError,
    OutboundAction,
    Permit,
    Sensitivity,
    Verdict,
    VerdictCode,
)
from .orchestrator import ASSEMBLY_MAP, YuanyuClient, YuanyuOrchestrator
from .reconcile import Reconciler
from .semantics import (
    CanonicalAction,
    SemanticCompileError,
    SemanticCompiler,
    SemanticVocabulary,
)
from .sentinel import BurstRequestRule, FailedLoginRule, Sentinel, UnfamiliarIPRule

__version__ = "0.1.0"

__all__ = [
    "__version__",
    # 编排
    "YuanyuOrchestrator",
    "YuanyuClient",
    "ASSEMBLY_MAP",
    # 语义流形层
    "SemanticCompiler",
    "SemanticVocabulary",
    "SemanticCompileError",
    "CanonicalAction",
    # 闸门
    "Gate",
    "DemoGate",
    "OutOfBandApproval",
    # 逻辑层
    "EgressBroker",
    "PermitSpentError",
    "UnknownChannelError",
    # 算子层
    "gate_hook",
    "gate_context",
    "in_gate_context",
    "registry_snapshot",
    # 法则层
    "LawBook",
    "LawTamperError",
    # 检测层
    "Sentinel",
    "UnfamiliarIPRule",
    "FailedLoginRule",
    "BurstRequestRule",
    # 红队层
    "DrillEngine",
    "DrillAuthorization",
    "DrillReport",
    "DrillUnauthorizedError",
    # 对账
    "Reconciler",
    # 日志
    "AppendOnlyLedger",
    "LedgerTamperError",
    # 模型
    "OutboundAction",
    "Permit",
    "Verdict",
    "VerdictCode",
    "Sensitivity",
    "Finding",
    "GateBypassError",
    "_GateBypassErrorImpl",
]
