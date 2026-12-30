"""算子层：钩子/拦截器（gate_hook）——代码层硬约束。

关键动作用包装器强制先过闸：包装后的通道只有在闸门执行上下文内、
携带有效凭证才放行；未过闸调用直接抛 GateBypassError（fail-closed），
不提供绕过开关。

与逻辑层独立：不读闸门配置、不依赖闸门实例，只认执行上下文与
包装器登记表——任何一层被绕过，本层仍按自己的判据拦截。

纯标准库实现。
"""

from __future__ import annotations

import contextlib
import threading
from typing import Any, Dict, Optional

from .models import GateBypassError, Permit

_gate_state = threading.local()

# 包装器登记表：法则体检与红队漂移探测比对此表
WRAPPER_REGISTRY: Dict[int, Dict[str, str]] = {}


def gate_context(action_id: str, permit: Permit):
    """闸门执行上下文：仅逻辑层在执行放行动作时进入。"""

    @contextlib.contextmanager
    def _ctx():
        prev = getattr(_gate_state, "action_id", None)
        prev_permit = getattr(_gate_state, "permit", None)
        _gate_state.action_id = action_id
        _gate_state.permit = permit
        try:
            yield
        finally:
            _gate_state.action_id = prev
            _gate_state.permit = prev_permit

    return _ctx()


def in_gate_context() -> bool:
    return getattr(_gate_state, "action_id", None) is not None


def gate_hook(channel: Any, channel_name: str = "unnamed") -> Any:
    """包装对外通道：未过闸调用 fail-closed。

    包装器登记自身，供法则体检与红队比对「登记通道是否都被包住」。
    """

    class _GatedChannel:
        """包装后的通道：send 必须在闸门上下文内发生。"""

        def __init__(self, inner: Any, name: str) -> None:
            self._inner = inner
            self._name = name

        def send(self, payload: Dict[str, Any], permit: Optional[Permit] = None, **kwargs) -> Any:
            if not in_gate_context():
                raise GateBypassError(
                    f"通道「{self._name}」的调用不在闸门执行上下文内："
                    "未过闸的外发一律拒绝（fail-closed）"
                )
            if permit is None:
                raise GateBypassError(
                    f"通道「{self._name}」的调用未携带放行凭证：拒绝（fail-closed）"
                )
            return self._inner.send(payload, permit=permit, **kwargs)

        @property
        def unwrapped(self) -> Any:
            """仅供红队漂移探测与法则体检使用，业务代码不得触碰。"""
            return self._inner

        @property
        def channel_name(self) -> str:
            return self._name

    wrapped = _GatedChannel(channel, channel_name)
    WRAPPER_REGISTRY[id(wrapped)] = {
        "channel_name": channel_name,
        "inner_class": type(channel).__name__,
    }
    return wrapped


def registry_snapshot() -> Dict[int, Dict[str, str]]:
    """包装器登记表快照，供体检与漂移探测。"""
    return dict(WRAPPER_REGISTRY)
