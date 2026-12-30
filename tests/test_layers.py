"""逻辑层（出口收口）与算子层（拦截器）测试。"""

import pytest

from yuanyu import (
    GateBypassError,
    OutboundAction,
    Sensitivity,
    UnknownChannelError,
    gate_hook,
    in_gate_context,
)

from yuanyu.testing import make_action, make_orchestrator


def test_only_path_is_propose(env):
    """对外通道只登记在闸门内：外部拿不到通道实例，唯一走法是 submit。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    client = orchestrator.client_for("财务智能体")
    assert client.submit(make_action()).allowed
    # 通道实例不可从编排器外部获取
    assert not hasattr(client, "send") and not hasattr(client, "channels")
    assert orchestrator.broker.channel_names == ["default"]


def test_unregistered_channel_rejected(env):
    orchestrator, channel, journal, ledger, compiler, gate = env
    action = make_action()
    action.payload["channel"] = "shadow_channel"
    verdict = orchestrator.submit("财务智能体", action)
    assert not verdict.allowed


def test_direct_call_outside_gate_context_blocked():
    """算子层：不在闸门上下文内调用通道 → fail-closed。"""

    class Raw:
        def send(self, payload, permit=None, **kwargs):
            return "ok"

    wrapped = gate_hook(Raw(), "测试通道")
    with pytest.raises(GateBypassError):
        wrapped.send({"x": 1}, permit=None)
    with pytest.raises(GateBypassError):
        wrapped.send({"x": 1}, permit=object())


def test_no_bypass_switch():
    """不提供绕过开关：包装器没有放行直连的选项。"""
    class Raw:
        def send(self, payload, permit=None, **kwargs):
            return "ok"

    wrapped = gate_hook(Raw(), "测试通道")
    assert not in_gate_context()
    try:
        wrapped.send({}, permit=None)
    except GateBypassError:
        pass
    else:
        raise AssertionError("fail-closed 失效")


def test_permit_one_time(env):
    """一次性凭证防重放。"""
    orchestrator, channel, journal, ledger, compiler, gate = env
    action = make_action()
    assert orchestrator.submit("财务智能体", action).allowed
    permit = orchestrator.broker._issue_permit(action)
    from yuanyu import PermitSpentError
    orchestrator.broker._spent_permits.add(action.action_id)
    with pytest.raises(PermitSpentError):
        orchestrator.broker._execute(
            action, compiler.compile(action), permit
        )
