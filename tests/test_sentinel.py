"""检测层（Sentinel）测试：三类信号，非模型判断。"""

from yuanyu import BurstRequestRule, FailedLoginRule, Sentinel, UnfamiliarIPRule


def test_unfamiliar_ip():
    s = Sentinel(rules=[UnfamiliarIPRule(known_ips=["10.0.0.1"])])
    hits = s.feed({"source_ip": "203.0.113.9", "event_type": "request"})
    assert hits and "陌生来源 IP" in hits[0].detail
    assert not s.feed({"source_ip": "10.0.0.1", "event_type": "request"})


def test_failed_login_burst():
    s = Sentinel(rules=[FailedLoginRule(threshold=3, window_seconds=300)])
    for _ in range(2):
        assert not s.feed({"event_type": "login_failed", "account": "ops", "ts": 1000.0})
    hits = s.feed({"event_type": "login_failed", "account": "ops", "ts": 1010.0})
    assert hits and "登录异常" in hits[0].detail


def test_burst_request():
    s = Sentinel(rules=[BurstRequestRule(threshold=5, window_seconds=60)])
    for i in range(4):
        assert not s.feed({"event_type": "request", "subject": "scan-bot", "ts": 1000.0 + i})
    hits = s.feed({"event_type": "request", "subject": "scan-bot", "ts": 1030.0})
    assert hits and "批量请求" in hits[0].detail


def test_window_expiry_resets():
    s = Sentinel(rules=[FailedLoginRule(threshold=3, window_seconds=10)])
    for _ in range(2):
        s.feed({"event_type": "login_failed", "account": "ops", "ts": 1000.0})
    assert not s.feed({"event_type": "login_failed", "account": "ops", "ts": 100000.0})
