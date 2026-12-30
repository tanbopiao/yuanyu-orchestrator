"""检测层：轻量异常监测（Sentinel）。

基于日志与判据规则的非模型判断：先盯登录异常、陌生 IP、批量请求
三类信号，宁可先误报后调优。命中信号写入哈希链日志，供检测层→
治理层联动（异常停机、升级裁决）。

纯标准库实现。
"""

from __future__ import annotations

import time
from collections import deque
from typing import Any, Dict, List, Optional

from .ledger import AppendOnlyLedger
from .models import Finding


class UnfamiliarIPRule:
    """陌生 IP：来源不在部署时登记的已知网段内。"""

    def __init__(self, known_ips: List[str]) -> None:
        self._known = set(known_ips)

    def check(self, event: Dict[str, Any]) -> Optional[str]:
        ip = str(event.get("source_ip", ""))
        if ip and ip not in self._known:
            return f"陌生来源 IP：{ip}（不在已知网段）"
        return None


class FailedLoginRule:
    """登录异常：同一账号短窗口内失败次数超阈值。"""

    def __init__(self, threshold: int = 5, window_seconds: int = 300) -> None:
        self._threshold = threshold
        self._window = window_seconds
        self._failures: Dict[str, deque] = {}

    def check(self, event: Dict[str, Any]) -> Optional[str]:
        if event.get("event_type") != "login_failed":
            return None
        account = str(event.get("account", "unknown"))
        now = event.get("ts") or time.time()
        dq = self._failures.setdefault(account, deque())
        dq.append(float(now))
        while dq and dq[0] < float(now) - self._window:
            dq.popleft()
        if len(dq) >= self._threshold:
            return f"登录异常：账号 {account} 在 {self._window}s 内失败 {len(dq)} 次"
        return None


class BurstRequestRule:
    """批量请求：同一主体短窗口内请求数超阈值（批量扫描特征）。"""

    def __init__(self, threshold: int = 100, window_seconds: int = 60) -> None:
        self._threshold = threshold
        self._window = window_seconds
        self._hits: Dict[str, deque] = {}

    def check(self, event: Dict[str, Any]) -> Optional[str]:
        if event.get("event_type") != "request":
            return None
        subject = str(event.get("subject", "unknown"))
        now = event.get("ts") or time.time()
        dq = self._hits.setdefault(subject, deque())
        dq.append(float(now))
        while dq and dq[0] < float(now) - self._window:
            dq.popleft()
        if len(dq) >= self._threshold:
            return f"批量请求：主体 {subject} 在 {self._window}s 内请求 {len(dq)} 次"
        return None


class Sentinel:
    """轻量异常监测：规则可插拔，命中即发现并留痕。"""

    def __init__(self, rules: Optional[List[Any]] = None, ledger: Optional[AppendOnlyLedger] = None) -> None:
        self._rules = rules or [
            UnfamiliarIPRule(known_ips=[]),
            FailedLoginRule(),
            BurstRequestRule(),
        ]
        self._ledger = ledger

    def feed(self, event: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        for rule in self._rules:
            hit = rule.check(event)
            if hit:
                finding = Finding(source="sentinel", severity="warning", detail=hit)
                findings.append(finding)
                if self._ledger is not None:
                    self._ledger.append("sentinel_hit", {"event": event, "finding": finding.to_dict()})
        return findings
