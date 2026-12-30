"""哈希链追加式日志：元御全层共用的事后可复算底账。

与统一评审裁决模块的 AppendOnlyLedger 同款模式、独立实现：
只有追加接口，任何历史条目被改动，复算即发现。
语义对账要求：日志记录规范语义（semantic_hash + canonical form），
同义改写无法让同一动作看起来像不同动作。

纯标准库实现。
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Dict, List, Optional


class LedgerTamperError(Exception):
    """日志复算发现断链或篡改。"""


class AppendOnlyLedger:
    """追加式哈希链日志。可选 JSONL 落盘，建议只备份不覆盖。"""

    def __init__(self, path: Optional[str] = None) -> None:
        self._path = path
        self._entries: List[Dict[str, Any]] = []
        self._chain_head: str = "GENESIS"
        if path:
            self._load()

    def _load(self) -> None:
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self._entries.append(json.loads(line))
            if self._entries:
                self._chain_head = self._entries[-1]["entry_hash"]
        except FileNotFoundError:
            pass

    def append(self, kind: str, payload: Dict[str, Any]) -> str:
        entry = {
            "seq": len(self._entries),
            "kind": kind,
            "payload": payload,
            "prev_hash": self._chain_head,
            "appended_at": datetime.now().isoformat(),
        }
        raw = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        entry_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        entry["entry_hash"] = entry_hash
        self._entries.append(entry)
        if self._path:
            with open(self._path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        self._chain_head = entry_hash
        return entry_hash

    def verify(self) -> List[str]:
        """复算整条链，返回发现的问题列表；空列表即链完整。"""
        problems: List[str] = []
        prev = "GENESIS"
        for entry in self._entries:
            expected = dict(entry)
            recorded_hash = expected.pop("entry_hash", None)
            raw = json.dumps(expected, ensure_ascii=False, sort_keys=True)
            recomputed = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if entry["prev_hash"] != prev:
                problems.append(f"第 {entry['seq']} 条：与前条哈希断链")
            if recorded_hash != recomputed:
                problems.append(f"第 {entry['seq']} 条：内容被篡改（复算不一致）")
            prev = recorded_hash or prev
        return problems

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)

    def find(self, kind: str, predicate=None) -> List[Dict[str, Any]]:
        result = []
        for entry in self._entries:
            if entry["kind"] != kind:
                continue
            if predicate is None or predicate(entry["payload"]):
                result.append(entry)
        return result
