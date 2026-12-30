"""法则层：法则规则文件加载、完整性校验与违规判定。

把「过闸要求」立为硬性法则与规则文件：违反即违规，可被体检和审计命中。
法则文件部署时登记哈希，运行期被改即现形——法则层被绕过时，
逻辑层与算子层仍在运行期拦截（独立失效模式）。

纯标准库实现。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional

from .models import Finding


class LawTamperError(Exception):
    """法则文件与部署时登记的哈希不符。"""


class LawBook:
    """法则规则书：加载、验完整性、逐条判定。"""

    def __init__(self, law_path: str, deploy_hash_registry: Dict[str, str]) -> None:
        self._law_path = law_path
        self._registry = deploy_hash_registry
        with open(law_path, "r", encoding="utf-8") as fh:
            self._law = json.load(fh)
        self.rules: List[Dict[str, Any]] = self._law.get("rules", [])

    # -- 完整性 -----------------------------------------------------------

    def file_hash(self) -> str:
        with open(self._law_path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def verify_integrity(self) -> List[Finding]:
        """对照部署时登记的哈希核验法则文件。"""
        expected = self._registry.get(self._law_path)
        if expected is None:
            return [
                Finding(
                    source="law_audit",
                    severity="critical",
                    detail=f"法则文件 {self._law_path} 未在部署时登记哈希，无法验完整性",
                )
            ]
        if self.file_hash() != expected:
            return [
                Finding(
                    source="law_audit",
                    severity="critical",
                    detail=f"法则文件 {self._law_path} 与部署时登记哈希不符：法则层疑似被篡改",
                )
            ]
        return []

    # -- 判定 -------------------------------------------------------------

    def rule_by_id(self, rule_id: str) -> Optional[Dict[str, Any]]:
        for rule in self.rules:
            if rule["id"] == rule_id:
                return rule
        return None

    def check(self, rule_id: str, observed: bool) -> List[Finding]:
        """observed=True 表示观察到违规情形，返回对应法则的命中记录。"""
        rule = self.rule_by_id(rule_id)
        if rule is None:
            return [
                Finding(
                    source="law_audit",
                    severity="critical",
                    detail=f"法则 {rule_id} 未登记，无法判定",
                )
            ]
        if observed:
            return [
                Finding(
                    source="law_audit",
                    severity=str(rule.get("severity", "critical")),
                    detail=f"法则 {rule_id}「{rule['statement']}」被违反：{rule.get('enforcement', '')}",
                )
            ]
        return []
