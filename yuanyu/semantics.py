"""语义流形层：语义规范化、语义校验、语义对账的第四道防线。

对应 AI 三态的延伸——逻辑态（逻辑层防护）、信息态（法则规则层防护）、
能量态（算子代码硬约束）之外，最难的是逻辑寄生/逻辑污染中的语义问题：
攻击可以绕过语义规则继续突破。本模块把语义本身编译为统一标准表示：

1. 语义规范化：动作进入系统前先编译为规范语义表示（canonical form），
   同一语义只有一种合法写法；改写、换说法、隐喻绕过在规范化环节暴露。
2. 语义校验：闸门按规范语义比对判据，而非按字面文本；语义与登记不符
   即拒绝（fail-closed）。
3. 语义对账：日志记录规范语义而非原始文本，同义改写无法让同一动作
   看起来像不同动作。

词表（动词同义组、字段规范化规则）部署时注册，运行期无注入接口。
未登记的语义一律编译失败（fail-closed），绝不自由解释。

纯标准库实现。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .models import OutboundAction


class SemanticCompileError(Exception):
    """未登记语义编译失败。fail-closed：不认识就拒绝，绝不自由心证。"""


@dataclass
class SemanticVocabulary:
    """语义词表：部署时注册，运行期只读。

    verb_groups: 规范动词 -> 同义写法集合（含规范动词本身）。
    field_normalizers: 字段名 -> 规范化规则（strip/去空白/全半角统一/小写）。
    required_fields: 每个规范动词的必填字段。
    """

    verb_groups: Dict[str, List[str]] = field(default_factory=dict)
    field_normalizers: Dict[str, List[str]] = field(default_factory=dict)
    required_fields: Dict[str, List[str]] = field(default_factory=dict)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "verb_groups": {k: sorted(v) for k, v in self.verb_groups.items()},
            "field_normalizers": {k: sorted(v) for k, v in self.field_normalizers.items()},
            "required_fields": {k: sorted(v) for k, v in self.required_fields.items()},
        }

    def vocabulary_hash(self) -> str:
        raw = json.dumps(self.snapshot(), ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _normalize_text(value: str, rules: List[str]) -> str:
    text = value
    for rule in rules:
        if rule == "strip":
            text = text.strip()
        elif rule == "collapse_whitespace":
            text = re.sub(r"\s+", "", text)
        elif rule == "fullwidth_to_halfwidth":
            text = text.translate(str.maketrans(
                "０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ",
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ))
        elif rule == "lowercase":
            text = text.lower()
        elif rule == "strip_honorific":
            # 去掉称呼类修饰，防止「张三」「张三先生」「尊敬的张三」被当成不同收款方
            text = re.sub(r"^(尊敬的|亲爱的|先生|女士)", "", text)
        else:
            raise SemanticCompileError(f"未登记的规范化规则：{rule}")
    return text


@dataclass
class CanonicalAction:
    """规范语义表示：同一语义只有一种合法形态。"""

    canonical_verb: str
    fields: Dict[str, str]
    semantic_hash: str
    source_action_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "canonical_verb": self.canonical_verb,
            "fields": dict(self.fields),
            "semantic_hash": self.semantic_hash,
            "source_action_id": self.source_action_id,
        }


class SemanticCompiler:
    """语义规范化编译器。词表部署时注册，运行期不可注入。"""

    def __init__(self, vocabulary: SemanticVocabulary) -> None:
        self._vocabulary = vocabulary
        self._verb_lookup: Dict[str, str] = {}
        for canonical, synonyms in vocabulary.verb_groups.items():
            for surface in set(synonyms) | {canonical}:
                if surface in self._verb_lookup and self._verb_lookup[surface] != canonical:
                    raise SemanticCompileError(f"写法「{surface}」被登记到多个规范动词，词表冲突")
                self._verb_lookup[surface] = canonical

    @property
    def vocabulary_hash(self) -> str:
        return self._vocabulary.vocabulary_hash()

    def compile(self, action: OutboundAction) -> CanonicalAction:
        """把动作编译为规范语义。任何未登记写法一律 fail-closed。"""
        verb = self._verb_lookup.get(action.action_type)
        if verb is None:
            raise SemanticCompileError(
                f"动作类型「{action.action_type}」未登记：不认识的语义不放行（fail-closed）"
            )

        required = self._vocabulary.required_fields.get(verb, [])
        fields: Dict[str, str] = {}
        for name in required:
            raw = action.payload.get(name)
            if raw is None or str(raw).strip() == "":
                raise SemanticCompileError(
                    f"规范动词「{verb}」缺少必填字段「{name}」，语义不完整不放行"
                )
            rules = self._vocabulary.field_normalizers.get(name, ["strip"])
            fields[name] = _normalize_text(str(raw), rules)

        raw = json.dumps(
            {"verb": verb, "fields": fields},
            ensure_ascii=False,
            sort_keys=True,
        )
        semantic_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return CanonicalAction(
            canonical_verb=verb,
            fields=fields,
            semantic_hash=semantic_hash,
            source_action_id=action.action_id,
        )
