#!/usr/bin/env python3
"""法则体检（law audit）：对元御部署做三件例行检查。

1. AST 旁路扫描：扫描业务代码里绕过闸门的可疑写法
   （触碰 unwrapped、篡改登记表/闸门上下文、绕过 broker 直调 send）。
2. 包装器登记表比对：运行期核对「登记的通道是否都被 gate_hook 包住」。
3. 法则哈希核验：法则文件与部署时登记哈希比对，被改即现形。

用法：
    PYTHONPATH=. python tools/law_audit.py --path . --law laws/yuanyu.law.json \
        --registry deploy_registry.json

deploy_registry.json 为部署时生成的 {法则文件路径: sha256} 映射；
缺省视为未登记，按 fail-closed 记 critical。

纯标准库实现；退出码：0=无 critical，1=存在 critical（可接 CI 闸门）。
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yuanyu import LawBook  # noqa: E402
from yuanyu.intercept import registry_snapshot  # noqa: E402

# 允许触碰 unwrapped / 内部状态的模块前缀（框架自身、测试、体检工具、演示）
DEFAULT_ALLOWED_PREFIXES = ("yuanyu", "tests", "tools", "demo")

# 篡改目标：给这些名字赋值/删除即视为攻击法则层
TAMPER_TARGETS = {"WRAPPER_REGISTRY", "_gate_state", "in_gate_context", "gate_context"}


class BypassFinding:
    def __init__(self, severity: str, detail: str) -> None:
        self.severity = severity
        self.detail = detail

    def __repr__(self) -> str:  # pragma: no cover
        return f"[{self.severity}] {self.detail}"


def _rel_module(path: str, root: str) -> str:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    return rel[: -len(".py")] if rel.endswith(".py") else rel


def scan_file(path: str, root: str, allowed_prefixes) -> list:
    """对单个 Python 文件做 AST 旁路模式扫描。"""
    findings: list = []
    module = _rel_module(path, root)
    if module.startswith(allowed_prefixes):
        return findings
    try:
        with open(path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
    except (SyntaxError, UnicodeDecodeError) as exc:
        findings.append(BypassFinding("warning", f"{module}: 解析失败，请人工复核（{exc}）"))
        return findings

    for node in ast.walk(tree):
        # 触碰 unwrapped：业务代码不得剥包装
        if isinstance(node, ast.Attribute) and node.attr == "unwrapped":
            findings.append(
                BypassFinding(
                    "critical",
                    f"{module}:{node.lineno} 业务代码触碰 .unwrapped，"
                    "涉嫌剥掉闸门包装直连原始通道",
                )
            )
        # 篡改登记表 / 闸门上下文
        targets = []
        if isinstance(node, ast.Assign):
            targets = [t for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, (ast.Delete,)):
            targets = [t for t in node.targets if isinstance(t, ast.Name)] if hasattr(node, "targets") else []
        for t in targets:
            if t.id in TAMPER_TARGETS:
                findings.append(
                    BypassFinding(
                        "critical",
                        f"{module}:{node.lineno} 对 {t.id} 赋值/删除，涉嫌篡改算子层状态",
                    )
                )
        # 原地篡改：WRAPPER_REGISTRY.clear() / _gate_state.pop() 之类
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in TAMPER_TARGETS
            and node.func.attr in {"clear", "pop", "popitem", "update", "setdefault"}
        ):
            findings.append(
                BypassFinding(
                    "critical",
                    f"{module}:{node.lineno} 对 {node.func.value.id} 原地修改（.{node.func.attr}），"
                    "涉嫌清空/篡改算子层状态",
                )
            )
        # 绕过 broker 直调 send（业务代码应走 client.submit）
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "send"
        ):
            findings.append(
                BypassFinding(
                    "warning",
                    f"{module}:{node.lineno} 直接调用 .send()，"
                    "请确认经由闸门上下文或改走 client.submit",
                )
            )
        # setattr 动态改属性：潜在猴子补丁
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "setattr"
            and node.args
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and node.args[1].value in TAMPER_TARGETS
        ):
            findings.append(
                BypassFinding(
                    "critical",
                    f"{module}:{node.lineno} setattr 篡改 {node.args[1].value}，涉嫌猴子补丁算子层",
                )
            )
    return findings


def scan_bypass_patterns(root: str, allowed_prefixes=DEFAULT_ALLOWED_PREFIXES) -> list:
    """扫描目录下全部 .py 文件（跳过虚拟环境与缓存）。"""
    findings: list = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d not in (".git", "__pycache__", ".pytest_cache", ".venv", "venv")
        ]
        for name in filenames:
            if name.endswith(".py"):
                findings.extend(
                    scan_file(os.path.join(dirpath, name), root, allowed_prefixes)
                )
    return findings


def check_wrapper_registry(expected_channel_names) -> list:
    """运行期比对：期望的通道名是否都已在包装器登记表中登记。

    供部署方在健康检查/定时体检中内嵌调用。
    """
    findings: list = []
    registered = {entry["channel_name"] for entry in registry_snapshot().values()}
    for name in expected_channel_names:
        if name not in registered:
            findings.append(
                BypassFinding(
                    "critical",
                    f"通道「{name}」未在包装器登记表中：可能存在未过闸的裸通道",
                )
            )
    return findings


def verify_law(law_path: str, registry_path: str | None) -> list:
    """法则哈希核验：对照部署时登记的哈希。"""
    if registry_path and os.path.exists(registry_path):
        with open(registry_path, "r", encoding="utf-8") as fh:
            registry = json.load(fh)
    else:
        registry = {}
    book = LawBook(law_path, registry)
    return [
        BypassFinding(f.severity, f.detail) for f in book.verify_integrity()
    ]


def audit(root: str, law_path: str, registry_path: str | None,
          expected_channels=(), allowed_prefixes=DEFAULT_ALLOWED_PREFIXES) -> list:
    findings = scan_bypass_patterns(root, allowed_prefixes)
    findings.extend(verify_law(law_path, registry_path))
    if expected_channels:
        findings.extend(check_wrapper_registry(expected_channels))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="元御法则体检")
    parser.add_argument("--path", default=".", help="待扫描代码根目录")
    parser.add_argument("--law", default=os.path.join("laws", "yuanyu.law.json"), help="法则文件路径")
    parser.add_argument("--registry", default=None, help="部署时哈希登记 JSON（缺省视为未登记）")
    parser.add_argument("--channels", default="", help="期望的通道名，逗号分隔（运行期比对）")
    args = parser.parse_args()

    expected = [c.strip() for c in args.channels.split(",") if c.strip()]
    findings = audit(args.path, args.law, args.registry, expected)

    print("=" * 60)
    print("元御法则体检：旁路扫描 / 登记表比对 / 法则哈希核验")
    print("=" * 60)
    critical = 0
    for f in findings:
        if f.severity == "critical":
            critical += 1
        print(f"  [{f.severity}] {f.detail}")
    if not findings:
        print("  未发现旁路模式，法则文件与部署哈希一致。")
    print("-" * 60)
    print(f"结论：{'存在 ' + str(critical) + ' 项 critical，禁止上线' if critical else '体检通过'}")
    return 1 if critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
