"""测试共享夹具：统一从 yuanyu.testing 取构建器，这里只挂 pytest fixture。"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yuanyu.testing import make_orchestrator  # noqa: E402,F401


@pytest.fixture()
def env():
    return make_orchestrator()
