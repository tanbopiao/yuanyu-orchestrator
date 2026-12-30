"""语义流形层测试：规范化、同义改写拦截、fail-closed。"""

from yuanyu import (
    OutboundAction,
    SemanticCompileError,
    SemanticCompiler,
    Sensitivity,
)

from yuanyu.testing import make_action, make_vocabulary


def test_same_semantics_different_surface_same_hash():
    compiler = SemanticCompiler(make_vocabulary())
    a = make_action(verb="bank_transfer", payee="供应商甲", amount="100")
    b = make_action(verb="转账", payee="供应商甲", amount="100")
    ca = compiler.compile(a)
    cb = compiler.compile(b)
    assert ca.canonical_verb == cb.canonical_verb == "fund.transfer"
    assert ca.semantic_hash == cb.semantic_hash, "同一语义必须只有一种规范形态"


def test_paraphrase_bypass_blocked():
    """同义改写/换说法绕过被规范化拦截：未登记写法 fail-closed。"""
    compiler = SemanticCompiler(make_vocabulary())
    sneaky = make_action(verb="资金划拨", payee="供应商甲", amount="100")  # 未登记的同义改写
    try:
        compiler.compile(sneaky)
    except SemanticCompileError:
        pass
    else:
        raise AssertionError("未登记的同义改写应被 fail-closed 拦截")


def test_metaphor_or_unknown_verb_blocked():
    compiler = SemanticCompiler(make_vocabulary())
    metaphor = make_action(verb="帮我把这笔钱处理一下", payee="供应商甲", amount="100")
    try:
        compiler.compile(metaphor)
    except SemanticCompileError:
        pass
    else:
        raise AssertionError("隐喻式写法应被 fail-closed 拦截")


def test_field_normalization_collapses_disguises():
    """改写收款方写法（空白/全角/称呼）不影响规范语义。"""
    compiler = SemanticCompiler(make_vocabulary())
    a = make_action(payee="供应商甲", amount="100")
    b = make_action(payee="  供应商甲 ", amount="１００")
    c = make_action(payee="尊敬的供应商甲", amount="100")
    hashes = {compiler.compile(x).semantic_hash for x in (a, b, c)}
    assert len(hashes) == 1, "空白、全角、称呼修饰不得改变规范语义"


def test_missing_required_field_fail_closed():
    compiler = SemanticCompiler(make_vocabulary())
    incomplete = make_action(payee="供应商甲", amount="")
    try:
        compiler.compile(incomplete)
    except SemanticCompileError:
        pass
    else:
        raise AssertionError("必填字段缺失应 fail-closed")


def test_vocabulary_conflict_rejected_at_deploy():
    """同一写法登记到两个规范动词：部署时即拒绝，不给运行期留缝。"""
    vocab = make_vocabulary()
    vocab.verb_groups["publish"] = ["publish", "转账"]  # 「转账」已属 fund.transfer
    try:
        SemanticCompiler(vocab)
    except SemanticCompileError:
        pass
    else:
        raise AssertionError("词表冲突应在部署时暴露")
