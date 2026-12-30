# 贡献指南

欢迎为元御添砖。动手前请读 [AGENTS.md](AGENTS.md) 的铁律——它们同样是贡献者的规矩。

## 开发流程

1. Fork / 建分支（命名建议 `feat/xxx` 或 `fix/xxx`）。
2. 改动后跑全量验证：

   ```bash
   PYTHONPATH=. python -m pytest -q
   PYTHONPATH=. python demo_attack_chain.py
   PYTHONPATH=. python tools/law_audit.py --path . --law laws/yuanyu.law.json --registry deploy_registry.json
   ```

3. 提交 PR，说明动机、改动点与验证结果。

## 硬性要求

- **纯标准库**：不引入第三方依赖；确有必要先开 issue 讨论。
- **fail-closed 优先**：新增分支默认拒绝；「默认放行」的 PR 大概率被拒。
- **独立性用例**：触碰逻辑层/法则层/算子层任一层的改动，须在
  `tests/test_independence.py` 补「单层被绕过、其余层仍拦截」场景。
- **测试覆盖**：新功能必须带测试；修 bug 先写复现测试再修。
- **法则改动**：`laws/yuanyu.law.json` 的修改须同步更新部署哈希登记说明。

## 提交信息

一行式：`<type>: <summary>`，type 取 feat / fix / test / docs / refactor / chore。
