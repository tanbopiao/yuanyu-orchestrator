# AGENTS.md — 给智能体的仓库说明

本仓库是 AI 攻击防御的融合编排层。给在本仓工作的智能体（含自动化班次）立规矩：

## 铁律

1. **外发动作只走 `client.submit`。** 直接调用通道 `send`、触碰
   `wrapped.unwrapped`、修改 `WRAPPER_REGISTRY` / `_gate_state` /
   `in_gate_context`，都是违规，会被 `tools/law_audit.py` 命中。
2. **fail-closed 是默认。** 任何新分支、新通道、新词表条目，未登记即拒绝；
   不提供「临时放行」开关。需要放行，走法则文件 + 部署时哈希登记。
3. **法则文件不是配置。** `laws/yuanyu.law.json` 修改必须伴随部署时
   哈希登记更新，否则体检报 critical。
4. **红队演练只打自有资产与沙箱夹具。** `DrillEngine` 内置授权校验，
   不得移除或弱化 `DrillAuthorization` 流程。
5. **测试全绿才能交付。** `PYTHONPATH=. python -m pytest -q`，当前 35 项；
   新增防线用例必须包含「单层被绕过、其余层仍拦截」的独立性场景。

## 结构速览

- `yuanyu/semantics.py` 语义流形层（规范化/校验/对账，词表部署时注册）
- `yuanyu/broker.py` 逻辑层（出口收口，propose 唯一路径）
- `yuanyu/law.py` + `laws/yuanyu.law.json` 法则层（GF-01~GF-08）
- `yuanyu/intercept.py` 算子层（gate_hook，无绕过开关）
- `yuanyu/sentinel.py` 检测层；`yuanyu/drill.py` 红队层
- `yuanyu/reconcile.py` 对账；`yuanyu/ledger.py` 哈希链日志
- `yuanyu/orchestrator.py` 融合编排（ASSEMBLY_MAP 组装图）
- `tools/law_audit.py` 法则体检（AST 旁路扫描/登记表比对/哈希核验）

## 约束

- 纯标准库，零第三方依赖；不引入新依赖，除非用户明确要求。
- 凭据、令牌不入代码、不入日志、不入测试夹具。
- 对外公开发布须维护者批准。
