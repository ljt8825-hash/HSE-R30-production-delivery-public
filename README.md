# HSE-R30 生产主线独立交付快照（公开只读审查）

本仓库用于让独立审核方读取 HSE-R30 统一代码候选的完整应用源码、变更补丁、统一报告、生产准入门禁表与原始证据。  
本仓库是审查交付快照，**不是生产部署仓库，也不代表生产 READY**。

## 代码与文档坐标

- R30 代码分支：`integration/hse-r30-production-candidate`
- R30 HEAD：`f06df07c9b6e2762665f9cf76350ea3ffea42c64`
- R30 Tree：`0a0ae1613603929582d7e18f0fc9685077572ef8`
- R30 Parent：`70995755c884ec878d6bfdde145368c3e014eff3`（R29 统一候选）
- R29 基线：HEAD `70995755c884ec878d6bfdde145368c3e014eff3` / Tree `7b6db1d6a12153998e530ca2dc74865d4900e9b8` / Parent `f4d0d0155f7b6c01ecb318b6b9dd8333a669bab1`
- 文档分支：`docs/hse-r30-closure`（已推送至私有 `ljt8825-hash/HSE`，远端回读以 `git ls-remote`/GitHub API 回执为准）
- 私有仓库 `ljt8825-hash/HSE` 的 R30 代码候选分支因 OAuth token 缺少 `workflow` scope 被 GitHub 拒绝，未强推、未伪造；证据见 `evidence/r30/ci/r30-private-code-push-attempt.log`。

## 目录说明

| 路径 | 内容 |
|---|---|
| `server/`、`安全看板vben/`、`grid-mobile-cloudflare/`、`miniprogram/`、`scripts/`、`sql/`、`deploy/`、`tools/`、`performance/`、`security/`、根启动脚本与配置 | 最终 R30 代码候选的完整应用源码快照（来自代码 HEAD `f06df07c...`） |
| `ci-workflows-reference/.github/` | 原 `.github` 内容参考副本（为避免 OAuth App 无 `workflow` scope 被拒，未放在原路径；内容与代码 HEAD 一致） |
| `reports/` | `HSE-R30-FINAL-REPORT.md`、`HSE-R30-PRODUCTION-GATE-MATRIX.md` |
| `release/` | `HSE-R30-MANIFEST.json`、`HSE-R30-SHA256SUMS.txt`、`HSE-R30-REMOTE-VERIFICATION.json`（远端回读验证） |
| `patches/R30-CODE-vs-R29.diff` | 相对 R29 的变更补丁（用于审查，不保证直接 `git apply`） |
| `evidence/r30/` | R30 原始日志、主表 E2E/配置 fail-closed/PG 断库结果、PC/H5 回归 JSON、小程序构建日志、六 workflow 静态核对、公开仓库扫描结果、CI 外部依赖证明、部署门禁、备份恢复报告与 SHA256 |
| `evidence/r29/` | 引用的 R29 历史凭据暴露面审计、R29 基线复核、私有仓库推送阻断日志 |

## 交付结论摘要

- 最终状态：`PASS_WITH_GAPS`；生产准入：`NOT_READY`；等待 ChatGPT 独立源码审核，不自行宣布生产 READY。
- WP-A 唯一主表锁定：`public.hazards` 为唯一正式隐患业务主表；`hazard_record` 配置/空配置 fail-closed 403；统一写/读/附件/版本/提醒不跨表；PG 故障 503 不回退飞书/内存；回归证据见 `evidence/r30/master-table-e2e/`、`config-failclosed/`、`pg-fail-closed/`。
- WP-B 全仓库凭据治理：扫描 7048 文件、0 findings；测试 62/62；当前树 154 文件脱敏；当前树有效硬编码凭据 0；历史 Git 字面量未重写；**生产凭据实际轮换与旧凭据失效验证未执行**（`NOT_EXECUTED_EXTERNAL_DEPENDENCY`）。
- WP-C 三端回归：PC 统一闭环（hazardId=4448）与五项操作（hazardId=4449）通过；H5 部署副本 19 文件同步、浏览器 E2E（hazardId=4451）通过；微信小程序仓库 `tsc` exit 0、开发者工具 `preview` 成功（426.5 KB/436772 Byte），**真机扫码未验证**（外部技术依赖）。
- WP-D：六个 workflow 与 R26 修复后值一致；私有候选分支推送/Actions 真实运行受 `workflow` scope/计费阻断（`EXTERNAL_TECHNICAL_DEPENDENCY`）；R30 独立备份 SHA256 `ca1d7b89b5b1f6c81789f0d7a01b7c1901c31a05fdca5c39ef40ad7e48158778` 在独立恢复库 `test_hse_r30_restore_01` 验证通过（389 表、5 张核心表完全一致）。
- 未执行：生产部署、操作 `safety_dashboard`、正式迁移、修改生产配置/密钥/账户；正式迁移需先提交方案/DDL/备份/回滚并获项目所有者授权。

## 校验与边界

- `release/HSE-R30-SHA256SUMS.txt` 记录本仓库全部交付文件（除该 SHA256SUMS 文件自身与远端回读文件外）的 SHA256；`release/HSE-R30-MANIFEST.json` 记录候选坐标、文件数与源码一致性摘要；`release/HSE-R30-REMOTE-VERIFICATION.json` 记录逐文件 Blob SHA/大小/SHA256 的远端回读验证结果。
- 公开仓库中未包含隔离数据库备份 dump（含测试账号口令哈希）；dump 大小 11,369,381 bytes 与 SHA256 见 `evidence/r30/backup/r30-restore-report.json` 与 `evidence/r30/backup/r30-e2e.dump.sha256`。
- 未修改 `main`、未操作历史 PR #7、未强推、未重写 Git 历史；所有测试均在隔离 PostgreSQL `test_hse_r27_e2e_01` / `test_hse_r30_restore_01` 与本地测试 Express 上执行，不代表生产上线。