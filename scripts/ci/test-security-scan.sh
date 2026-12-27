#!/usr/bin/env bash
# Repeatable tests for CI security scan shell logic and audit gate.
# R30 WP-B: full-workspace scanner tests (positive / reverse / missing root / execution failure / result write failure / docs-tests-acceptance coverage).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCAN="$ROOT/scripts/ci/security-scan.sh"
AUDIT="$ROOT/scripts/ci/audit-gate.mjs"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
check() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    echo "ok - $name (exit=$actual)"
    PASS=$((PASS + 1))
  else
    echo "not ok - $name (expected=$expected actual=$actual)"
    FAIL=$((FAIL + 1))
  fi
}

# 动态生成高熵假值用于正向测试；测试脚本源码本身不包含完整凭据字面量。
fake_secret() {
  printf 'K9zA%s' "$(printf 'Q7mX%.0s' {1..3})"
}
fake_token() {
  printf 'ghp_%s' "$(printf 'Q%.0s' {1..36})"
}

REQUIRED_ROOTS=(
  "server"
  "安全看板vben/apps/web-naive/src"
  "grid-mobile-cloudflare/worker"
  "grid-mobile-cloudflare/frontend"
  "grid-mobile-cloudflare/_pages_deploy"
  "grid-mobile-cloudflare/pages"
  "miniprogram"
)

new_ws() {
  local ws="$TMP/$1"
  rm -rf "$ws"
  for r in "${REQUIRED_ROOTS[@]}"; do
    mkdir -p "$ws/$r"
    printf '%s\n' 'console.log("R30 benign fixture");' > "$ws/$r/__r30_clean__.js"
  done
  echo "$ws"
}

plant_assign() {
  local file="$1" key="${2:-api_key}" val="${3:-$(fake_secret)}"
  mkdir -p "$(dirname "$file")"
  printf 'const %s = "%s";\n' "$key" "$val" > "$file"
}

# 1. no findings, command succeeds
ws=$(new_ws clean)
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: no findings" 0 "$rc"
[ -f "$ws/security/scans/secret-scan-results.txt" ] && grep -q 'No findings' "$ws/security/scans/secret-scan-results.txt" && check "secret-scan: clean output file" 0 0 || check "secret-scan: clean output file" 0 1

# 2. findings detected in server
ws=$(new_ws hit); plant_assign "$ws/server/app.js" api_key
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: findings" 1 "$rc"
grep -q 'server/app.js' "$ws/security/scans/secret-scan-results.txt" && check "secret-scan: records finding path" 0 0 || check "secret-scan: records finding path" 0 1

# 3. coverage: each of the seven required roots must be scanned and report a finding
for r in "${REQUIRED_ROOTS[@]}"; do
  ws=$(new_ws "cov_$(echo "$r" | tr '/ ' '__')")
  probe="$ws/$r/__r30_probe__.js"
  plant_assign "$probe" api_key
  bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
  check "secret-scan coverage root=$r" 1 "$rc"
  if grep -qF "$r/__r30_probe__.js" "$ws/security/scans/secret-scan-results.txt"; then
    echo "coverage-ok root=$r file=$r/__r30_probe__.js exit=1"
    PASS=$((PASS + 1))
  else
    echo "coverage-fail root=$r file=$r/__r30_probe__.js not reported"
    FAIL=$((FAIL + 1))
  fi
done

# 4. required scan root missing -> execution failure (must never be clean)
ws=$(new_ws broken_server); rm -rf "$ws/server"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: missing required server root" 2 "$rc"
ws=$(new_ws broken_h5); rm -rf "$ws/grid-mobile-cloudflare/_pages_deploy"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: missing required H5 _pages_deploy root" 2 "$rc"
ws=$(new_ws broken_mp); rm -rf "$ws/miniprogram"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: missing required miniprogram root" 2 "$rc"

# 5. generated directories are excluded
ws=$(new_ws generated); mkdir -p "$ws/server/node_modules" "$ws/grid-mobile-cloudflare/frontend/dist" "$ws/miniprogram/miniprogram_npm" "$ws/server/coverage" "$ws/server/build"
plant_assign "$ws/server/node_modules/gen.js"
plant_assign "$ws/grid-mobile-cloudflare/frontend/dist/gen.js"
plant_assign "$ws/miniprogram/miniprogram_npm/gen.js"
plant_assign "$ws/server/coverage/gen.js"
plant_assign "$ws/server/build/gen.js"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: excludes node_modules/dist/miniprogram_npm/coverage/build" 0 "$rc"

# 6. result directory absent -> created inside workspace
ws=$(new_ws nodir); rm -rf "$ws/security"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: creates missing result directory" 0 "$rc"
[ -d "$ws/security/scans" ] && check "secret-scan: result directory exists" 0 0 || check "secret-scan: result directory exists" 0 1

# 7. result directory cannot be created (security is a file)
ws=$(new_ws nodirfail); echo x > "$ws/security"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: result directory creation failure" 2 "$rc"

# 8. result file write failure (result path is a directory)
ws=$(new_ws writefail); mkdir -p "$ws/security/scans/secret-scan-results.txt"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan: output file write failure" 2 "$rc"

# 9. npm audit: no vulnerabilities (exit 0, JSON valid)
echo '{"vulnerabilities":{},"metadata":{"vulnerabilities":{"critical":0,"high":0,"moderate":0,"low":0}}}' > "$TMP/no-vuln.json"
node "$AUDIT" --raw-exit 0 "$TMP/no-vuln.json" >/dev/null 2>&1; rc=$?
check "audit-gate: no vulnerabilities" 0 "$rc"

# 10. npm audit: vulnerabilities found (exit 1, High present)
echo '{"vulnerabilities":{"lodash":{"severity":"high"}},"metadata":{"vulnerabilities":{"critical":0,"high":1,"moderate":0,"low":0}}}' > "$TMP/high-vuln.json"
node "$AUDIT" --raw-exit 1 "$TMP/high-vuln.json" >/dev/null 2>&1; rc=$?
check "audit-gate: high vulnerability blocks" 1 "$rc"

# 11. npm audit: network/config error (raw exit > 1 even if JSON looks clean)
node "$AUDIT" --raw-exit 2 "$TMP/no-vuln.json" >/dev/null 2>&1; rc=$?
check "audit-gate: execution error never treated as clean" 2 "$rc"

# 12. npm audit: invalid/missing JSON
echo 'not-json' > "$TMP/bad.json"
node "$AUDIT" --raw-exit 0 "$TMP/bad.json" >/dev/null 2>&1; rc=$?
check "audit-gate: invalid JSON blocks" 2 "$rc"
node "$AUDIT" --raw-exit 0 "$TMP/missing.json" >/dev/null 2>&1; rc=$?
check "audit-gate: missing JSON blocks" 2 "$rc"

# 13. pnpm audit style metadata/advisories parsing
echo '{"advisories":{"1":{"severity":"critical"}},"metadata":{"vulnerabilities":{"critical":1,"high":0,"moderate":0,"low":0}}}' > "$TMP/pnpm-vuln.json"
node "$AUDIT" --raw-exit 1 "$TMP/pnpm-vuln.json" >/dev/null 2>&1; rc=$?
check "audit-gate: pnpm advisories detected" 1 "$rc"

# 14. R30 正向：provider token / 私钥 / secret 硬编码赋值必须阻断（动态假值，非占位符）
ws=$(new_ws r30_pos_token)
tok="$(fake_token)"
printf 'const k = "%s";\n' "$tok" > "$ws/server/__r30_token__.js"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 positive: provider token pattern" 1 "$rc"
grep -q 'server/__r30_token__.js' "$ws/security/scans/secret-scan-results.txt" && check "secret-scan R30 positive: token path reported" 0 0 || check "secret-scan R30 positive: token path reported" 0 1
grep -q "$tok" "$ws/security/scans/secret-scan-results.txt" && check "secret-scan R30 positive: token plaintext redacted" 0 1 || check "secret-scan R30 positive: token plaintext redacted" 0 0

ws=$(new_ws r30_pos_assign)
wsf="$(fake_secret)"
printf 'const JWT_SECRET = "%s";\n' "$wsf" > "$ws/server/__r30_assign__.js"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 positive: hardcoded secret assignment" 1 "$rc"
grep -q "$wsf" "$ws/security/scans/secret-scan-results.txt" && check "secret-scan R30 positive: assignment plaintext redacted" 0 1 || check "secret-scan R30 positive: assignment plaintext redacted" 0 0

ws=$(new_ws r30_pos_key)
printf '%s%s%s\n' '-----BEGIN RSA ' 'PRIVATE KEY' '-----' > "$ws/server/__r30_key__.js"
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 positive: private key header" 1 "$rc"

# 15. R30 反向误报：普通变量名、注释、配置键、环境变量读取、测试占位词不得触发
ws=$(new_ws r30_neg)
cat > "$ws/server/__r30_benign__.js" <<'EOF'
// change-password / user_reset_password / passwordPolicy / password_hash
const password = process.env.DB_PASSWORD;
const jwtSecret = process.env.JWT_SECRET;
const cfg = { passwordPolicy: { minLength: 8 }, password_hash: 'x' };
const url = postgres://user:${DB_PASSWORD}@localhost/db
module.exports = { changePassword: true, resetPassword: true };
EOF
cat > "$ws/server/__r30_benign__.test.js" <<'EOF'
const password = 'R30_TEST_ONLY_DUMMY_PASSWORD';
const api_key = 'R30_TEST_ONLY_DUMMY_VALUE';
EOF
mkdir -p "$ws/docs"
cat > "$ws/docs/__r30_benign__.md" <<'EOF'
示例：JWT_SECRET=please_change_this_to_a_strong_random_secret
数据库：DB_PASSWORD=your_strong_password_here
EOF
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 reverse: benign names/env/test placeholders/docs placeholders no finding" 0 "$rc"

# 16. R30 全仓库范围：docs / acceptance / tests / __tests__ / 根配置 / shell / sql / yaml / vue / wxml / ps1 必须扫描（不得因目录/类型跳过）
ws=$(new_ws r30_full)
plant_assign "$ws/docs/__r30_doc__.md" JWT_SECRET
plant_assign "$ws/acceptance/__r30_acceptance__.txt" api_key
plant_assign "$ws/server/__tests__/__r30_test__.js" api_key
plant_assign "$ws/server/tests/__r30_case__.ts" api_key
plant_assign "$ws/tools/__r30_tool__.mjs" api_key
plant_assign "$ws/sql/__r30_seed__.sql" DB_PASSWORD
plant_assign "$ws/deploy/__r30_deploy__.yaml" DB_PASSWORD
plant_assign "$ws/scripts/__r30_script__.ps1" DB_PASSWORD
plant_assign "$ws/scripts/__r30_script__.sh" DB_PASSWORD
plant_assign "$ws/performance/__r30_perf__.js" api_key
plant_assign "$ws/__r30_root_config__.json" api_key
plant_assign "$ws/安全看板vben/__r30_view__.vue" api_key
plant_assign "$ws/miniprogram/__r30_view__.wxml" api_key
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 full workspace: findings across docs/acceptance/tests/config/scripts" 1 "$rc"
for expected in \
  "docs/__r30_doc__.md" "acceptance/__r30_acceptance__.txt" "server/__tests__/__r30_test__.js" \
  "server/tests/__r30_case__.ts" "tools/__r30_tool__.mjs" "sql/__r30_seed__.sql" \
  "deploy/__r30_deploy__.yaml" "scripts/__r30_script__.ps1" "scripts/__r30_script__.sh" \
  "performance/__r30_perf__.js" "__r30_root_config__.json" \
  "安全看板vben/__r30_view__.vue" "miniprogram/__r30_view__.wxml"; do
  if grep -qF "$expected" "$ws/security/scans/secret-scan-results.txt"; then
    echo "scope-ok file=$expected"
    PASS=$((PASS + 1))
  else
    echo "scope-fail file=$expected not reported"
    FAIL=$((FAIL + 1))
  fi
done

# 17. 扫描执行失败：缺少 scanner 实现文件必须 exit 2（不得报告干净）
ws=$(new_ws r30_execfail)
mkdir -p "$TMP/r30_broken_ci"
cp "$SCAN" "$TMP/r30_broken_ci/security-scan.sh"
bash "$TMP/r30_broken_ci/security-scan.sh" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 execution failure: scanner missing -> exit 2" 2 "$rc"

# 18. 根配置/文本类型全覆盖：.env / .example / .md / .json / .vue / .wxml 各一个正向命中均报告
ws=$(new_ws r30_types)
for f in ".env.production:DB_PASSWORD" "deploy/config/app.env.example:DB_PASSWORD" "docs/__r30_type__.md:api_key" "config/__r30_type__.json:api_key" "安全看板vben/src/__r30_type__.vue:api_key" "miniprogram/pages/__r30_type__.wxml:api_key"; do
  file="${f%%:*}"; key="${f##*:}"
  val="$(fake_secret)"
  mkdir -p "$(dirname "$ws/$file")"
  printf '%s="%s"\n' "$key" "$val" > "$ws/$file"
done
bash "$SCAN" secret-scan "$ws" >/dev/null 2>&1; rc=$?
check "secret-scan R30 extension coverage: env/example/md/json/vue/wxml" 1 "$rc"
for expected in ".env.production" "deploy/config/app.env.example" "docs/__r30_type__.md" "config/__r30_type__.json" "安全看板vben/src/__r30_type__.vue" "miniprogram/pages/__r30_type__.wxml"; do
  grep -qF "$expected" "$ws/security/scans/secret-scan-results.txt" && { echo "extension-ok file=$expected"; PASS=$((PASS + 1)); } || { echo "extension-fail file=$expected"; FAIL=$((FAIL + 1)); }
done

# 19. 结果文件权限/写入失败已有第 7/8 项；补：无参数/未知命令必须 exit 2
bash "$SCAN" >/dev/null 2>&1; rc=$?
check "secret-scan R30 usage error -> exit 2" 2 "$rc"

echo "----"
echo "coverage_roots=${#REQUIRED_ROOTS[@]}"
echo "tests: $((PASS + FAIL)), passed: $PASS, failed: $FAIL"
[ "$FAIL" -eq 0 ]