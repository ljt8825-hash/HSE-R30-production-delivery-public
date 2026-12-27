#!/usr/bin/env node
/**
 * HSE-R30 WP-B：全仓库文本凭据扫描器（高置信度规则，输出脱敏，不打印凭据明文）。
 *
 * 用法：
 *   node scripts/ci/secret-scan.mjs --workspace <dir> --out <result-file> [--report <json-file>]
 *
 * 退出码（与 scripts/ci/security-scan.sh 契约一致）：
 *   0 = 扫描完成且无 finding
 *   1 = 扫描完成且存在阻断性 finding
 *   2 = 扫描执行失败或结果写入失败
 *
 * 范围：当前工作树全部文本文件（含 docs / acceptance / 任意 test、tests、__tests__、根配置、
 * Shell/PowerShell/SQL/YAML/JSON/JS/TS/Vue/WXML 等）；仅排除明确生成目录、二进制、锁文件/压缩文件、
 * 本扫描器自身实现文件与扫描结果目录 security/。不读取 .git 历史（历史审计由独立脚本完成）。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = path.resolve(fileURLToPath(import.meta.url));

const EXCLUDED_DIR_NAMES = new Set([
  '.git', '.hg', '.svn', 'node_modules', 'dist', 'coverage', 'build', '.turbo',
  'miniprogram_npm', 'security', '.wrangler', '.next', '.cache', '__pycache__',
  '.venv', 'venv', '.pytest_cache',
]);
const EXCLUDED_FILE_NAMES = new Set([
  'pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
  'bun.lock', 'bun.lockb',
]);
const EXCLUDED_FILE_RE = /(?:\.min\.js|\.min\.css|\.map|\.lock|\.tsbuildinfo)$/i;
// 明确的历史构建/发布生成副本目录（不是源码目录；源码与 _pages_deploy 部署副本仍扫描）。
const EXCLUDED_DIR_RE = /^(?:_dist_bak.*|\.codex-review-dist.*|_releases|\.next|\.nuxt|\.output)$/;
const TEXT_EXTENSIONS = new Set([
  '.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx', '.vue', '.wxml', '.wxs', '.wxss',
  '.json', '.jsonc', '.yaml', '.yml', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd',
  '.sql', '.md', '.markdown', '.txt', '.rst', '.html', '.htm', '.css', '.less', '.scss',
  '.xml', '.example', '.template', '.env', '.conf', '.ini', '.cfg', '.toml', '.properties',
  '.py', '.rb', '.go', '.rs', '.php', '.java', '.gradle', '.pem', '.key', '.crt', '.csr',
  '.dockerfile', '.gitignore', '.gitattributes', '.editorconfig', '.npmrc', '.nvmrc',
]);
const TEXT_BASENAMES = new Set(['Dockerfile', 'Makefile', 'Jenkinsfile', '.env', 'env', '.gitignore', '.gitattributes']);

const RULES = {
  PRIVATE_KEY: 'private_key_block',
  PROVIDER_TOKEN: 'provider_token_pattern',
  PG_URI: 'postgres_uri_password',
  CREDENTIAL_ASSIGN: 'hardcoded_credential_assignment',
  WEAK_DEFAULT_CREDENTIAL: 'weak_default_credential',
  WEAK_DEFAULT_PW: 'known_weak_default_password',
};

// 旧管理员默认口令字面量用字符码拼装，避免扫描器自身成为明文副本。
const LEGACY_ADMIN_DEFAULT = [97, 100, 109, 105, 110, 49, 50, 51].map((n) => String.fromCharCode(n)).join('');
const LEGACY_ADMIN_DEFAULT_RE = new RegExp(`(?:^|[^A-Za-z0-9])${LEGACY_ADMIN_DEFAULT}(?:$|[^A-Za-z0-9])`);
const WEAK_DEFAULT_VALUES = new Set(['postgres', 'root', '123456', '12345678', 'password', 'qwerty']);

// 大写环境变量/常量名（区分大小写，避免匹配 max_tokens/newToken）；以及明确的 camelCase / snake_case 凭据键名。
const UPPER_KEY_PATTERN = String.raw`[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|TOKEN)[A-Z0-9_]*`;
const LOWER_KEY_PATTERN = String.raw`(?:password|passwd|pwd|dbPassword|jwtSecret|jwtRefreshSecret|clientSecret|appSecret|apiKey|api_key|accessToken|refreshToken|authToken|secretKey|secretId|privateKey|cosSecretKey|cosSecretId|wechatAppSecret|app_secret|client_secret|access_token|auth_token|private_key|secret_key)`;
const KEY_PATTERN = String.raw`(?:${UPPER_KEY_PATTERN}|${LOWER_KEY_PATTERN})`;

const PROVIDER_TOKEN_RES = [
  /ghp_[A-Za-z0-9]{30,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /sk_live_[A-Za-z0-9]{16,}/g,
  /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /AIza[0-9A-Za-z_-]{30,}/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
];

function isPlaceholder(raw, { allowRepeatedToken = false } = {}) {
  const s = String(raw ?? '').trim();
  if (!s) return true;
  if (/^(?:true|false|null|undefined|none|nan|string|number|boolean|object|required|optional|password|passwd|secret|token)$/i.test(s)) return true;
  if (/CHANGE[_-]?ME|PLACEHOLDER|REDACTED|EXAMPLE|DUMMY|FAKE|MOCK|SAMPLE|TEST[-_ ]?ONLY|DO[_-]?NOT[_-]?USE|NOT[_-]?A[_-]?SECRET|E2E[_-]?ONLY|LOCAL[_-]?ONLY|YOUR[_-]?[A-Z]|your[_-]?[A-Za-z]|please[_-]?change|xxx{2,}|\*\*\*|\.\.\.|请填写|你的(?:强|真实|Se|AP)|至少\d+位|任意值即可|<[^>]+>|\{\{[^}]+\}\}/i.test(s)) return true;
  if (/^test[-_]|[-_]test[-_]|[-_]test$/i.test(s)) return true;
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(s)) return true; // 环境变量名/配置键名，不是密钥字面量
  if (s.includes('${') || s.startsWith('$') || /^%[^%]+%$/.test(s)) return true;
  if (/^(?:process\.env|env\.|os\.getenv|import\.meta\.env|config\.|opts\.|options\.|req\.|ctx\.|db\.|pg\.)/i.test(s)) return true;
  if (!allowRepeatedToken && /^(.)\1{7,}$/.test(s)) return true;
  return false;
}

function maskPreview(value) {
  const s = String(value);
  if (s.length <= 4) return `*** (len=${s.length})`;
  return `${s.slice(0, 4)}*** (len=${s.length})`;
}

function categoryOfPath(relPath) {
  const p = relPath.replace(/\\/g, '/');
  if (/(^|\/)(docs?|acceptance|reports?|evidence)(\/|$)|\.(md|markdown|txt|rst)$/i.test(p)) return 'documentation';
  if (/(^|\/)(__tests__|tests?|spec|fixtures?)(\/|$)|(?:^|\/)test[-_][^/]*$|\.(test|spec)\.[a-z0-9]+$|__r\d+_/i.test(p)) return 'test_fixture';
  if (/\.env\.example$|\.env\.sample$|\.template$|\.example$/i.test(p)) return 'config_template';
  return 'source_or_config';
}

function isTextCandidate(relPath, baseName) {
  if (EXCLUDED_FILE_NAMES.has(baseName)) return false;
  if (EXCLUDED_FILE_RE.test(baseName)) return false;
  const ext = baseName.includes('.') ? `.${baseName.split('.').pop().toLowerCase()}` : '';
  if (TEXT_BASENAMES.has(baseName) || baseName.startsWith('.env')) return true;
  return TEXT_EXTENSIONS.has(ext);
}

function collectFiles(workspace) {
  const files = [];
  const skipped = { excludedDirs: 0, excludedFiles: 0, nonText: 0 };
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      throw new Error(`walk failed: ${path.relative(workspace, dir)}: ${e.message}`);
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) { skipped.excludedFiles++; continue; }
      if (entry.isDirectory()) {
        if (EXCLUDED_DIR_NAMES.has(entry.name) || EXCLUDED_DIR_RE.test(entry.name)) { skipped.excludedDirs++; continue; }
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (path.resolve(full) === SELF) { skipped.excludedFiles++; continue; }
      if (!isTextCandidate(path.relative(workspace, full), entry.name)) { skipped.nonText++; continue; }
      files.push(full);
    }
  };
  walk(workspace);
  return { files: files.sort(), skipped };
}

function scanLine(line, relFile, lineNo) {
  const findings = [];
  const trimmed = line.trim();
  const category = categoryOfPath(relFile);
  const push = (rule, severity, extra = {}) => findings.push({ rule, severity, category, file: relFile, line: lineNo, ...extra });
  const isComment = /^(?:\/\/|\/\*|\*|#|<!--|--\s)/.test(trimmed);

  // 1) 私钥头：即使在注释/文档中也阻断；占位符 REDACTED 行不匹配完整头
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----/.test(line)) {
    push(RULES.PRIVATE_KEY, 'critical', { preview: 'PRIVATE KEY block header' });
    return findings;
  }

  // 2) 历史管理员默认口令字面量（任意文本位置，注释也检查，避免文档泄露）
  if (LEGACY_ADMIN_DEFAULT_RE.test(line)) {
    push(RULES.WEAK_DEFAULT_PW, 'high', { preview: maskPreview(LEGACY_ADMIN_DEFAULT) });
  }

  if (isComment) return findings;

  // 3) 供应商令牌/JWT 字面量
  for (const re of PROVIDER_TOKEN_RES) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(line)) !== null) {
      if (isPlaceholder(m[0], { allowRepeatedToken: true })) continue;
      push(RULES.PROVIDER_TOKEN, 'critical', { preview: maskPreview(m[0]) });
      break;
    }
  }

  // 4) PostgreSQL 连接串中的明文口令
  const uriRe = /postgres(?:ql)?:\/\/[^\s:'"@/]+:([^@\s'"]+)@/gi;
  let um;
  while ((um = uriRe.exec(line)) !== null) {
    if (!isPlaceholder(um[1])) push(RULES.PG_URI, 'high', { preview: maskPreview(um[1]) });
  }

  // 5) 引号包裹的凭据赋值（JS/TS/JSON/YAML/env/shell/SQL 等）
  const ciWorkflow = /^\.github\/workflows\//.test(relFile);
  const shouldSkipValue = (key, literal) => {
    const upperKey = key.toUpperCase();
    const s = String(literal).trim();
    if (ciWorkflow && /^(?:postgres|hse_test_pw|test[-_].*|.*[-_]test[-_].*)$/i.test(s)) return true;
    if (/[^\x20-\x7E]/.test(s)) return true; // 中文说明/UI 文案，不是 ASCII 凭据
    if (/^https?:\/\//i.test(s)) return true;
    if (isPlaceholder(s)) return true;
    if (s.toLowerCase() === key.toLowerCase()) return true;
    if (/^(?:ACCESS|REFRESH)_TOKEN_KEY$/.test(upperKey) && /^[a-z][a-z0-9_]*$/.test(s)) return true; // localStorage 键名
    if (upperKey === 'FS_APP_TOKEN' && /^[A-Za-z0-9]{16,}$/.test(s)) return true; // 飞书多维表格 base app_token：资源标识符（非认证密钥），认证密钥为 FS_APP_SECRET（仅 secret 注入）
    if (/^[A-Za-z][A-Za-z]*$/.test(s) && !/^(?:postgres|root|password|qwerty)$/i.test(s)) return true; // 纯字母标识符/类型名/普通单词
    return false;
  };
  const isWeakDefault = (key, literal) => {
    if (ciWorkflow) return false;
    if (!/SECRET|JWT|PASSWORD|PASSWD|^pwd$/i.test(key)) return false;
    const s = String(literal).trim();
    if (s.toLowerCase() === key.toLowerCase()) return false; // 变量引用/同名字段
    if (/^[A-Z_][A-Z0-9_]*$/.test(s)) return false; // 常量变量名
    return WEAK_DEFAULT_VALUES.has(s.toLowerCase());
  };

  // 5a) process.env.X || 'fallback-literal' / ?? 'literal' 形式的硬编码兜底
  const fallbackRe = new RegExp(String.raw`(?:^|[^A-Za-z0-9_$])['"]?(${KEY_PATTERN})['"]?\s*[:=][^;\n]*?(?:\|\||\?\?)\s*(['"\x60])([^'"\x60\n]{8,})\2`, 'g');
  let fm;
  while ((fm = fallbackRe.exec(line)) !== null) {
    const key = fm[1];
    const literal = fm[3];
    if (isWeakDefault(key, literal)) {
      push(RULES.WEAK_DEFAULT_CREDENTIAL, 'high', { variable: key, preview: maskPreview(literal) });
      continue;
    }
    if (shouldSkipValue(key, literal)) continue;
    push(RULES.CREDENTIAL_ASSIGN, 'high', { variable: key, preview: maskPreview(literal), context: 'fallback_literal' });
  }

  // 5b) 引号包裹的凭据赋值
  const quotedRe = new RegExp(String.raw`(?:^|[^A-Za-z0-9_$])['"]?(${KEY_PATTERN})['"]?\s*[:=]\s*(['"\x60])([^'"\x60\n]{8,})\2`, 'g');
  let qm;
  while ((qm = quotedRe.exec(line)) !== null) {
    const key = qm[1];
    const literal = qm[3];
    if (isWeakDefault(key, literal)) {
      push(RULES.WEAK_DEFAULT_CREDENTIAL, 'high', { variable: key, preview: maskPreview(literal) });
      continue;
    }
    if (shouldSkipValue(key, literal)) continue;
    const isSecretKey = /SECRET|PRIVATE_KEY|JWT|API_KEY|APIKEY|TOKEN|PASSWORD|PASSWD/i.test(key);
    push(RULES.CREDENTIAL_ASSIGN, isSecretKey ? 'high' : 'medium', { variable: key, preview: maskPreview(literal) });
  }

  // 6) 无引号赋值（.env/YAML/compose/shell/PowerShell 等）
  const bareRe = new RegExp(String.raw`(?:^|[\s{,(])['"]?(${KEY_PATTERN})['"]?\s*[:=]\s*([^\s,#'"\x60]{6,})`, 'g');
  let bm;
  while ((bm = bareRe.exec(line)) !== null) {
    const key = bm[1];
    const value = bm[2].replace(/[;)]+$/, '');
    if (isWeakDefault(key, value)) {
      push(RULES.WEAK_DEFAULT_CREDENTIAL, 'high', { variable: key, preview: maskPreview(value) });
      continue;
    }
    if (shouldSkipValue(key, value)) continue;
    // 排除函数调用、属性访问、布尔/算术/Ternary 表达式等普通代码引用
    if (/[()[\]{}.,+?:=&|!<>;\\/@?]/.test(value)) continue;
    if (/^\d+$/.test(value) && value.length < 6) continue;
    const isSecretKey = /SECRET|PRIVATE_KEY|JWT|API_KEY|APIKEY|TOKEN|PASSWORD|PASSWD/i.test(key);
    push(RULES.CREDENTIAL_ASSIGN, isSecretKey ? 'high' : 'medium', { variable: key, preview: maskPreview(value) });
  }

  return findings;
}

function scanTextContent(content, relFile) {
  const out = [];
  const lines = String(content).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) out.push(...scanLine(lines[i], relFile, i + 1));
  return out;
}

function runScan(workspace) {
  const ws = path.resolve(workspace);
  if (!fs.existsSync(ws) || !fs.statSync(ws).isDirectory()) throw new Error(`workspace missing or not directory: ${workspace}`);
  const { files, skipped } = collectFiles(ws);
  const findings = [];
  const skippedLarge = [];
  const skippedBinary = [];
  let filesScanned = 0;
  let bytesScanned = 0;
  for (const full of files) {
    const rel = path.relative(ws, full).replace(/\\/g, '/');
    let stat;
    try { stat = fs.statSync(full); } catch (e) { throw new Error(`stat failed: ${rel}: ${e.message}`); }
    if (stat.size > 3 * 1024 * 1024) { skippedLarge.push(rel); continue; }
    let buf;
    try { buf = fs.readFileSync(full); } catch (e) { throw new Error(`read failed: ${rel}: ${e.message}`); }
    if (buf.includes(0)) { skippedBinary.push(rel); continue; }
    const content = buf.toString('utf8');
    if (!content || content.includes('\uFFFD\uFFFD')) { skippedBinary.push(rel); continue; }
    filesScanned++;
    bytesScanned += buf.length;
    findings.push(...scanTextContent(content, rel));
  }
  return {
    ok: findings.length === 0,
    generatedAt: new Date().toISOString(),
    scope: {
      workspace: ws,
      mode: 'full-workspace-text',
      excludedDirNames: [...EXCLUDED_DIR_NAMES].sort(),
      excludedFileNames: [...EXCLUDED_FILE_NAMES].sort(),
      excludedFileRegex: String(EXCLUDED_FILE_RE),
      extensions: [...TEXT_EXTENSIONS].sort(),
      selfExcluded: 'scripts/ci/secret-scan.mjs（扫描器自身实现）',
      filesConsidered: files.length,
      filesScanned,
      bytesScanned,
      skippedLarge,
      skippedBinaryCount: skippedBinary.length,
      skipped,
      excludesTestsDocsAcceptance: false,
      wholeRepoHistoryClaim: false,
    },
    summary: { findingsCount: findings.length },
    findings,
  };
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--workspace') opts.workspace = argv[++i];
    else if (a.startsWith('--workspace=')) opts.workspace = a.slice('--workspace='.length);
    else if (a === '--out') opts.out = argv[++i];
    else if (a.startsWith('--out=')) opts.out = a.slice('--out='.length);
    else if (a === '--report') opts.report = argv[++i];
    else if (a.startsWith('--report=')) opts.report = a.slice('--report='.length);
    else throw new Error(`unknown argument: ${a}`);
  }
  return opts;
}

function formatResult(report) {
  if (report.ok) return 'No findings\n';
  const lines = [`FINDINGS_COUNT=${report.findings.length}`];
  for (const f of report.findings) {
    lines.push(`${f.file}:${f.line}: [${f.rule}] category=${f.category} severity=${f.severity} preview=${f.preview}`);
  }
  return lines.join('\n') + '\n';
}

function main() {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (!opts.workspace) throw new Error('--workspace is required');
    if (!opts.out) throw new Error('--out is required');
    const report = runScan(opts.workspace);
    try {
      if (opts.report) fs.writeFileSync(path.resolve(opts.report), JSON.stringify(report, null, 2) + '\n', 'utf8');
      fs.writeFileSync(path.resolve(opts.out), formatResult(report), 'utf8');
    } catch (e) {
      process.stderr.write(`SCAN_EXEC_ERROR: unable to write result file: ${e.message}\n`);
      process.exit(2);
    }
    if (report.ok) {
      process.stdout.write('OK: no hardcoded secrets detected (full workspace text scan)\n');
      process.exit(0);
    }
    process.stdout.write(`FINDINGS: ${report.findings.length} potential hardcoded secrets detected (redacted previews):\n`);
    process.stdout.write(formatResult(report));
    process.exit(1);
  } catch (e) {
    process.stderr.write(`SCAN_EXEC_ERROR: ${e && e.message ? e.message : String(e)}\n`);
    process.exit(2);
  }
}

main();