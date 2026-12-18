// Task 2: 工具巡检原生前端静态与安全契约单测（零外部依赖，node:test）。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..', '..', '..');
const jsPath = path.join(repoRoot, 'web', 'static', 'js', 'tools-inspect.js');
const htmlPath = path.join(repoRoot, 'web', 'templates', 'index.html');
const routerPath = path.join(repoRoot, 'web', 'static', 'js', 'router.js');
const authPath = path.join(repoRoot, 'web', 'static', 'js', 'auth.js');
const guardsPath = path.join(repoRoot, 'web', 'static', 'js', 'rbac-guards.js');
const zhPath = path.join(repoRoot, 'web', 'static', 'i18n', 'zh-CN.json');
const enPath = path.join(repoRoot, 'web', 'static', 'i18n', 'en-US.json');

test('index.html preserves page-tools-inspect markers and removes reserved placeholder card', () => {
    const html = fs.readFileSync(htmlPath, 'utf8');
    assert.match(html, /id="page-tools-inspect"/);
    assert.match(html, /data-page="tools-inspect"/);
    assert.match(html, /src="\/static\/js\/tools-inspect\.js/);

    const start = html.indexOf('id="page-tools-inspect"');
    const nextPage = html.indexOf('id="page-components"', start);
    assert.ok(start > 0 && nextPage > start, 'page-tools-inspect block should exist before page-components');
    const block = html.slice(start, nextPage);
    assert.ok(!block.includes('reserved-feature-card'), 'placeholder reserved-feature-card must be replaced');
    assert.match(block, /data-require-permission="tools:write"/, 'repair-all button must declare tools:write');
    assert.match(block, /id="ti-loading-banner"/, 'must provide loading indicator for slow serial probing');
});

test('tools-inspect.js forbids innerHTML / insertAdjacentHTML / document.write and renders via textContent', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(!/\.innerHTML\s*=/.test(src), 'tools-inspect.js must not assign innerHTML');
    assert.ok(!/insertAdjacentHTML/.test(src), 'tools-inspect.js must not call insertAdjacentHTML');
    assert.ok(!/document\.write/.test(src), 'tools-inspect.js must not call document.write');
    const textContentUses = (src.match(/\.textContent\s*=/g) || []).length;
    assert.ok(textContentUses >= 5, `expected >= 5 textContent assignments, got ${textContentUses}`);
});

test('tools-inspect.js wires /api/tools/status and /api/tools/repair-all with honest semantics and loading state', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(src.includes('/api/tools/status'), 'must call GET /api/tools/status');
    assert.ok(src.includes('/api/tools/repair-all'), 'must call POST /api/tools/repair-all');
    assert.match(src, /method:\s*['"]POST['"]/, 'repair-all must use POST');

    // 契约 v1.0 字段全覆盖
    for (const field of [
        'tools', 'missing', 'total', 'available_count',
        'name', 'title', 'desc', 'available', 'path', 'version', 'install_cmd',
        'repaired', 'failed', 'reason', 'summary',
    ]) {
        assert.ok(src.includes(field), `tools-inspect.js should handle contract field ${field}`);
    }

    // 限频 429 与加载态处理
    assert.ok(src.includes('429'), 'tools-inspect.js must handle 429 rate-limit response');
    assert.match(src, /tiSetLoading/, 'tools-inspect.js must implement explicit loading state for serial probing');
    assert.match(src, /initToolsInspectPage/, 'must expose initToolsInspectPage');
    assert.match(src, /tiRepairAll/, 'must expose tiRepairAll');
});

test('tools-inspect.js routes authenticated API calls through global apiFetch and never references authFetch', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.match(src, /\bapiFetch\b/, 'tools-inspect.js must use global apiFetch from auth.js');
    assert.doesNotMatch(src, /\bauthFetch\b/, 'tools-inspect.js must not reference non-existent authFetch');
});

test('router.js, auth.js, and rbac-guards.js wire tools-inspect page and tools permissions', () => {
    const router = fs.readFileSync(routerPath, 'utf8');
    assert.match(router, /case\s+'tools-inspect'/, 'router.js must handle tools-inspect page init');
    assert.match(router, /initToolsInspectPage/, 'router.js must call initToolsInspectPage');

    const auth = fs.readFileSync(authPath, 'utf8');
    assert.match(auth, /'tools-inspect'\s*:\s*'tools:read'/, 'auth.js must guard tools-inspect with tools:read');

    const guards = fs.readFileSync(guardsPath, 'utf8');
    assert.match(guards, /tiRepairAll\s*:\s*'tools:write'/, 'rbac-guards.js must guard tiRepairAll with tools:write');
});

test('zh-CN.json and en-US.json provide bilingual toolsInspect keys', () => {
    const zh = JSON.parse(fs.readFileSync(zhPath, 'utf8'));
    const en = JSON.parse(fs.readFileSync(enPath, 'utf8'));
    assert.ok(zh.toolsInspect && en.toolsInspect, 'toolsInspect i18n section must exist');
    const requiredKeys = [
        'title', 'refresh', 'repairAll', 'loadingHint',
        'totalTools', 'availableCount', 'missingCount',
        'statusAvailable', 'statusMissing', 'missingBanner',
        'repairResultTitle', 'repairedCount', 'manualGuideCount', 'rateLimited',
        'copyCmd', 'copied',
    ];
    for (const key of requiredKeys) {
        assert.ok(zh.toolsInspect[key], `zh-CN missing toolsInspect.${key}`);
        assert.ok(en.toolsInspect[key], `en-US missing toolsInspect.${key}`);
    }
});
