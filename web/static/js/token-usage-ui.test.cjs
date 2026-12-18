// Task 1: Token 计量原生前端静态与安全契约单测（零外部依赖，node:test）。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..', '..', '..');
const jsPath = path.join(repoRoot, 'web', 'static', 'js', 'token-usage.js');
const htmlPath = path.join(repoRoot, 'web', 'templates', 'index.html');
const routerPath = path.join(repoRoot, 'web', 'static', 'js', 'router.js');
const authPath = path.join(repoRoot, 'web', 'static', 'js', 'auth.js');
const guardsPath = path.join(repoRoot, 'web', 'static', 'js', 'rbac-guards.js');
const zhPath = path.join(repoRoot, 'web', 'static', 'i18n', 'zh-CN.json');
const enPath = path.join(repoRoot, 'web', 'static', 'i18n', 'en-US.json');

test('index.html preserves page-token-usage markers and removes reserved placeholder card', () => {
    const html = fs.readFileSync(htmlPath, 'utf8');
    assert.match(html, /id="page-token-usage"/);
    assert.match(html, /data-page="token-usage"/);
    assert.match(html, /src="\/static\/js\/token-usage\.js/);

    const start = html.indexOf('id="page-token-usage"');
    const nextPage = html.indexOf('id="page-code-audit"', start);
    assert.ok(start > 0 && nextPage > start, 'page-token-usage block should exist before page-code-audit');
    const block = html.slice(start, nextPage);
    assert.ok(!block.includes('reserved-feature-card'), 'placeholder reserved-feature-card must be replaced');
    assert.match(block, /data-require-permission="usage:write"/, 'price table save button must declare usage:write');
});

test('token-usage.js forbids innerHTML / insertAdjacentHTML / document.write and renders via textContent', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(!/\.innerHTML\s*=/.test(src), 'token-usage.js must not assign innerHTML');
    assert.ok(!/insertAdjacentHTML/.test(src), 'token-usage.js must not call insertAdjacentHTML');
    assert.ok(!/document\.write/.test(src), 'token-usage.js must not call document.write');
    const textContentUses = (src.match(/\.textContent\s*=/g) || []).length;
    assert.ok(textContentUses >= 5, `expected >= 5 textContent assignments, got ${textContentUses}`);
});

test('token-usage.js wires all four /api/usage endpoints and contract fields', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    for (const ep of ['/api/usage', '/api/usage/entries', '/api/usage/prices']) {
        assert.ok(src.includes(ep), `token-usage.js must call ${ep}`);
    }
    assert.match(src, /method:\s*['"]PUT['"]/, 'token-usage.js must support PUT /api/usage/prices');

    for (const field of [
        'totals', 'measured', 'estimated', 'legacy',
        'projects', 'models', 'kinds', 'unpriced_models', 'series',
        'prompt_tokens', 'cached_tokens', 'cache_write_tokens',
        'completion_tokens', 'reasoning_tokens', 'total_tokens',
        'unpriced_calls', 'unpriced_tokens', 'project_deleted',
        'next_before', 'retained', 'retained_since',
        'effective_from', 'cached_input', 'currency', 'updated_at',
    ]) {
        assert.ok(src.includes(field), `token-usage.js should handle contract field ${field}`);
    }

    for (const kind of ['analysis', 'chain_analysis', 'orchestration', 'code_audit']) {
        assert.ok(src.includes(kind), `token-usage.js should map kind ${kind}`);
    }

    assert.match(src, /initTokenUsagePage/, 'must expose initTokenUsagePage');
    assert.match(src, /tuSavePrices/, 'must expose tuSavePrices');
});

test('token-usage.js routes authenticated API calls through global apiFetch and never references authFetch', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.match(src, /\bapiFetch\b/, 'token-usage.js must use global apiFetch from auth.js');
    assert.doesNotMatch(src, /\bauthFetch\b/, 'token-usage.js must not reference non-existent authFetch');
});

test('router.js, auth.js, and rbac-guards.js wire token-usage page and usage permissions', () => {
    const router = fs.readFileSync(routerPath, 'utf8');
    assert.match(router, /case\s+'token-usage'/, 'router.js must handle token-usage page init');
    assert.match(router, /initTokenUsagePage/, 'router.js must call initTokenUsagePage');

    const auth = fs.readFileSync(authPath, 'utf8');
    assert.match(auth, /'token-usage'\s*:\s*'usage:read'/, 'auth.js must guard token-usage with usage:read');

    const guards = fs.readFileSync(guardsPath, 'utf8');
    assert.match(guards, /tuSavePrices\s*:\s*'usage:write'/, 'rbac-guards.js must guard tuSavePrices with usage:write');
});

test('zh-CN.json and en-US.json provide bilingual tokenUsage keys', () => {
    const zh = JSON.parse(fs.readFileSync(zhPath, 'utf8'));
    const en = JSON.parse(fs.readFileSync(enPath, 'utf8'));
    assert.ok(zh.tokenUsage && en.tokenUsage, 'tokenUsage i18n section must exist');
    const requiredKeys = [
        'title', 'refresh', 'projectAll', 'bucketDay', 'bucketMonth',
        'measured', 'estimated', 'legacyBanner',
        'tabProjects', 'tabModels', 'tabKinds', 'tabUnpriced', 'tabSeries',
        'tabEntries', 'tabPrices',
        'kindAnalysis', 'kindChainAnalysis', 'kindOrchestration', 'kindCodeAudit',
        'loadMore', 'savePrices', 'addPriceRow', 'pricesSaved',
    ];
    for (const key of requiredKeys) {
        assert.ok(zh.tokenUsage[key], `zh-CN missing tokenUsage.${key}`);
        assert.ok(en.tokenUsage[key], `en-US missing tokenUsage.${key}`);
    }
});
