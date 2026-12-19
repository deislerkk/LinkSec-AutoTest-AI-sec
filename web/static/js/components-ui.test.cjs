// 线 6 Task 3: 组件管理原生前端静态与安全契约单测（零外部依赖，node:test）。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..', '..', '..');
const jsPath = path.join(repoRoot, 'web', 'static', 'js', 'components.js');
const htmlPath = path.join(repoRoot, 'web', 'templates', 'index.html');
const routerPath = path.join(repoRoot, 'web', 'static', 'js', 'router.js');
const authPath = path.join(repoRoot, 'web', 'static', 'js', 'auth.js');
const zhPath = path.join(repoRoot, 'web', 'static', 'i18n', 'zh-CN.json');
const enPath = path.join(repoRoot, 'web', 'static', 'i18n', 'en-US.json');

test('index.html preserves page-components markers and removes reserved placeholder card', () => {
    const html = fs.readFileSync(htmlPath, 'utf8');
    assert.match(html, /id="page-components"/);
    assert.match(html, /data-page="components"/);
    assert.match(html, /src="\/static\/js\/components\.js/);

    const start = html.indexOf('id="page-components"');
    const nextPage = html.indexOf('id="page-approvals"', start);
    assert.ok(start > 0 && nextPage > start, 'page-components block should exist before page-approvals');
    const block = html.slice(start, nextPage);
    assert.ok(!block.includes('reserved-feature-card'), 'placeholder reserved-feature-card must be replaced');
    assert.ok(block.includes('id="cmp-by-host-list"'), 'must include stats.by_host container');
});

test('components.js forbids innerHTML / insertAdjacentHTML / document.write and renders via textContent', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(!/\.innerHTML\s*=/.test(src), 'components.js must not assign innerHTML');
    assert.ok(!/insertAdjacentHTML/.test(src), 'components.js must not call insertAdjacentHTML');
    assert.ok(!/document\.write/.test(src), 'components.js must not call document.write');
    const textContentUses = (src.match(/\.textContent\s*=/g) || []).length;
    assert.ok(textContentUses >= 5, `expected >= 5 textContent assignments, got ${textContentUses}`);
});

test('components.js uses global apiFetch and never references authFetch', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.match(src, /\bapiFetch\b/, 'components.js must use global apiFetch from auth.js');
    assert.doesNotMatch(src, /\bauthFetch\b/, 'components.js must not reference non-existent authFetch');
});

test('components.js wires GET /api/components and GET /api/components/stats with contract fields', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(src.includes('/api/components/stats'), 'must call GET /api/components/stats');
    assert.ok(src.includes('/api/components'), 'must call GET /api/components');

    for (const field of [
        'project_id', 'components', 'total', 'with_vulns', 'by_host',
        'host', 'port', 'proto', 'name', 'version', 'vuln_ids', 'source', 'updated_at',
    ]) {
        assert.ok(src.includes(field), `components.js should handle contract field ${field}`);
    }

    assert.match(src, /initComponentsPage/, 'must expose initComponentsPage');
});

test('router.js and auth.js wire components page and component:read permission', () => {
    const router = fs.readFileSync(routerPath, 'utf8');
    assert.match(router, /case\s+'components'/, 'router.js must handle components page init');
    assert.match(router, /initComponentsPage/, 'router.js must call initComponentsPage');

    const auth = fs.readFileSync(authPath, 'utf8');
    assert.match(auth, /'components'\s*:\s*'component:read'|components\s*:\s*'component:read'/, 'auth.js must guard components with component:read');
});

test('zh-CN.json and en-US.json provide bilingual componentsPage keys', () => {
    const zh = JSON.parse(fs.readFileSync(zhPath, 'utf8'));
    const en = JSON.parse(fs.readFileSync(enPath, 'utf8'));
    assert.ok(zh.componentsPage && en.componentsPage, 'componentsPage i18n section must exist');
    const requiredKeys = [
        'title', 'refresh', 'projectLabel', 'hostFilterPlaceholder',
        'totalComponents', 'withVulns', 'byHostTitle', 'empty',
        'colHostPort', 'colProto', 'colName', 'colVersion', 'colVulns', 'colSource',
        'prevPage', 'nextPage',
    ];
    for (const key of requiredKeys) {
        assert.ok(zh.componentsPage[key], `zh-CN missing componentsPage.${key}`);
        assert.ok(en.componentsPage[key], `en-US missing componentsPage.${key}`);
    }
});
