// 线 6 Task 2: 审批中心原生前端静态与安全契约单测（零外部依赖，node:test）。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..', '..', '..');
const jsPath = path.join(repoRoot, 'web', 'static', 'js', 'approvals.js');
const htmlPath = path.join(repoRoot, 'web', 'templates', 'index.html');
const routerPath = path.join(repoRoot, 'web', 'static', 'js', 'router.js');
const authPath = path.join(repoRoot, 'web', 'static', 'js', 'auth.js');
const guardsPath = path.join(repoRoot, 'web', 'static', 'js', 'rbac-guards.js');
const zhPath = path.join(repoRoot, 'web', 'static', 'i18n', 'zh-CN.json');
const enPath = path.join(repoRoot, 'web', 'static', 'i18n', 'en-US.json');

test('index.html preserves page-approvals markers and removes reserved placeholder card', () => {
    const html = fs.readFileSync(htmlPath, 'utf8');
    assert.match(html, /id="page-approvals"/);
    assert.match(html, /data-page="approvals"/);
    assert.match(html, /src="\/static\/js\/approvals\.js/);

    const start = html.indexOf('id="page-approvals"');
    const nextPage = html.indexOf('id="page-bots"', start);
    assert.ok(start > 0 && nextPage > start, 'page-approvals block should exist before page-bots');
    const block = html.slice(start, nextPage);
    assert.ok(!block.includes('reserved-feature-card'), 'placeholder reserved-feature-card must be replaced');
    assert.ok(block.includes('id="ap-intake-banner"'), 'must include 202 ApprovalIntake banner container');
});

test('approvals.js forbids innerHTML / insertAdjacentHTML / document.write and renders via textContent', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(!/\.innerHTML\s*=/.test(src), 'approvals.js must not assign innerHTML');
    assert.ok(!/insertAdjacentHTML/.test(src), 'approvals.js must not call insertAdjacentHTML');
    assert.ok(!/document\.write/.test(src), 'approvals.js must not call document.write');
    const textContentUses = (src.match(/\.textContent\s*=/g) || []).length;
    assert.ok(textContentUses >= 5, `expected >= 5 textContent assignments, got ${textContentUses}`);
});

test('approvals.js uses global apiFetch and never references authFetch', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.match(src, /\bapiFetch\b/, 'approvals.js must use global apiFetch from auth.js');
    assert.doesNotMatch(src, /\bauthFetch\b/, 'approvals.js must not reference non-existent authFetch');
});

test('approvals.js wires v1.0 endpoints, v1.1 action_type/risk_level, SoD guard, and 202 intake banner', () => {
    const src = fs.readFileSync(jsPath, 'utf8');
    assert.ok(src.includes('/api/approvals'), 'must call GET /api/approvals');
    assert.ok(src.includes('/approve'), 'must call POST /api/approvals/:id/approve');
    assert.ok(src.includes('/deny'), 'must call POST /api/approvals/:id/deny');
    assert.match(src, /data-require-permission['"],\s*['"]approval:write['"]/, 'approve/deny buttons must declare approval:write');

    for (const field of [
        'action_type', 'risk_level', 'display', 'method', 'path',
        'body_preview', 'requester', 'status', 'decided_by', 'decided_at',
        'decision_note', 'approval_id',
    ]) {
        assert.ok(src.includes(field), `approvals.js should handle contract field ${field}`);
    }

    for (const status of ['pending', 'approved', 'denied', 'executed', 'failed']) {
        assert.ok(src.includes(status), `approvals.js should handle status ${status}`);
    }

    assert.match(src, /initApprovalsPage/, 'must expose initApprovalsPage');
    assert.match(src, /apApproveTicket/, 'must expose apApproveTicket');
    assert.match(src, /apDenyTicket/, 'must expose apDenyTicket');
    assert.match(src, /showApprovalIntakeBanner/, 'must expose showApprovalIntakeBanner for 202 intake');
    assert.match(src, /ap-sod-disabled/, 'must re-enforce SoD disabled state after applyRBACToUI');
});

test('router.js, auth.js, and rbac-guards.js wire approvals page and permissions', () => {
    const router = fs.readFileSync(routerPath, 'utf8');
    assert.match(router, /case\s+'approvals'/, 'router.js must handle approvals page init');
    assert.match(router, /initApprovalsPage/, 'router.js must call initApprovalsPage');

    const auth = fs.readFileSync(authPath, 'utf8');
    assert.match(auth, /'approvals'\s*:\s*'approval:read'|approvals\s*:\s*'approval:read'/, 'auth.js must guard approvals with approval:read');

    const guards = fs.readFileSync(guardsPath, 'utf8');
    assert.match(guards, /apApproveTicket\s*:\s*'approval:write'/, 'rbac-guards.js must guard apApproveTicket');
    assert.match(guards, /apDenyTicket\s*:\s*'approval:write'/, 'rbac-guards.js must guard apDenyTicket');
});

test('zh-CN.json and en-US.json provide bilingual approvalsPage keys', () => {
    const zh = JSON.parse(fs.readFileSync(zhPath, 'utf8'));
    const en = JSON.parse(fs.readFileSync(enPath, 'utf8'));
    assert.ok(zh.approvalsPage && en.approvalsPage, 'approvalsPage i18n section must exist');
    const requiredKeys = [
        'title', 'refresh', 'statusAll', 'statusPending', 'statusApproved', 'statusDenied',
        'riskCritical', 'riskHigh', 'approve', 'deny', 'sodBlockedHint',
        'intakeTitle', 'empty', 'prevPage', 'nextPage',
    ];
    for (const key of requiredKeys) {
        assert.ok(zh.approvalsPage[key], `zh-CN missing approvalsPage.${key}`);
        assert.ok(en.approvalsPage[key], `en-US missing approvalsPage.${key}`);
    }
});
