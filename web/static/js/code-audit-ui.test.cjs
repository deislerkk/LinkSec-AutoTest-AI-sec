const fs = require('node:fs');
const test = require('node:test');
const assert = require('node:assert/strict');

const html = fs.readFileSync('web/templates/index.html', 'utf8');
const guards = fs.readFileSync('web/static/js/rbac-guards.js', 'utf8');
const auth = fs.readFileSync('web/static/js/auth.js', 'utf8');
const router = fs.readFileSync('web/static/js/router.js', 'utf8');
const css = fs.readFileSync('web/static/css/style.css', 'utf8');
const zh = JSON.parse(fs.readFileSync('web/static/i18n/zh-CN.json', 'utf8'));
const en = JSON.parse(fs.readFileSync('web/static/i18n/en-US.json', 'utf8'));

function codeAuditPageSection() {
    const start = html.indexOf('id="page-code-audit"');
    assert.ok(start > 0, 'index.html must keep id="page-code-audit"');
    const next = html.indexOf('<div id="page-', start + 10);
    return html.slice(start, next > 0 ? next : undefined);
}

test('三级引擎徽标与降级警示横幅（契约 v1.3 真值表）', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    assert.match(js, /function codeAuditEngineBadgeText/);
    // 三级引擎标签的中文回退字面量必须与契约一致
    assert.match(js, /OpenCodeReview 混合引擎/);
    assert.match(js, /内置 LLM 引擎（未装 OCR 降级）/);
    assert.match(js, /演示引擎（降级）/);
    // 降级警示横幅：JS 渲染 + 模板容器 + 样式 三处齐备
    assert.match(js, /code-audit-degraded-banner/);
    assert.match(html, /id="code-audit-degraded-banner"/);
    assert.match(css, /\.code-audit-degraded-banner/);
    // i18n 词条同步提供中英双语
    [
        'engineOcr',
        'engineLlm',
        'engineLlmDegraded',
        'engineDemo',
        'degradedBanner'
    ].forEach((key) => {
        assert.equal(typeof zh.codeAudit[key], 'string', `zh codeAudit.${key}`);
        assert.ok(zh.codeAudit[key].length > 0, `zh codeAudit.${key} empty`);
        assert.equal(typeof en.codeAudit[key], 'string', `en codeAudit.${key}`);
        assert.ok(en.codeAudit[key].length > 0, `en codeAudit.${key} empty`);
    });
    assert.equal(zh.codeAudit.engineOcr, 'OpenCodeReview 混合引擎');
    assert.equal(zh.codeAudit.engineLlmDegraded, '内置 LLM 引擎（未装 OCR 降级）');
    assert.equal(zh.codeAudit.engineDemo, '演示引擎（降级）');
});

test('代码片段 / 证据 / 日志强制 textContent 安全渲染（防存储型 XSS）', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    // 严禁任何 HTML 字符串注入通道
    assert.doesNotMatch(js, /innerHTML/, 'code-audit.js must never use innerHTML');
    assert.doesNotMatch(js, /insertAdjacentHTML/, 'code-audit.js must never use insertAdjacentHTML');
    assert.doesNotMatch(js, /document\.write/, 'code-audit.js must never use document.write');
    // 发现（snippet/evidence）与作业日志渲染必须走 createElement + textContent
    assert.match(js, /function renderCodeAuditFindings/);
    assert.match(js, /function appendCodeAuditJobLog/);
    const matches = js.match(/\.textContent/g) || [];
    assert.ok(matches.length >= 5, `expected >=5 textContent usages, got ${matches.length}`);
});

test('六态生命周期徽标齐全（严禁 interrupted / done）', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    assert.match(js, /function codeAuditStatusBadgeText/);
    ['pending', 'planning', 'running', 'completed', 'failed', 'cancelled'].forEach((status) => {
        assert.ok(js.includes(`'${status}'`), `status ${status} missing in badge mapping`);
        assert.match(css, new RegExp(`\\.ca-status-${status}`));
    });
    assert.doesNotMatch(js, /'interrupted'|'done'/);
});

test('写操作按钮与导航受 RBAC 控制', () => {
    const section = codeAuditPageSection();
    const guarded = section.match(/data-require-permission="codeaudit:write"/g) || [];
    assert.ok(guarded.length >= 4, `expected >=4 codeaudit:write guarded buttons, got ${guarded.length}`);
    // rbac-guards 为窗口写操作函数统一包 requirePermission
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    [
        'codeAuditUploadFile',
        'codeAuditPreviewPlan',
        'codeAuditStartJob',
        'codeAuditCancelJob',
        'codeAuditSubmitFindingStatus'
    ].forEach((fn) => {
        assert.ok(js.includes(`window.${fn} =`), `window.${fn} must be exposed`);
        assert.match(guards, new RegExp(`${fn}:\\s*'codeaudit:write'`));
    });
    // 导航项按 codeaudit:read 门控
    assert.match(auth, /'code-audit':\s*'codeaudit:read'/);
});

test('前端调用契约全部 7 条端点', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    assert.match(js, /\/api\/code-audit\/plan/);
    assert.match(js, /\/api\/code-audit\/uploads/);
    assert.match(js, /\/api\/code-audit\/jobs/);
    assert.match(js, /\/cancel/);
    assert.match(js, /\/status/);
    assert.match(js, /include=findings,logs/);
});

test('作业 2.5s 轮询与页面接线', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    assert.match(js, /CODE_AUDIT_POLL_MS = 2500/);
    assert.match(js, /function startCodeAuditJobPolling/);
    assert.match(js, /function stopCodeAuditJobPolling/);
    // router 在页面激活时初始化工作台
    assert.match(router, /case 'code-audit':[\s\S]*?initCodeAuditPage/);
});

test('项目选择器绑定全局活跃项目', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    assert.match(js, /getActiveProjectId/);
    assert.match(js, /projectNameById/);
    assert.match(html, /id="code-audit-project-select"/);
});

test('页面骨架替换占位卡且保持模板契约标记', () => {
    const section = codeAuditPageSection();
    assert.doesNotMatch(section, /reserved-feature-card/, 'placeholder card must be replaced by workbench');
    assert.match(html, /data-page="code-audit"/);
    [
        'code-audit-project-select',
        'code-audit-requirement-input',
        'code-audit-upload-input',
        'code-audit-server-path-input',
        'code-audit-plan-preview',
        'code-audit-jobs-list',
        'code-audit-job-detail',
        'code-audit-findings-list'
    ].forEach((id) => {
        assert.ok(html.includes(`id="${id}"`), `container ${id} missing`);
    });
    assert.match(html, /\/static\/js\/code-audit\.js/);
});

test('工作台中英 i18n 词条齐全', () => {
    [
        'project', 'requirement', 'requirementPlaceholder', 'sourceMode', 'sourceUpload',
        'sourceServerPath', 'uploadButton', 'planButton', 'startJobButton', 'planPreview',
        'planSteps', 'severityFloor', 'jobsTitle', 'jobCancel', 'jobDetail', 'jobLogs',
        'findingsTitle', 'filterAll', 'reviewNotePlaceholder', 'markConfirmed',
        'markFalsePositive', 'markFixed', 'noJobs', 'noFindings', 'confirmCancel',
        'statusPending', 'statusPlanning', 'statusRunning', 'statusCompleted',
        'statusFailed', 'statusCancelled', 'severityCritical', 'severityHigh',
        'severityMedium', 'severityLow', 'severityInfo'
    ].forEach((key) => {
        assert.equal(typeof zh.codeAudit[key], 'string', `zh codeAudit.${key}`);
        assert.ok(zh.codeAudit[key].length > 0, `zh codeAudit.${key} empty`);
        assert.equal(typeof en.codeAudit[key], 'string', `en codeAudit.${key}`);
        assert.ok(en.codeAudit[key].length > 0, `en codeAudit.${key} empty`);
    });
});

test('线 6 增强：统一走 apiFetch（零 authFetch）、作业用量摘要与 plan warnings 呈现', () => {
    const js = fs.readFileSync('web/static/js/code-audit.js', 'utf8');
    // 认证通道防回归
    assert.match(js, /\bapiFetch\b/, 'code-audit.js must use global apiFetch');
    assert.doesNotMatch(js, /\bauthFetch\b/, 'code-audit.js must not reference non-existent authFetch');
    // 增量 A：读取既有 /api/usage/entries 展示本次作业用量摘要
    assert.match(js, /\/api\/usage\/entries/, 'code-audit.js must fetch /api/usage/entries for job usage summary');
    assert.ok(js.includes('kind=code_audit'), 'usage entries query must filter kind=code_audit');
    assert.ok(js.includes('codeaudit:'), 'usage entries match must correlate run_id codeaudit:<job_id>');
    assert.ok(html.includes('id="code-audit-job-usage"'), 'index.html must include #code-audit-job-usage container');
    // 增量 B：engine_hint 三值徽标 + 降级 warnings[] 在横幅与预览中呈现
    assert.ok(js.includes('engine_hint'), 'code-audit.js must render engine_hint badge');
    assert.ok(js.includes('warnings'), 'code-audit.js must render plan/degraded warnings');
    ['usageSummaryTitle', 'usageCalls', 'usageCost', 'usageNoEntries', 'planWarningsTitle'].forEach((key) => {
        assert.equal(typeof zh.codeAudit[key], 'string', `zh codeAudit.${key}`);
        assert.equal(typeof en.codeAudit[key], 'string', `en codeAudit.${key}`);
    });
});
