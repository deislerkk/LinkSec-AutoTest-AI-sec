// 源码审计（code-audit）前端工作台 —— 契约 v1.3 FROZEN
// 安全纪律：本文件严禁一切 HTML 字符串注入式 DOM 写入通道；
// 代码片段、证据、日志、标题等不可信内容必须经 createElement + textContent 渲染（防存储型 XSS）。
(function () {
    'use strict';

    const CODE_AUDIT_POLL_MS = 2500; // 作业轮询周期（2.5s）

    const CA_ENDPOINTS = {
        plan: '/api/code-audit/plan',
        jobs: '/api/code-audit/jobs',
        uploads: '/api/code-audit/uploads'
    };

    const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
    const FINDING_STATUSES = ['open', 'confirmed', 'false_positive', 'fixed'];

    const state = {
        projectId: '',
        sourceMode: 'upload',
        uploadMeta: null,
        plan: null,
        planEnabledSteps: {},
        jobs: [],
        activeJobId: '',
        activeJob: null,
        findings: [],
        pollTimer: null,
        findingsFilter: { severity: '', status: '' }
    };

    function caT(key, fallback, opts) {
        if (typeof window !== 'undefined' && typeof window.t === 'function') {
            const translated = window.t(key, opts);
            if (translated && translated !== key) {
                return translated;
            }
        }
        if (fallback && opts) {
            return fallback.replace(/\{\{\s*(\w+)\s*\}\}/g, function (_, name) {
                return Object.prototype.hasOwnProperty.call(opts, name) ? String(opts[name]) : '';
            });
        }
        return fallback || key;
    }

    function caEl(tag, className, text) {
        const node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined && text !== null && text !== '') {
            node.textContent = String(text);
        }
        return node;
    }

    function caById(id) {
        return document.getElementById(id);
    }

    // ---------- 徽标与文案（三级引擎真值表 / 六态生命周期） ----------

    function codeAuditEngineBadgeText(engine, degraded) {
        const e = String(engine || '').trim().toLowerCase();
        if (e === 'ocr') {
            return caT('codeAudit.engineOcr', 'OpenCodeReview 混合引擎');
        }
        if (e === 'llm') {
            return degraded
                ? caT('codeAudit.engineLlmDegraded', '内置 LLM 引擎（未装 OCR 降级）')
                : caT('codeAudit.engineLlm', '内置 LLM 引擎');
        }
        if (e === 'demo') {
            return caT('codeAudit.engineDemo', '演示引擎（降级）');
        }
        return e || '-';
    }

    function codeAuditEngineBadgeClass(engine) {
        const e = String(engine || '').trim().toLowerCase();
        if (e === 'ocr') {
            return 'ca-engine-badge ca-engine-ocr';
        }
        if (e === 'llm') {
            return 'ca-engine-badge ca-engine-llm';
        }
        return 'ca-engine-badge ca-engine-demo';
    }

    function codeAuditStatusBadgeText(status) {
        switch (String(status || '').trim()) {
            case 'pending':
                return caT('codeAudit.statusPending', '等待中');
            case 'planning':
                return caT('codeAudit.statusPlanning', '规划中');
            case 'running':
                return caT('codeAudit.statusRunning', '运行中');
            case 'completed':
                return caT('codeAudit.statusCompleted', '已完成');
            case 'failed':
                return caT('codeAudit.statusFailed', '失败');
            case 'cancelled':
                return caT('codeAudit.statusCancelled', '已取消');
            default:
                return String(status || '-');
        }
    }

    function codeAuditSeverityBadgeText(severity) {
        switch (String(severity || '').trim().toLowerCase()) {
            case 'critical':
                return caT('codeAudit.severityCritical', '严重');
            case 'high':
                return caT('codeAudit.severityHigh', '高危');
            case 'medium':
                return caT('codeAudit.severityMedium', '中危');
            case 'low':
                return caT('codeAudit.severityLow', '低危');
            case 'info':
                return caT('codeAudit.severityInfo', '提示');
            default:
                return String(severity || '-');
        }
    }

    function renderEngineBadge(engine, degraded) {
        const badge = caEl('span', codeAuditEngineBadgeClass(engine), codeAuditEngineBadgeText(engine, degraded));
        if (engine === 'llm' || engine === 'demo' || degraded) {
            badge.classList.add('ca-engine-degraded');
        }
        return badge;
    }

    function renderStatusBadge(status) {
        return caEl('span', 'ca-status-badge ca-status-' + String(status || 'pending'), codeAuditStatusBadgeText(status));
    }

    function renderSeverityBadge(severity) {
        const sev = String(severity || 'info').trim().toLowerCase();
        return caEl('span', 'ca-severity-badge ca-severity-' + sev, codeAuditSeverityBadgeText(sev));
    }

    function showDegradedBanner(jobOrHint, warnings) {
        const banner = caById('code-audit-degraded-banner');
        if (!banner) {
            return;
        }
        let degraded = false;
        let engine = '';
        let warnList = Array.isArray(warnings) ? warnings : [];
        if (jobOrHint && typeof jobOrHint === 'object') {
            engine = String(jobOrHint.engine || jobOrHint.engine_hint || '').toLowerCase();
            degraded = Boolean(jobOrHint.degraded) || engine === 'llm' || engine === 'demo';
            if (warnList.length === 0 && Array.isArray(jobOrHint.warnings)) {
                warnList = jobOrHint.warnings;
            }
        } else if (typeof jobOrHint === 'string') {
            engine = jobOrHint.toLowerCase();
            degraded = engine === 'llm' || engine === 'demo';
        }
        banner.textContent = '';
        if (!degraded && warnList.length === 0) {
            banner.hidden = true;
            return;
        }
        banner.appendChild(caEl('span', 'ca-banner-icon', '⚠'));
        const body = caEl('div', 'ca-banner-body');
        if (degraded) {
            body.appendChild(caEl('div', '', caT('codeAudit.degradedBanner',
                '当前审计引擎运行在降级模式，结果可能不完整，建议安装 ocr 后重试')));
        }
        warnList.forEach(function (w) {
            body.appendChild(caEl('div', 'ca-banner-warning-item', String(w)));
        });
        banner.appendChild(body);
        banner.hidden = false;
    }

    // ---------- 项目选择 ----------

    function caCurrentProjectId() {
        try {
            return (typeof getActiveProjectId === 'function' ? String(getActiveProjectId() || '').trim() : '') || state.projectId;
        } catch (e) {
            return state.projectId;
        }
    }

    function refreshCodeAuditProjectSelector() {
        const select = caById('code-audit-project-select');
        if (!select) {
            return;
        }
        const previous = state.projectId || caCurrentProjectId();
        const names = (window.projectNameById && typeof window.projectNameById === 'object')
            ? window.projectNameById
            : {};
        const ids = Object.keys(names).sort();
        select.textContent = '';
        if (ids.length === 0) {
            const option = caEl('option', '', previous || '-');
            option.value = previous || '';
            select.appendChild(option);
        } else {
            ids.forEach(function (id) {
                const option = caEl('option', '', (names[id] || id) + ' (' + id + ')');
                option.value = id;
                select.appendChild(option);
            });
        }
        if (previous) {
            select.value = previous;
        }
        state.projectId = select.value || previous;
    }

    // ---------- API ----------

    async function caFetchJSON(url, options) {
        const res = await apiFetch(url, options);
        let body = null;
        try {
            body = await res.json();
        } catch (e) {
            body = null;
        }
        if (!res.ok) {
            const message = (body && (body.error || body.message)) || (res.status + ' ' + res.statusText);
            throw new Error(message);
        }
        return body;
    }

    function caRepoRef() {
        if (state.sourceMode === 'server_path') {
            const input = caById('code-audit-server-path-input');
            return { mode: 'server_path', path: (input ? input.value : '').trim() };
        }
        if (state.uploadMeta && state.uploadMeta.upload_id) {
            return { mode: 'upload', upload_id: state.uploadMeta.upload_id };
        }
        return { mode: 'upload', upload_id: '' };
    }

    function caRequirement() {
        const input = caById('code-audit-requirement-input');
        return input ? String(input.value || '').trim() : '';
    }

    // ---------- 上传 / 计划 / 启动 ----------

    async function codeAuditUploadFile() {
        const projectId = state.projectId || caCurrentProjectId();
        if (!projectId) {
            alert(caT('codeAudit.projectRequired', '请先选择项目'));
            return;
        }
        const input = caById('code-audit-upload-input');
        if (!input || !input.files || input.files.length === 0) {
            alert(caT('codeAudit.noFile', '请先选择要上传的代码压缩包（.zip / .tar.gz / .tgz / .tar）'));
            return;
        }
        const form = new FormData();
        form.append('project_id', projectId);
        form.append('file', input.files[0]);
        try {
            const meta = await caFetchJSON(CA_ENDPOINTS.uploads, { method: 'POST', body: form });
            state.uploadMeta = meta;
            state.sourceMode = 'upload';
            showDegradedBanner('');
            alert(caT('codeAudit.uploadSuccess', '上传成功（{{count}} 个文件）', { count: meta && meta.file_count }));
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    async function codeAuditPreviewPlan() {
        const projectId = state.projectId || caCurrentProjectId();
        const requirement = caRequirement();
        if (!projectId) {
            alert(caT('codeAudit.projectRequired', '请先选择项目'));
            return;
        }
        if (!requirement) {
            alert(caT('codeAudit.requirementRequired', '请先填写审计需求'));
            return;
        }
        try {
            const resp = await caFetchJSON(CA_ENDPOINTS.plan, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ project_id: projectId, requirement: requirement, repo: caRepoRef() })
            });
            state.plan = resp;
            state.planEnabledSteps = {};
            (resp.plan && Array.isArray(resp.plan.steps) ? resp.plan.steps : []).forEach(function (_, idx) {
                state.planEnabledSteps[idx] = true;
            });
            renderPlanPreview(resp);
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    function renderPlanPreview(resp) {
        const container = caById('code-audit-plan-preview');
        if (!container) {
            return;
        }
        container.textContent = '';
        const header = caEl('div', 'ca-plan-header');
        header.appendChild(caEl('span', '', caT('codeAudit.planPreview', '扫描计划预览')));
        header.appendChild(renderEngineBadge(resp.engine_hint, resp.engine_hint !== 'ocr'));
        container.appendChild(header);

        if (resp.warnings && resp.warnings.length > 0) {
            container.appendChild(caEl('div', 'ca-plan-warnings-title',
                caT('codeAudit.planWarningsTitle', '降级 / 环境告警')));
            const warnBox = caEl('ul', 'ca-plan-warnings');
            resp.warnings.forEach(function (w) {
                warnBox.appendChild(caEl('li', '', String(w)));
            });
            container.appendChild(warnBox);
        }

        const plan = resp.plan || {};
        if (plan.summary) {
            container.appendChild(caEl('p', 'ca-plan-summary', plan.summary));
        }
        const stepsTitle = caEl('div', 'ca-plan-steps-title', caT('codeAudit.planSteps', '执行步骤（取消勾选可微调）'));
        container.appendChild(stepsTitle);
        const list = caEl('div', 'ca-plan-steps');
        (plan.steps || []).forEach(function (step, idx) {
            const row = caEl('label', 'ca-plan-step');
            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.checked = state.planEnabledSteps[idx] !== false;
            checkbox.addEventListener('change', function () {
                state.planEnabledSteps[idx] = checkbox.checked;
            });
            row.appendChild(checkbox);
            row.appendChild(caEl('span', 'ca-plan-step-action', '[' + String(step.action || '') + '] ' + String(step.detail || '')));
            if (step.tool) {
                row.appendChild(caEl('span', 'ca-plan-step-tool', String(step.tool)));
            }
            list.appendChild(row);
        });
        container.appendChild(list);
        container.hidden = false;
        showDegradedBanner(resp.engine_hint, resp.warnings);
    }

    async function codeAuditStartJob() {
        const projectId = state.projectId || caCurrentProjectId();
        const requirement = caRequirement();
        if (!projectId) {
            alert(caT('codeAudit.projectRequired', '请先选择项目'));
            return;
        }
        const payload = { project_id: projectId, repo: caRepoRef() };
        if (requirement) {
            payload.requirement = requirement;
        }
        const severityFloor = caById('code-audit-severity-floor');
        if (severityFloor && severityFloor.value) {
            payload.options = { severity_floor: severityFloor.value };
        }
        if (state.plan && state.plan.plan && state.plan.plan.steps) {
            if (state.plan.plan_id) {
                payload.plan_id = state.plan.plan_id;
            }
            const kept = [];
            state.plan.plan.steps.forEach(function (step, idx) {
                if (state.planEnabledSteps[idx] !== false) {
                    kept.push(step);
                }
            });
            if (kept.length === 0) {
                alert(caT('codeAudit.noStepsSelected', '至少需要保留一个扫描步骤'));
                return;
            }
            payload.plan_override = {
                summary: state.plan.plan.summary,
                scope: state.plan.plan.scope,
                steps: kept,
                tools: state.plan.plan.tools,
                constraints: state.plan.plan.constraints
            };
        } else if (!requirement) {
            alert(caT('codeAudit.requirementRequired', '请先填写审计需求'));
            return;
        }
        try {
            const job = await caFetchJSON(CA_ENDPOINTS.jobs, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            state.activeJobId = job.id;
            state.activeJob = job;
            await refreshCodeAuditJobs();
            await loadCodeAuditJobDetail(job.id);
            startCodeAuditJobPolling();
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    // ---------- 作业列表 / 详情 / 轮询 ----------

    async function refreshCodeAuditJobs() {
        const projectId = state.projectId || caCurrentProjectId();
        if (!projectId) {
            return;
        }
        try {
            const resp = await caFetchJSON(CA_ENDPOINTS.jobs + '?project_id=' + encodeURIComponent(projectId) + '&limit=50');
            state.jobs = Array.isArray(resp.jobs) ? resp.jobs : [];
        } catch (err) {
            state.jobs = [];
        }
        renderCodeAuditJobsList();
    }

    function renderCodeAuditJobsList() {
        const list = caById('code-audit-jobs-list');
        if (!list) {
            return;
        }
        list.textContent = '';
        if (state.jobs.length === 0) {
            list.appendChild(caEl('div', 'ca-empty', caT('codeAudit.noJobs', '暂无审计作业')));
            return;
        }
        const table = caEl('table', 'ca-jobs-table');
        const thead = caEl('thead');
        const headRow = caEl('tr');
        [caT('codeAudit.jobDetail', '作业详情'), caT('codeAudit.findingsTitle', '审计发现'),
            caT('codeAudit.requirement', '审计需求'), ''].forEach(function (title, idx) {
            const th = caEl('th', '', title);
            if (idx === 0) {
                th.className = 'ca-col-main';
            }
            headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        table.appendChild(thead);
        const tbody = caEl('tbody');
        state.jobs.forEach(function (job) {
            const row = caEl('tr', 'ca-job-row' + (job.id === state.activeJobId ? ' ca-job-active' : ''));
            row.dataset.jobId = job.id;

            const main = caEl('td', 'ca-col-main');
            const mainHead = caEl('div', 'ca-job-main');
            mainHead.appendChild(renderEngineBadge(job.engine, job.degraded));
            mainHead.appendChild(renderStatusBadge(job.status));
            mainHead.appendChild(caEl('span', 'ca-job-id', String(job.id)));
            main.appendChild(mainHead);
            const meta = caEl('div', 'ca-job-meta');
            meta.appendChild(caEl('span', '', caT('codeAudit.jobCreatedAt', '创建于') + ' ' + String(job.created_at || '-')));
            if (job.error) {
                meta.appendChild(caEl('span', 'ca-job-error', String(job.error)));
            }
            main.appendChild(meta);
            row.appendChild(main);

            const stat = caEl('td');
            stat.appendChild(caEl('span', 'ca-job-findings-count',
                String((job.stats && job.stats.findings_count) || 0)));
            row.appendChild(stat);

            row.appendChild(caEl('td', 'ca-job-requirement', String(job.requirement || '')));

            const actions = caEl('td', 'ca-job-actions');
            const detailBtn = caEl('button', 'btn btn-small', caT('codeAudit.jobDetail', '作业详情'));
            detailBtn.addEventListener('click', function () {
                loadCodeAuditJobDetail(job.id).then(function () {
                    startCodeAuditJobPolling();
                });
            });
            actions.appendChild(detailBtn);
            const isActive = job.status === 'pending' || job.status === 'planning' || job.status === 'running';
            if (isActive) {
                const cancelBtn = caEl('button', 'btn btn-small btn-danger', caT('codeAudit.jobCancel', '取消'));
                cancelBtn.setAttribute('data-require-permission', 'codeaudit:write');
                cancelBtn.addEventListener('click', function () {
                    codeAuditCancelJob(job.id);
                });
                actions.appendChild(cancelBtn);
            }
            row.appendChild(actions);
            tbody.appendChild(row);
        });
        table.appendChild(tbody);
        list.appendChild(table);
    }

    async function loadCodeAuditJobDetail(jobId) {
        if (!jobId) {
            return;
        }
        try {
            const detail = await caFetchJSON('/api/code-audit/jobs/' + encodeURIComponent(jobId) + '?include=findings,logs&logs_tail=100');
            state.activeJobId = jobId;
            state.activeJob = detail;
            state.findings = Array.isArray(detail.findings) ? detail.findings : [];
            renderCodeAuditJobDetail(detail);
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    function renderCodeAuditJobDetail(detail) {
        const box = caById('code-audit-job-detail');
        if (!box) {
            return;
        }
        showDegradedBanner(detail);
        const statsBox = caById('code-audit-job-stats');
        if (statsBox) {
            statsBox.textContent = '';
            const head = caEl('div', 'ca-detail-head');
            head.appendChild(renderEngineBadge(detail.engine, detail.degraded));
            head.appendChild(renderStatusBadge(detail.status));
            head.appendChild(caEl('span', 'ca-job-id', String(detail.id)));
            statsBox.appendChild(head);
            const stats = detail.stats || {};
            const statsRow = caEl('div', 'ca-detail-stats');
            [
                ['files_scanned', caT('codeAudit.statFiles', '扫描文件')],
                ['findings_count', caT('codeAudit.findingsTitle', '审计发现')],
                ['tokens_used', caT('codeAudit.statTokens', '消耗 Token')]
            ].forEach(function (pair) {
                const cell = caEl('span', 'ca-stat-cell');
                cell.appendChild(caEl('span', 'ca-stat-label', pair[1]));
                cell.appendChild(caEl('span', 'ca-stat-value', String(stats[pair[0]] || 0)));
                statsRow.appendChild(cell);
            });
            statsBox.appendChild(statsRow);
            if (detail.error) {
                statsBox.appendChild(caEl('div', 'ca-job-error', String(detail.error)));
            }
        }
        const logsBox = caById('code-audit-job-logs');
        if (logsBox) {
            logsBox.textContent = '';
            (Array.isArray(detail.logs) ? detail.logs : []).forEach(function (line) {
                appendCodeAuditJobLog(logsBox, line);
            });
            if (!detail.logs || detail.logs.length === 0) {
                logsBox.appendChild(caEl('div', 'ca-empty', caT('codeAudit.noLogs', '暂无执行日志')));
            }
        }
        renderCodeAuditFindings();
        box.hidden = false;
        loadCodeAuditJobUsage(detail);
    }

    async function loadCodeAuditJobUsage(detail) {
        const usageBox = caById('code-audit-job-usage');
        if (!usageBox || !detail || !detail.id) {
            return;
        }
        const jobId = String(detail.id);
        const projectId = String(detail.project_id || state.projectId || caCurrentProjectId() || '');
        const statsTokens = Number((detail.stats && detail.stats.tokens_used) || 0);
        const runKey = 'codeaudit:' + jobId;

        usageBox.textContent = '';
        usageBox.hidden = false;
        usageBox.appendChild(caEl('div', 'ca-usage-title',
            caT('codeAudit.usageSummaryTitle', 'Token 计量摘要')));

        const summaryRow = caEl('div', 'ca-usage-row');
        summaryRow.appendChild(caEl('span', 'ca-usage-chip',
            caT('codeAudit.statTokens', '消耗 Token') + ': ' + statsTokens.toLocaleString('en-US')));

        try {
            const qs = '/api/usage/entries?kind=code_audit&limit=50'
                + (projectId ? '&project_id=' + encodeURIComponent(projectId) : '');
            const page = await caFetchJSON(qs);
            if (state.activeJobId !== jobId) {
                return;
            }
            const entries = Array.isArray(page && page.entries) ? page.entries : [];
            const matched = entries.filter(function (e) {
                return String(e && e.run_id || '') === runKey;
            });
            if (matched.length > 0) {
                let totalTok = 0;
                let promptTok = 0;
                let completionTok = 0;
                let totalCost = 0;
                let hasCost = false;
                matched.forEach(function (e) {
                    totalTok += Number(e.total_tokens || 0);
                    promptTok += Number(e.prompt_tokens || 0);
                    completionTok += Number(e.completion_tokens || 0);
                    if (e.cost !== null && e.cost !== undefined && !Number.isNaN(Number(e.cost))) {
                        totalCost += Number(e.cost);
                        hasCost = true;
                    }
                });
                summaryRow.appendChild(caEl('span', 'ca-usage-chip',
                    caT('codeAudit.usageCalls', '计量调用') + ': ' + String(matched.length)));
                summaryRow.appendChild(caEl('span', 'ca-usage-chip',
                    'In/Out/Total: ' + promptTok.toLocaleString('en-US')
                    + ' / ' + completionTok.toLocaleString('en-US')
                    + ' / ' + totalTok.toLocaleString('en-US')));
                summaryRow.appendChild(caEl('span', 'ca-usage-chip',
                    caT('codeAudit.usageCost', '派生金额') + ': '
                    + (hasCost ? totalCost.toFixed(6) : '—')));
            } else {
                summaryRow.appendChild(caEl('span', 'ca-usage-muted',
                    caT('codeAudit.usageNoEntries', '暂无细粒度计量条目（以作业 tokens_used 为准）')));
            }
        } catch (_err) {
            summaryRow.appendChild(caEl('span', 'ca-usage-muted',
                caT('codeAudit.usageNoEntries', '暂无细粒度计量条目（以作业 tokens_used 为准）')));
        }
        usageBox.appendChild(summaryRow);
    }

    function appendCodeAuditJobLog(container, line) {
        const row = caEl('div', 'ca-log-line');
        // 日志属不可信内容：仅 textContent 渲染，绝不拼 HTML 字符串
        row.textContent = String(line);
        container.appendChild(row);
    }

    // ---------- 发现列表与复核 ----------

    function codeAuditFindingVisible(finding) {
        const sevFilter = state.findingsFilter.severity;
        const statusFilter = state.findingsFilter.status;
        if (sevFilter) {
            const order = SEVERITY_ORDER.indexOf(String(finding.severity || '').toLowerCase());
            const floor = SEVERITY_ORDER.indexOf(sevFilter);
            if (order < 0 || order > floor) {
                return false;
            }
        }
        if (statusFilter && String(finding.status || '') !== statusFilter) {
            return false;
        }
        return true;
    }

    function renderCodeAuditFindings() {
        const list = caById('code-audit-findings-list');
        if (!list) {
            return;
        }
        list.textContent = '';
        const visible = state.findings.filter(codeAuditFindingVisible);
        if (visible.length === 0) {
            list.appendChild(caEl('div', 'ca-empty', caT('codeAudit.noFindings', '暂无审计发现')));
            return;
        }
        visible.forEach(function (finding) {
            const card = caEl('div', 'ca-finding-card');

            const head = caEl('div', 'ca-finding-head');
            head.appendChild(renderSeverityBadge(finding.severity));
            head.appendChild(caEl('span', 'ca-finding-title', String(finding.title || '')));
            const badge = caEl('span', 'ca-finding-status ca-fstatus-' + String(finding.status || 'open'),
                String(finding.status || 'open'));
            head.appendChild(badge);
            card.appendChild(head);

            const meta = caEl('div', 'ca-finding-meta');
            meta.appendChild(caEl('span', 'ca-finding-loc',
                String(finding.file || '-') + ':' + String(finding.line_start || 0) + '-' + String(finding.line_end || 0)));
            meta.appendChild(caEl('span', 'ca-finding-cat', String(finding.category || '-')));
            meta.appendChild(caEl('span', 'ca-finding-conf', String(finding.confidence || '-')));
            card.appendChild(meta);

            if (finding.snippet) {
                const snippet = caEl('pre', 'ca-finding-snippet');
                // 恶意 <script> / <img onerror> 片段在此被纯文本渲染，无法执行
                snippet.textContent = String(finding.snippet);
                card.appendChild(snippet);
            }
            if (finding.description) {
                card.appendChild(caEl('p', 'ca-finding-desc', String(finding.description)));
            }
            if (finding.evidence) {
                const evidence = caEl('pre', 'ca-finding-evidence');
                evidence.textContent = String(finding.evidence);
                card.appendChild(evidence);
            }
            if (finding.suggestion) {
                card.appendChild(caEl('p', 'ca-finding-suggestion',
                    caT('codeAudit.suggestion', '修复建议') + ': ' + String(finding.suggestion)));
            }
            if (finding.review_note) {
                card.appendChild(caEl('p', 'ca-finding-note',
                    caT('codeAudit.reviewNote', '复核备注') + ': ' + String(finding.review_note)));
            }

            const reviewRow = caEl('div', 'ca-finding-review');
            reviewRow.setAttribute('data-require-permission', 'codeaudit:write');
            const note = document.createElement('input');
            note.type = 'text';
            note.className = 'ca-finding-note-input';
            note.placeholder = caT('codeAudit.reviewNotePlaceholder', '复核备注（可选）');
            reviewRow.appendChild(note);
            [
                ['confirmed', 'markConfirmed', '确认'],
                ['false_positive', 'markFalsePositive', '误报'],
                ['fixed', 'markFixed', '已修复']
            ].forEach(function (triple) {
                const btn = caEl('button', 'btn btn-small', caT('codeAudit.' + triple[1], triple[2]));
                btn.addEventListener('click', function () {
                    codeAuditSubmitFindingStatus(finding.id, triple[0], note.value);
                });
                reviewRow.appendChild(btn);
            });
            card.appendChild(reviewRow);
            list.appendChild(card);
        });
    }

    async function codeAuditSubmitFindingStatus(findingId, status, note) {
        if (!findingId || !status) {
            return;
        }
        try {
            await caFetchJSON('/api/code-audit/findings/' + encodeURIComponent(findingId) + '/status', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ status: status, note: String(note || '').trim() })
            });
            await loadCodeAuditJobDetail(state.activeJobId);
            await refreshCodeAuditJobs();
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    async function codeAuditCancelJob(jobId) {
        const id = jobId || state.activeJobId;
        if (!id) {
            return;
        }
        if (!window.confirm(caT('codeAudit.confirmCancel', '确定取消该审计作业？'))) {
            return;
        }
        try {
            await caFetchJSON('/api/code-audit/jobs/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
            await refreshCodeAuditJobs();
            if (state.activeJobId === id) {
                await loadCodeAuditJobDetail(id);
            }
        } catch (err) {
            alert(caT('codeAudit.errorPrefix', '操作失败') + ': ' + err.message);
        }
    }

    // ---------- 轮询生命周期 ----------

    function caPageActive() {
        const page = caById('page-code-audit');
        return Boolean(page && page.classList && page.classList.contains('active'));
    }

    function startCodeAuditJobPolling() {
        stopCodeAuditJobPolling();
        state.pollTimer = setInterval(async function () {
            if (!caPageActive() || !state.activeJobId) {
                stopCodeAuditJobPolling();
                return;
            }
            try {
                const detail = await caFetchJSON('/api/code-audit/jobs/' + encodeURIComponent(state.activeJobId) + '?include=findings,logs&logs_tail=100');
                state.activeJob = detail;
                state.findings = Array.isArray(detail.findings) ? detail.findings : [];
                renderCodeAuditJobDetail(detail);
                const active = detail.status === 'pending' || detail.status === 'planning' || detail.status === 'running';
                if (!active) {
                    stopCodeAuditJobPolling();
                    refreshCodeAuditJobs();
                }
            } catch (err) {
                stopCodeAuditJobPolling();
            }
        }, CODE_AUDIT_POLL_MS);
    }

    function stopCodeAuditJobPolling() {
        if (state.pollTimer) {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
        }
    }

    // ---------- 页面初始化 ----------

    function bindCodeAuditEvents() {
        const select = caById('code-audit-project-select');
        if (select) {
            select.addEventListener('change', async function () {
                state.projectId = select.value;
                state.uploadMeta = null;
                state.plan = null;
                state.activeJobId = '';
                state.findings = [];
                stopCodeAuditJobPolling();
                const detail = caById('code-audit-job-detail');
                if (detail) {
                    detail.hidden = true;
                }
                await refreshCodeAuditJobs();
            });
        }
        document.querySelectorAll('input[name="code-audit-source-mode"]').forEach(function (radio) {
            radio.addEventListener('change', function () {
                if (radio.checked) {
                    state.sourceMode = radio.value;
                }
                const uploadInput = caById('code-audit-upload-input');
                const pathInput = caById('code-audit-server-path-input');
                if (uploadInput) {
                    uploadInput.hidden = state.sourceMode !== 'upload';
                }
                if (pathInput) {
                    pathInput.hidden = state.sourceMode !== 'server_path';
                }
            });
        });
        const sevFilter = caById('code-audit-findings-severity');
        if (sevFilter) {
            sevFilter.addEventListener('change', function () {
                state.findingsFilter.severity = sevFilter.value;
                renderCodeAuditFindings();
            });
        }
        const statusFilter = caById('code-audit-findings-status');
        if (statusFilter) {
            statusFilter.addEventListener('change', function () {
                state.findingsFilter.status = statusFilter.value;
                renderCodeAuditFindings();
            });
        }
    }

    async function initCodeAuditPage() {
        bindCodeAuditEvents();
        refreshCodeAuditProjectSelector();
        if (!state.projectId && typeof prefetchProjectsForChat === 'function') {
            try {
                await prefetchProjectsForChat();
                refreshCodeAuditProjectSelector();
            } catch (e) {
                // 项目列表预取失败不阻塞工作台
            }
        }
        await refreshCodeAuditJobs();
        if (state.activeJobId) {
            await loadCodeAuditJobDetail(state.activeJobId);
            startCodeAuditJobPolling();
        }
    }

    // ---------- window 暴露（onclick 绑定；rbac-guards 统一按 codeaudit:write 包 requirePermission） ----------

    window.codeAuditUploadFile = codeAuditUploadFile;
    window.codeAuditPreviewPlan = codeAuditPreviewPlan;
    window.codeAuditStartJob = codeAuditStartJob;
    window.codeAuditCancelJob = codeAuditCancelJob;
    window.codeAuditSubmitFindingStatus = codeAuditSubmitFindingStatus;
    window.initCodeAuditPage = initCodeAuditPage;
    window.codeAuditEngineBadgeText = codeAuditEngineBadgeText;
    window.codeAuditStatusBadgeText = codeAuditStatusBadgeText;
})();
