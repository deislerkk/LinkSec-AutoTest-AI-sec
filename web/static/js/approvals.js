// 审批中心工作台（线 6 Task 2 转正，对接 GET /api/approvals & POST /api/approvals/:id/{approve,deny}）
// 安全纪律：纯 createElement + textContent 渲染防 XSS；认证统一走全局 apiFetch。
(function () {
    'use strict';

    const AP_STATE = {
        initialized: false,
        loading: false,
        statusFilter: '',
        limit: 20,
        offset: 0,
        total: 0,
        items: [],
        lastIntake: null,
    };

    const AP_ACTION_LABELS = {
        c2_command: ['approvalsPage.actionC2', 'C2 指令'],
        webshell_exec: ['approvalsPage.actionWebshell', 'WebShell 执行'],
        terminal_command: ['approvalsPage.actionTerminal', '终端命令'],
        skill_exec: ['approvalsPage.actionSkill', '技能执行'],
        payload_generate: ['approvalsPage.actionPayload', '载荷生成'],
        code_audit_patch: ['approvalsPage.actionCodeAuditPatch', '代码补丁'],
        tool_install: ['approvalsPage.actionToolInstall', '工具安装'],
    };

    // 契约 v1.1 §6 风险分级展示映射（若单据直接含 risk_level 字段则优先采用）
    const AP_DEFAULT_RISK = {
        c2_command: 'critical',
        webshell_exec: 'critical',
        terminal_command: 'high',
        payload_generate: 'high',
        skill_exec: 'high',
        code_audit_patch: 'high',
        tool_install: 'high',
    };

    function apT(key, fallback) {
        if (typeof window.t === 'function') {
            const v = window.t(key);
            if (v && v !== key) return v;
        }
        return fallback || key;
    }

    function apEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function apClear(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function apFetch(url, options) {
        if (typeof apiFetch === 'function') {
            return apiFetch(url, options);
        }
        return fetch(url, options);
    }

    function apCurrentUsername() {
        try {
            if (typeof authUser !== 'undefined' && authUser && authUser.username) {
                return String(authUser.username).trim();
            }
            if (window.authUser && window.authUser.username) {
                return String(window.authUser.username).trim();
            }
        } catch (_err) {
            // ignore
        }
        return '';
    }

    function apToast(msg, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(msg, type || 'info');
            return;
        }
        const banner = document.getElementById('ap-error-banner');
        if (banner) {
            banner.textContent = String(msg || '');
            banner.className = 'ap-error-banner ' + (type ? 'ap-banner-' + type : '');
            banner.hidden = !msg;
        }
    }

    function apActionLabel(actionType) {
        const cfg = AP_ACTION_LABELS[String(actionType || '')];
        if (cfg) return apT(cfg[0], cfg[1]);
        return String(actionType || '—');
    }

    function apRiskLevel(ticket) {
        const explicit = String((ticket && ticket.risk_level) || '').trim().toLowerCase();
        if (explicit === 'critical' || explicit === 'high') return explicit;
        return AP_DEFAULT_RISK[String((ticket && ticket.action_type) || '')] || 'high';
    }

    function apStatusLabel(status) {
        switch (String(status || '')) {
            case 'pending': return apT('approvalsPage.statusPending', '待审批');
            case 'approved': return apT('approvalsPage.statusApproved', '已通过');
            case 'denied': return apT('approvalsPage.statusDenied', '已驳回');
            case 'executed': return apT('approvalsPage.statusExecuted', '已执行');
            case 'failed': return apT('approvalsPage.statusFailed', '执行失败');
            default: return String(status || '—');
        }
    }

    function showApprovalIntakeBanner(intake) {
        AP_STATE.lastIntake = intake || null;
        const banner = document.getElementById('ap-intake-banner');
        if (!banner) return;
        apClear(banner);
        if (!intake || !intake.approval_id) {
            banner.hidden = true;
            return;
        }
        banner.hidden = false;
        const title = apEl('div', 'ap-intake-title',
            apT('approvalsPage.intakeTitle', '高危操作已由治理 Gate 拦截受理（202 Accepted），等待人工审批'));
        const detail = apEl('div', 'ap-intake-detail');
        detail.textContent = 'ID: ' + String(intake.approval_id)
            + ' · ' + apActionLabel(intake.action_type)
            + ' · ' + apStatusLabel(intake.status || 'pending')
            + (intake.message ? ' — ' + String(intake.message) : '');
        banner.appendChild(title);
        banner.appendChild(detail);
    }

    function apSetLoading(isLoading) {
        AP_STATE.loading = !!isLoading;
        const btn = document.getElementById('ap-refresh-btn');
        const indicator = document.getElementById('ap-loading-indicator');
        if (btn) btn.disabled = AP_STATE.loading;
        if (indicator) {
            indicator.hidden = !AP_STATE.loading;
            indicator.textContent = apT('approvalsPage.loading', '正在加载审批单…');
        }
    }

    async function apRefresh() {
        if (AP_STATE.loading) return;
        const errBanner = document.getElementById('ap-error-banner');
        if (errBanner) {
            errBanner.hidden = true;
            errBanner.textContent = '';
        }
        apSetLoading(true);
        const params = new URLSearchParams();
        if (AP_STATE.statusFilter) params.set('status', AP_STATE.statusFilter);
        params.set('limit', String(AP_STATE.limit));
        params.set('offset', String(AP_STATE.offset));

        try {
            const resp = await apFetch('/api/approvals?' + params.toString());
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                apToast(data.error || apT('approvalsPage.loadFailed', '加载审批单失败'), 'error');
                return;
            }
            AP_STATE.items = Array.isArray(data.approvals) ? data.approvals : [];
            AP_STATE.total = Number(data.total || 0);
            apRenderList();
            apRenderPagination();
        } catch (err) {
            apToast(apT('approvalsPage.loadFailed', '加载审批单失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            apSetLoading(false);
        }
    }

    function apRenderPagination() {
        const meta = document.getElementById('ap-page-meta');
        const prevBtn = document.getElementById('ap-prev-btn');
        const nextBtn = document.getElementById('ap-next-btn');
        const total = AP_STATE.total;
        const start = total === 0 ? 0 : AP_STATE.offset + 1;
        const end = Math.min(total, AP_STATE.offset + AP_STATE.items.length);
        if (meta) {
            meta.textContent = apT('approvalsPage.totalLabel', '共') + ' ' + String(total)
                + ' (' + String(start) + '-' + String(end) + ')';
        }
        if (prevBtn) prevBtn.disabled = AP_STATE.offset <= 0;
        if (nextBtn) nextBtn.disabled = AP_STATE.offset + AP_STATE.limit >= total;
    }

    function apRenderList() {
        const box = document.getElementById('ap-list-container');
        if (!box) return;
        apClear(box);

        if (AP_STATE.items.length === 0) {
            box.appendChild(apEl('div', 'ap-empty',
                apT('approvalsPage.empty', '当前暂无审批单记录')));
            return;
        }

        const currentUser = apCurrentUsername();
        AP_STATE.items.forEach(function (ticket) {
            const card = apEl('div', 'ap-ticket-card');
            const risk = apRiskLevel(ticket);

            const head = apEl('div', 'ap-ticket-head');
            head.appendChild(apEl('span', 'ap-risk-badge ap-risk-' + risk,
                risk === 'critical'
                    ? apT('approvalsPage.riskCritical', '严重风险')
                    : apT('approvalsPage.riskHigh', '高危')));
            head.appendChild(apEl('span', 'ap-action-badge', apActionLabel(ticket.action_type)));
            head.appendChild(apEl('span', 'ap-status-badge ap-status-' + String(ticket.status || 'pending'),
                apStatusLabel(ticket.status)));
            head.appendChild(apEl('span', 'ap-ticket-title', ticket.display || ticket.action_type || ticket.id));
            head.appendChild(apEl('span', 'ap-ticket-id', ticket.id || '—'));
            card.appendChild(head);

            const reqLine = apEl('div', 'ap-ticket-request');
            const pathStr = String(ticket.method || '') + ' ' + String(ticket.path || '')
                + (ticket.query ? '?' + String(ticket.query) : '');
            reqLine.appendChild(apEl('code', 'ap-mono', pathStr.trim() || '—'));
            card.appendChild(reqLine);

            if (ticket.body_preview) {
                const preview = apEl('pre', 'ap-body-preview');
                preview.textContent = String(ticket.body_preview);
                card.appendChild(preview);
            }

            const meta = apEl('div', 'ap-ticket-meta');
            meta.appendChild(apEl('span', '', apT('approvalsPage.requester', '发起人') + ': ' + String(ticket.requester || 'anonymous')));
            meta.appendChild(apEl('span', '', apT('approvalsPage.createdAt', '创建时间') + ': ' + String(ticket.created_at || '—')));
            if (ticket.project_id) {
                meta.appendChild(apEl('span', '', apT('approvalsPage.projectId', '项目') + ': ' + String(ticket.project_id)));
            }
            if (ticket.decided_by) {
                meta.appendChild(apEl('span', '', apT('approvalsPage.decidedBy', '审批人') + ': '
                    + String(ticket.decided_by) + ' (' + String(ticket.decided_at || '—') + ')'));
            }
            if (ticket.decision_note) {
                meta.appendChild(apEl('span', '', apT('approvalsPage.decisionNote', '决策备注') + ': ' + String(ticket.decision_note)));
            }
            card.appendChild(meta);

            if (ticket.status === 'pending') {
                const actions = apEl('div', 'ap-ticket-actions');
                const noteInput = document.createElement('input');
                noteInput.type = 'text';
                noteInput.className = 'form-control ap-note-input';
                noteInput.placeholder = apT('approvalsPage.notePlaceholder', '审批备注（可选）');
                noteInput.maxLength = 500;

                const isSelf = Boolean(currentUser) && String(ticket.requester || '') === currentUser;

                const approveBtn = apEl('button', 'btn-primary btn-sm', apT('approvalsPage.approve', '通过'));
                approveBtn.type = 'button';
                approveBtn.setAttribute('data-require-permission', 'approval:write');
                const denyBtn = apEl('button', 'btn-danger btn-sm', apT('approvalsPage.deny', '驳回'));
                denyBtn.type = 'button';
                denyBtn.setAttribute('data-require-permission', 'approval:write');

                if (isSelf) {
                    approveBtn.classList.add('ap-sod-disabled');
                    denyBtn.classList.add('ap-sod-disabled');
                    approveBtn.disabled = true;
                    denyBtn.disabled = true;
                    approveBtn.setAttribute('aria-disabled', 'true');
                    denyBtn.setAttribute('aria-disabled', 'true');
                    approveBtn.title = apT('approvalsPage.sodBlockedHint', '职责分离：不可审批自己发起的请求');
                    denyBtn.title = apT('approvalsPage.sodBlockedHint', '职责分离：不可审批自己发起的请求');
                } else {
                    approveBtn.addEventListener('click', function () {
                        window.apApproveTicket(ticket.id, noteInput.value);
                    });
                    denyBtn.addEventListener('click', function () {
                        window.apDenyTicket(ticket.id, noteInput.value);
                    });
                }

                actions.appendChild(noteInput);
                actions.appendChild(approveBtn);
                actions.appendChild(denyBtn);
                if (isSelf) {
                    actions.appendChild(apEl('span', 'ap-sod-hint',
                        apT('approvalsPage.sodBlockedHint', '职责分离：不可审批自己发起的请求')));
                }
                card.appendChild(actions);
            }

            box.appendChild(card);
        });

        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
        apEnforceSodDisabled();
    }

    function apEnforceSodDisabled() {
        const box = document.getElementById('ap-list-container');
        if (!box) return;
        box.querySelectorAll('.ap-sod-disabled').forEach(function (btn) {
            btn.disabled = true;
            btn.setAttribute('aria-disabled', 'true');
        });
    }

    async function apSubmitDecision(id, suffix, note) {
        if (!id) return;
        try {
            const resp = await apFetch('/api/approvals/' + encodeURIComponent(id) + suffix, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ note: String(note || '').trim() }),
            });
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                apToast(data.error || apT('approvalsPage.decideFailed', '审批决策失败'), 'error');
                return;
            }
            apToast(suffix === '/approve'
                ? apT('approvalsPage.approvedSuccess', '审批已通过')
                : apT('approvalsPage.deniedSuccess', '审批已驳回'), 'success');
            await apRefresh();
        } catch (err) {
            apToast(apT('approvalsPage.decideFailed', '审批决策失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        }
    }

    function apApproveTicket(id, note) {
        return apSubmitDecision(id, '/approve', note);
    }

    function apDenyTicket(id, note) {
        return apSubmitDecision(id, '/deny', note);
    }

    async function initApprovalsPage() {
        if (!AP_STATE.initialized) {
            AP_STATE.initialized = true;
            const statusSel = document.getElementById('ap-status-filter');
            if (statusSel) {
                statusSel.addEventListener('change', function () {
                    AP_STATE.statusFilter = statusSel.value;
                    AP_STATE.offset = 0;
                    apRefresh();
                });
            }
            const refreshBtn = document.getElementById('ap-refresh-btn');
            if (refreshBtn) {
                refreshBtn.addEventListener('click', function () { apRefresh(); });
            }
            const prevBtn = document.getElementById('ap-prev-btn');
            if (prevBtn) {
                prevBtn.addEventListener('click', function () {
                    AP_STATE.offset = Math.max(0, AP_STATE.offset - AP_STATE.limit);
                    apRefresh();
                });
            }
            const nextBtn = document.getElementById('ap-next-btn');
            if (nextBtn) {
                nextBtn.addEventListener('click', function () {
                    AP_STATE.offset += AP_STATE.limit;
                    apRefresh();
                });
            }
        }
        if (AP_STATE.lastIntake) {
            showApprovalIntakeBanner(AP_STATE.lastIntake);
        }
        await apRefresh();
        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
        apEnforceSodDisabled();
    }

    window.initApprovalsPage = initApprovalsPage;
    window.apRefresh = apRefresh;
    window.apApproveTicket = apApproveTicket;
    window.apDenyTicket = apDenyTicket;
    window.showApprovalIntakeBanner = showApprovalIntakeBanner;
})();
