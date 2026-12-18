// 工具巡检工作台（P3 前端转正，对接 GET /api/tools/status & POST /api/tools/repair-all，纯 textContent 渲染）
(function () {
    'use strict';

    const TI_STATE = {
        initialized: false,
        loading: false,
        repairing: false,
        statusData: null,
        lastRepair: null,
    };

    function tiT(key, fallback) {
        if (typeof window.t === 'function') {
            const v = window.t(key);
            if (v && v !== key) return v;
        }
        return fallback || key;
    }

    function tiEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function tiClear(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function tiFetch(url, options) {
        if (typeof window.authFetch === 'function') {
            return window.authFetch(url, options);
        }
        return fetch(url, options);
    }

    function tiToast(msg, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(msg, type || 'info');
            return;
        }
        const banner = document.getElementById('ti-error-banner');
        if (banner) {
            banner.textContent = String(msg || '');
            banner.className = 'ti-error-banner ' + (type ? 'ti-banner-' + type : '');
            banner.hidden = !msg;
        }
    }

    function tiSetLoading(isLoading, message) {
        TI_STATE.loading = !!isLoading;
        const refreshBtn = document.getElementById('ti-refresh-btn');
        const repairBtn = document.getElementById('ti-repair-btn');
        const banner = document.getElementById('ti-loading-banner');
        if (refreshBtn) refreshBtn.disabled = TI_STATE.loading || TI_STATE.repairing;
        if (repairBtn) repairBtn.disabled = TI_STATE.loading || TI_STATE.repairing;
        if (banner) {
            banner.hidden = !(TI_STATE.loading || TI_STATE.repairing);
            banner.textContent = message || tiT('toolsInspect.loadingHint', '正在逐项探测工具链状态，缺失工具较多时串行探测可能需要数十秒，请稍候…');
        }
    }

    async function tiCopyText(text, btn) {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                const prev = btn.textContent;
                btn.textContent = tiT('toolsInspect.copied', '已复制');
                setTimeout(function () { btn.textContent = prev; }, 1500);
            }
        } catch (_err) {
            tiToast(tiT('toolsInspect.copyFailed', '复制失败，请手动复制命令'), 'error');
        }
    }

    function tiRenderStatus(data) {
        const tools = (data && Array.isArray(data.tools)) ? data.tools : [];
        const missing = (data && Array.isArray(data.missing)) ? data.missing : [];
        const total = Number((data && data.total !== undefined) ? data.total : tools.length);
        const availableCount = Number((data && data.available_count !== undefined) ? data.available_count : 0);
        const missingCount = missing.length;

        const kpiTotal = document.getElementById('ti-kpi-total');
        const kpiAvail = document.getElementById('ti-kpi-available');
        const kpiMissing = document.getElementById('ti-kpi-missing');
        if (kpiTotal) kpiTotal.textContent = String(total);
        if (kpiAvail) kpiAvail.textContent = String(availableCount);
        if (kpiMissing) kpiMissing.textContent = String(missingCount);

        const missingBanner = document.getElementById('ti-missing-banner');
        if (missingBanner) {
            if (missingCount > 0) {
                missingBanner.hidden = false;
                missingBanner.textContent = tiT('toolsInspect.missingBanner', '当前缺失工具')
                    + ' (' + String(missingCount) + '): ' + missing.join(', ');
            } else {
                missingBanner.hidden = true;
                missingBanner.textContent = '';
            }
        }

        const tbody = document.getElementById('ti-tools-tbody');
        if (!tbody) return;
        tiClear(tbody);

        if (tools.length === 0) {
            const tr = tiEl('tr');
            const td = tiEl('td', 'ti-empty-cell', tiT('toolsInspect.empty', '未获取到工具链清单'));
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        tools.forEach(function (tool) {
            const tr = tiEl('tr');

            const nameTd = tiEl('td');
            const nameStrong = tiEl('div', 'ti-tool-name', tool.name || '—');
            const titleSub = tiEl('div', 'ti-tool-title', tool.title || '');
            nameTd.appendChild(nameStrong);
            if (tool.title) nameTd.appendChild(titleSub);
            tr.appendChild(nameTd);

            tr.appendChild(tiEl('td', 'ti-tool-desc', tool.desc || '—'));

            const statusTd = tiEl('td');
            const badge = tiEl('span', 'ti-status-badge ' + (tool.available ? 'ti-status-ok' : 'ti-status-missing'),
                tool.available ? tiT('toolsInspect.statusAvailable', '就绪') : tiT('toolsInspect.statusMissing', '缺失'));
            statusTd.appendChild(badge);
            tr.appendChild(statusTd);

            tr.appendChild(tiEl('td', 'ti-mono', tool.version || '—'));
            tr.appendChild(tiEl('td', 'ti-mono ti-path-cell', tool.path || '—'));

            const cmdTd = tiEl('td');
            if (tool.install_cmd) {
                const cmdWrap = tiEl('div', 'ti-cmd-wrap');
                cmdWrap.appendChild(tiEl('code', 'ti-cmd-code', tool.install_cmd));
                const copyBtn = tiEl('button', 'btn-secondary btn-sm', tiT('toolsInspect.copyCmd', '复制'));
                copyBtn.type = 'button';
                copyBtn.addEventListener('click', function () {
                    tiCopyText(tool.install_cmd, copyBtn);
                });
                cmdWrap.appendChild(copyBtn);
                cmdTd.appendChild(cmdWrap);
            } else {
                cmdTd.textContent = '—';
            }
            tr.appendChild(cmdTd);

            tbody.appendChild(tr);
        });
    }

    function tiRenderRepairResult(data) {
        const panel = document.getElementById('ti-repair-panel');
        if (!panel) return;
        tiClear(panel);

        if (!data) {
            panel.hidden = true;
            return;
        }

        const repaired = Array.isArray(data.repaired) ? data.repaired : [];
        const failed = Array.isArray(data.failed) ? data.failed : [];
        const total = Number(data.total !== undefined ? data.total : (repaired.length + failed.length));
        const summary = String(data.summary || '');

        panel.hidden = false;
        panel.appendChild(tiEl('div', 'ti-repair-title', tiT('toolsInspect.repairResultTitle', '工具链修复与手工指引结果')));

        const metaRow = tiEl('div', 'ti-repair-meta');
        metaRow.appendChild(tiEl('span', 'ti-repair-chip',
            tiT('toolsInspect.repairedCount', '自动修复成功') + ': ' + String(repaired.length)));
        metaRow.appendChild(tiEl('span', 'ti-repair-chip ti-repair-chip-warn',
            tiT('toolsInspect.manualGuideCount', '需手工安装 / 跳过') + ': ' + String(failed.length)));
        metaRow.appendChild(tiEl('span', 'ti-repair-chip',
            tiT('toolsInspect.totalTools', '工具总数') + ': ' + String(total)));
        panel.appendChild(metaRow);

        if (summary) {
            panel.appendChild(tiEl('p', 'ti-repair-summary', summary));
        }

        if (repaired.length === 0) {
            panel.appendChild(tiEl('p', 'ti-repair-honest-note',
                tiT('toolsInspect.honestEmptyNote', '说明：当前版本不自动执行特权安装，repaired 恒为 0；请依据下方手工安装指引在宿主环境部署缺失工具。')));
        }

        if (failed.length > 0) {
            const list = tiEl('ul', 'ti-repair-failed-list');
            failed.forEach(function (item) {
                const li = tiEl('li', 'ti-repair-failed-item');
                li.appendChild(tiEl('strong', 'ti-mono', item.name || '—'));
                li.appendChild(tiEl('span', 'ti-repair-reason', ' — ' + (item.reason || '')));
                list.appendChild(li);
            });
            panel.appendChild(list);
        }
    }

    async function tiRefresh() {
        if (TI_STATE.loading) return;
        const errBanner = document.getElementById('ti-error-banner');
        if (errBanner) {
            errBanner.hidden = true;
            errBanner.textContent = '';
        }
        tiSetLoading(true, tiT('toolsInspect.loadingHint', '正在逐项探测工具链状态，缺失工具较多时串行探测可能需要数十秒，请稍候…'));
        try {
            const resp = await tiFetch('/api/tools/status');
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                tiToast(data.error || tiT('toolsInspect.loadFailed', '获取工具链状态失败'), 'error');
                return;
            }
            TI_STATE.statusData = data;
            tiRenderStatus(data);
        } catch (err) {
            tiToast(tiT('toolsInspect.loadFailed', '获取工具链状态失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            tiSetLoading(false);
        }
    }

    async function tiRepairAll() {
        if (TI_STATE.repairing || TI_STATE.loading) return;
        TI_STATE.repairing = true;
        tiSetLoading(true, tiT('toolsInspect.repairingHint', '正在生成缺失工具的修复指引，请稍候…'));
        try {
            const resp = await tiFetch('/api/tools/repair-all', { method: 'POST' });
            const data = await resp.json().catch(function () { return {}; });
            if (resp.status === 429) {
                tiToast(data.error || tiT('toolsInspect.rateLimited', '操作过于频繁（每分钟限 1 次），请稍后再试'), 'error');
                return;
            }
            if (!resp.ok) {
                tiToast(data.error || tiT('toolsInspect.repairFailed', '获取修复指引失败'), 'error');
                return;
            }
            TI_STATE.lastRepair = data;
            tiRenderRepairResult(data);
        } catch (err) {
            tiToast(tiT('toolsInspect.repairFailed', '获取修复指引失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            TI_STATE.repairing = false;
            tiSetLoading(false);
        }
    }

    async function initToolsInspectPage() {
        if (!TI_STATE.initialized) {
            TI_STATE.initialized = true;
            const refreshBtn = document.getElementById('ti-refresh-btn');
            if (refreshBtn) refreshBtn.addEventListener('click', function () { tiRefresh(); });

            const repairBtn = document.getElementById('ti-repair-btn');
            if (repairBtn) repairBtn.addEventListener('click', function () { window.tiRepairAll(); });
        }
        await tiRefresh();
        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
    }

    window.initToolsInspectPage = initToolsInspectPage;
    window.tiRefresh = tiRefresh;
    window.tiRepairAll = tiRepairAll;
})();
