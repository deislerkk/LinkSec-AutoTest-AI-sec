// 组件管理工作台（线 6 Task 3 转正，对接 GET /api/components & GET /api/components/stats）
// 安全纪律：纯 createElement + textContent 渲染防 XSS；认证统一走全局 apiFetch。
(function () {
    'use strict';

    const CMP_STATE = {
        initialized: false,
        loading: false,
        projectId: '',
        hostFilter: '',
        limit: 50,
        offset: 0,
        total: 0,
        items: [],
        stats: { total: 0, with_vulns: 0, by_host: {} },
    };

    function cmpT(key, fallback) {
        if (typeof window.t === 'function') {
            const v = window.t(key);
            if (v && v !== key) return v;
        }
        return fallback || key;
    }

    function cmpEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function cmpClear(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function cmpFetch(url, options) {
        if (typeof apiFetch === 'function') {
            return apiFetch(url, options);
        }
        return fetch(url, options);
    }

    function cmpToast(msg, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(msg, type || 'info');
            return;
        }
        const banner = document.getElementById('cmp-error-banner');
        if (banner) {
            banner.textContent = String(msg || '');
            banner.className = 'cmp-error-banner ' + (type ? 'cmp-banner-' + type : '');
            banner.hidden = !msg;
        }
    }

    function cmpSetLoading(isLoading) {
        CMP_STATE.loading = !!isLoading;
        const btn = document.getElementById('cmp-refresh-btn');
        const indicator = document.getElementById('cmp-loading-indicator');
        if (btn) btn.disabled = CMP_STATE.loading;
        if (indicator) {
            indicator.hidden = !CMP_STATE.loading;
            indicator.textContent = cmpT('componentsPage.loading', '正在加载组件台账…');
        }
    }

    async function cmpLoadProjects() {
        const select = document.getElementById('cmp-project-select');
        if (!select) return;
        const activeFromGlobal = (typeof window.getActiveProjectId === 'function')
            ? String(window.getActiveProjectId() || '').trim()
            : '';
        const prev = CMP_STATE.projectId || activeFromGlobal || select.value;

        try {
            const resp = await cmpFetch('/api/projects');
            if (!resp.ok) return;
            const data = await resp.json().catch(function () { return {}; });
            const projects = Array.isArray(data) ? data : (data.projects || data.items || []);
            cmpClear(select);
            if (projects.length === 0) {
                const emptyOpt = cmpEl('option', '', cmpT('componentsPage.noProjects', '暂无项目'));
                emptyOpt.value = '';
                select.appendChild(emptyOpt);
                CMP_STATE.projectId = '';
                return;
            }
            projects.forEach(function (p) {
                const opt = cmpEl('option', '', (p.name || p.id) + ' (' + p.id + ')');
                opt.value = p.id;
                select.appendChild(opt);
            });
            if (prev && projects.some(function (p) { return p.id === prev; })) {
                select.value = prev;
            } else {
                select.value = projects[0].id;
            }
            CMP_STATE.projectId = select.value;
        } catch (_err) {
            // 保持已有选项
        }
    }

    function cmpRenderStats(stats) {
        const totalEl = document.getElementById('cmp-kpi-total');
        const vulnsEl = document.getElementById('cmp-kpi-vulns');
        const hostsEl = document.getElementById('cmp-kpi-hosts');
        const byHost = (stats && stats.by_host && typeof stats.by_host === 'object') ? stats.by_host : {};
        const hostKeys = Object.keys(byHost).sort();

        if (totalEl) totalEl.textContent = String(Number((stats && stats.total) || 0));
        if (vulnsEl) vulnsEl.textContent = String(Number((stats && stats.with_vulns) || 0));
        if (hostsEl) hostsEl.textContent = String(hostKeys.length);

        const hostBox = document.getElementById('cmp-by-host-list');
        if (!hostBox) return;
        cmpClear(hostBox);
        if (hostKeys.length === 0) {
            hostBox.appendChild(cmpEl('span', 'cmp-empty-inline',
                cmpT('componentsPage.noHostStats', '暂无主机分布统计')));
            return;
        }
        hostKeys.forEach(function (host) {
            const chip = cmpEl('button', 'cmp-host-chip' + (CMP_STATE.hostFilter === host ? ' active' : ''));
            chip.type = 'button';
            chip.textContent = host + ' (' + String(byHost[host]) + ')';
            chip.addEventListener('click', function () {
                const hostInput = document.getElementById('cmp-host-filter');
                const nextHost = CMP_STATE.hostFilter === host ? '' : host;
                CMP_STATE.hostFilter = nextHost;
                CMP_STATE.offset = 0;
                if (hostInput) hostInput.value = nextHost;
                cmpRefresh();
            });
            hostBox.appendChild(chip);
        });
    }

    function cmpRenderTable() {
        const tbody = document.getElementById('cmp-table-tbody');
        if (!tbody) return;
        cmpClear(tbody);

        if (CMP_STATE.items.length === 0) {
            const tr = cmpEl('tr');
            const td = cmpEl('td', 'cmp-empty-cell',
                cmpT('componentsPage.empty', '当前项目暂无扫描指纹提取的组件记录'));
            td.colSpan = 7;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        CMP_STATE.items.forEach(function (item) {
            const tr = cmpEl('tr');
            const hostPort = Number(item.port || 0) > 0
                ? String(item.host || '') + ':' + String(item.port)
                : String(item.host || '—');
            tr.appendChild(cmpEl('td', 'cmp-mono', hostPort));
            tr.appendChild(cmpEl('td', 'cmp-mono', String(item.proto || 'tcp').toUpperCase()));
            tr.appendChild(cmpEl('td', 'cmp-name-cell', item.name || '—'));
            tr.appendChild(cmpEl('td', 'cmp-mono', item.version || '—'));

            const vulnIds = Array.isArray(item.vuln_ids) ? item.vuln_ids : [];
            const vulnTd = cmpEl('td');
            const vulnBadge = cmpEl('span', 'cmp-vuln-badge ' + (vulnIds.length > 0 ? 'cmp-vuln-warn' : 'cmp-vuln-zero'),
                String(vulnIds.length));
            if (vulnIds.length > 0) {
                vulnBadge.title = vulnIds.join(', ');
            }
            vulnTd.appendChild(vulnBadge);
            tr.appendChild(vulnTd);

            tr.appendChild(cmpEl('td', 'cmp-source-cell', item.source || 'scan'));
            tr.appendChild(cmpEl('td', 'cmp-mono', item.updated_at || '—'));
            tbody.appendChild(tr);
        });
    }

    function cmpRenderPagination() {
        const meta = document.getElementById('cmp-page-meta');
        const prevBtn = document.getElementById('cmp-prev-btn');
        const nextBtn = document.getElementById('cmp-next-btn');
        const total = CMP_STATE.total;
        const start = total === 0 ? 0 : CMP_STATE.offset + 1;
        const end = Math.min(total, CMP_STATE.offset + CMP_STATE.items.length);
        if (meta) {
            meta.textContent = cmpT('componentsPage.totalLabel', '共') + ' ' + String(total)
                + ' (' + String(start) + '-' + String(end) + ')';
        }
        if (prevBtn) prevBtn.disabled = CMP_STATE.offset <= 0;
        if (nextBtn) nextBtn.disabled = CMP_STATE.offset + CMP_STATE.limit >= total;
    }

    async function cmpRefresh() {
        if (CMP_STATE.loading) return;
        const errBanner = document.getElementById('cmp-error-banner');
        if (errBanner) {
            errBanner.hidden = true;
            errBanner.textContent = '';
        }

        const select = document.getElementById('cmp-project-select');
        const projectId = String((select && select.value) || CMP_STATE.projectId || '').trim();
        if (!projectId) {
            CMP_STATE.items = [];
            CMP_STATE.total = 0;
            CMP_STATE.stats = { total: 0, with_vulns: 0, by_host: {} };
            cmpRenderStats(CMP_STATE.stats);
            cmpRenderTable();
            cmpRenderPagination();
            return;
        }
        CMP_STATE.projectId = projectId;

        const hostInput = document.getElementById('cmp-host-filter');
        CMP_STATE.hostFilter = hostInput ? String(hostInput.value || '').trim() : '';

        cmpSetLoading(true);
        const listParams = new URLSearchParams();
        listParams.set('project_id', projectId);
        if (CMP_STATE.hostFilter) listParams.set('host', CMP_STATE.hostFilter);
        listParams.set('limit', String(CMP_STATE.limit));
        listParams.set('offset', String(CMP_STATE.offset));

        const statsParams = new URLSearchParams();
        statsParams.set('project_id', projectId);

        try {
            const results = await Promise.all([
                cmpFetch('/api/components?' + listParams.toString()),
                cmpFetch('/api/components/stats?' + statsParams.toString()),
            ]);
            const listResp = results[0];
            const statsResp = results[1];
            const listData = await listResp.json().catch(function () { return {}; });
            const statsData = await statsResp.json().catch(function () { return {}; });

            if (!listResp.ok) {
                cmpToast(listData.error || cmpT('componentsPage.loadFailed', '加载组件台账失败'), 'error');
                return;
            }
            if (!statsResp.ok) {
                cmpToast(statsData.error || cmpT('componentsPage.statsFailed', '加载组件统计失败'), 'error');
            } else {
                CMP_STATE.stats = statsData;
            }
            CMP_STATE.items = Array.isArray(listData.components) ? listData.components : [];
            CMP_STATE.total = Number(listData.total || 0);
            cmpRenderStats(CMP_STATE.stats);
            cmpRenderTable();
            cmpRenderPagination();
        } catch (err) {
            cmpToast(cmpT('componentsPage.loadFailed', '加载组件台账失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            cmpSetLoading(false);
        }
    }

    async function initComponentsPage() {
        if (!CMP_STATE.initialized) {
            CMP_STATE.initialized = true;
            const projSel = document.getElementById('cmp-project-select');
            if (projSel) {
                projSel.addEventListener('change', function () {
                    CMP_STATE.projectId = projSel.value;
                    CMP_STATE.offset = 0;
                    cmpRefresh();
                });
            }
            const refreshBtn = document.getElementById('cmp-refresh-btn');
            if (refreshBtn) {
                refreshBtn.addEventListener('click', function () {
                    CMP_STATE.offset = 0;
                    cmpRefresh();
                });
            }
            const hostInput = document.getElementById('cmp-host-filter');
            if (hostInput) {
                hostInput.addEventListener('keydown', function (ev) {
                    if (ev.key === 'Enter') {
                        CMP_STATE.offset = 0;
                        cmpRefresh();
                    }
                });
            }
            const prevBtn = document.getElementById('cmp-prev-btn');
            if (prevBtn) {
                prevBtn.addEventListener('click', function () {
                    CMP_STATE.offset = Math.max(0, CMP_STATE.offset - CMP_STATE.limit);
                    cmpRefresh();
                });
            }
            const nextBtn = document.getElementById('cmp-next-btn');
            if (nextBtn) {
                nextBtn.addEventListener('click', function () {
                    CMP_STATE.offset += CMP_STATE.limit;
                    cmpRefresh();
                });
            }
        }
        await cmpLoadProjects();
        await cmpRefresh();
    }

    window.initComponentsPage = initComponentsPage;
    window.cmpRefresh = cmpRefresh;
})();
