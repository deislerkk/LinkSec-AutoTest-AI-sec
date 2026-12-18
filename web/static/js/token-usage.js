// Token 计量工作台（P3 前端转正，对接 /api/usage*，纯 textContent 渲染防 XSS）
(function () {
    'use strict';

    const TU_STATE = {
        initialized: false,
        loading: false,
        activeTab: 'projects',
        report: null,
        entries: [],
        entriesNextBefore: null,
        entriesRetained: 0,
        entriesRetainedSince: null,
        entriesLoading: false,
        priceTable: { currency: 'CNY', prices: [], updated_at: null },
        priceRows: [],
        projects: [],
    };

    const TU_KIND_KEYS = {
        analysis: 'tokenUsage.kindAnalysis',
        chain_analysis: 'tokenUsage.kindChainAnalysis',
        orchestration: 'tokenUsage.kindOrchestration',
        code_audit: 'tokenUsage.kindCodeAudit',
    };

    const TU_KIND_FALLBACK = {
        analysis: '对话分析',
        chain_analysis: '攻击链分析',
        orchestration: '任务编排',
        code_audit: '源码审计',
    };

    function tuT(key, fallback, opts) {
        if (typeof window.t === 'function') {
            const v = window.t(key, opts);
            if (v && v !== key) return v;
        }
        return fallback || key;
    }

    function tuEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function tuClear(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function tuToast(msg, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(msg, type || 'info');
            return;
        }
        const status = document.getElementById('tu-status-banner');
        if (status) {
            status.textContent = String(msg || '');
            status.className = 'tu-status-banner ' + (type ? 'tu-status-' + type : '');
            status.hidden = !msg;
        }
    }

    function tuFetch(url, options) {
        if (typeof window.authFetch === 'function') {
            return window.authFetch(url, options);
        }
        return fetch(url, options);
    }

    function tuFmtInt(n) {
        const num = Number(n || 0);
        if (!Number.isFinite(num)) return '0';
        return Math.round(num).toLocaleString('en-US');
    }

    function tuFmtCost(cost, currency) {
        if (cost === null || cost === undefined || Number.isNaN(Number(cost))) {
            return '—';
        }
        const cur = currency || (TU_STATE.report && TU_STATE.report.currency) || 'CNY';
        const val = Number(cost);
        const formatted = val >= 1 ? val.toFixed(4) : val.toFixed(6);
        return cur + ' ' + formatted;
    }

    function tuKindLabel(kind) {
        const k = String(kind || '');
        if (TU_KIND_KEYS[k]) {
            return tuT(TU_KIND_KEYS[k], TU_KIND_FALLBACK[k]);
        }
        return k || '—';
    }

    function tuSetLoading(isLoading) {
        TU_STATE.loading = !!isLoading;
        const btn = document.getElementById('tu-refresh-btn');
        const indicator = document.getElementById('tu-loading-indicator');
        if (btn) btn.disabled = TU_STATE.loading;
        if (indicator) {
            indicator.hidden = !TU_STATE.loading;
            indicator.textContent = tuT('tokenUsage.loading', '正在加载 Token 用量数据…');
        }
    }

    async function tuLoadProjects() {
        const select = document.getElementById('tu-project-select');
        if (!select) return;
        const prev = select.value;
        try {
            const resp = await tuFetch('/api/projects');
            if (!resp.ok) return;
            const data = await resp.json();
            const items = Array.isArray(data) ? data : (data.projects || data.items || []);
            TU_STATE.projects = items;
            tuClear(select);
            const allOpt = tuEl('option', '', tuT('tokenUsage.projectAll', '全部项目'));
            allOpt.value = '';
            select.appendChild(allOpt);
            items.forEach(function (p) {
                const opt = tuEl('option', '', p.name || p.id);
                opt.value = p.id;
                select.appendChild(opt);
            });
            if (prev && items.some(function (p) { return p.id === prev; })) {
                select.value = prev;
            }
        } catch (_err) {
            // 忽略项目列表预取异常，保留"全部项目"选项
        }
    }

    function tuGetFilters() {
        const projectEl = document.getElementById('tu-project-select');
        const fromEl = document.getElementById('tu-from-input');
        const toEl = document.getElementById('tu-to-input');
        const bucketEl = document.getElementById('tu-bucket-select');
        return {
            project_id: projectEl ? String(projectEl.value || '').trim() : '',
            from: fromEl ? String(fromEl.value || '').trim() : '',
            to: toEl ? String(toEl.value || '').trim() : '',
            bucket: bucketEl ? String(bucketEl.value || 'day').trim() : 'day',
        };
    }

    async function tuRefresh() {
        tuSetLoading(true);
        const f = tuGetFilters();
        const params = new URLSearchParams();
        if (f.from) params.set('from', f.from);
        if (f.to) params.set('to', f.to);
        if (f.project_id) params.set('project_id', f.project_id);
        if (f.bucket) params.set('bucket', f.bucket);

        try {
            const url = '/api/usage' + (params.toString() ? '?' + params.toString() : '');
            const resp = await tuFetch(url);
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                tuToast(data.error || tuT('tokenUsage.loadFailed', '加载 Token 用量失败'), 'error');
                return;
            }
            TU_STATE.report = data;
            tuRenderSummary(data);
            tuRenderActiveTab();
            if (TU_STATE.activeTab === 'entries') {
                await tuLoadEntries(false);
            } else if (TU_STATE.activeTab === 'prices') {
                await tuLoadPrices();
            }
        } catch (err) {
            tuToast(tuT('tokenUsage.loadFailed', '加载 Token 用量失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            tuSetLoading(false);
        }
    }

    function tuBuildMetricCard(titleText, agg, currency, isEstimated) {
        const card = tuEl('div', 'tu-kpi-card ' + (isEstimated ? 'tu-kpi-estimated' : 'tu-kpi-measured'));
        const head = tuEl('div', 'tu-kpi-head');
        head.appendChild(tuEl('span', 'tu-kpi-title', titleText));
        head.appendChild(tuEl('span', 'tu-kpi-badge', isEstimated
            ? tuT('tokenUsage.estimatedBadge', '估算（不计费）')
            : tuT('tokenUsage.measuredBadge', '实测')));
        card.appendChild(head);

        const mainRow = tuEl('div', 'tu-kpi-main');
        const tokensBox = tuEl('div', 'tu-kpi-stat');
        tokensBox.appendChild(tuEl('div', 'tu-kpi-label', tuT('tokenUsage.totalTokens', '总 Token')));
        tokensBox.appendChild(tuEl('div', 'tu-kpi-value', tuFmtInt(agg && agg.total_tokens)));
        mainRow.appendChild(tokensBox);

        const callsBox = tuEl('div', 'tu-kpi-stat');
        callsBox.appendChild(tuEl('div', 'tu-kpi-label', tuT('tokenUsage.calls', '调用次数')));
        callsBox.appendChild(tuEl('div', 'tu-kpi-value', tuFmtInt(agg && agg.calls)));
        mainRow.appendChild(callsBox);

        const costBox = tuEl('div', 'tu-kpi-stat');
        costBox.appendChild(tuEl('div', 'tu-kpi-label', tuT('tokenUsage.cost', '估算金额')));
        costBox.appendChild(tuEl('div', 'tu-kpi-value', isEstimated
            ? tuT('tokenUsage.notBilled', '不计费')
            : tuFmtCost(agg ? agg.cost : null, currency)));
        mainRow.appendChild(costBox);

        card.appendChild(mainRow);

        const detail = tuEl('div', 'tu-kpi-breakdown');
        const items = [
            [tuT('tokenUsage.promptTokens', '输入'), agg && agg.prompt_tokens],
            [tuT('tokenUsage.cachedTokens', '缓存命中'), agg && agg.cached_tokens],
            [tuT('tokenUsage.cacheWriteTokens', '缓存写入'), agg && agg.cache_write_tokens],
            [tuT('tokenUsage.completionTokens', '输出'), agg && agg.completion_tokens],
            [tuT('tokenUsage.reasoningTokens', '推理'), agg && agg.reasoning_tokens],
        ];
        items.forEach(function (pair) {
            const chip = tuEl('span', 'tu-breakdown-chip');
            chip.textContent = pair[0] + ': ' + tuFmtInt(pair[1]);
            detail.appendChild(chip);
        });
        if (!isEstimated && agg && (agg.unpriced_calls > 0 || agg.unpriced_tokens > 0)) {
            const warnChip = tuEl('span', 'tu-breakdown-chip tu-breakdown-warn');
            warnChip.textContent = tuT('tokenUsage.unpricedInfo', '未定价') + ': '
                + tuFmtInt(agg.unpriced_calls) + ' / ' + tuFmtInt(agg.unpriced_tokens) + ' tok';
            detail.appendChild(warnChip);
        }
        card.appendChild(detail);
        return card;
    }

    function tuRenderSummary(rep) {
        const grid = document.getElementById('tu-kpi-grid');
        if (grid) {
            tuClear(grid);
            const totals = (rep && rep.totals) || {};
            const currency = (rep && rep.currency) || 'CNY';
            grid.appendChild(tuBuildMetricCard(tuT('tokenUsage.measured', '实测用量'), totals.measured || {}, currency, false));
            grid.appendChild(tuBuildMetricCard(tuT('tokenUsage.estimated', '估算用量'), totals.estimated || {}, currency, true));
        }

        const meta = document.getElementById('tu-range-meta');
        if (meta && rep) {
            meta.textContent = tuT('tokenUsage.rangeLabel', '统计区间') + ': '
                + (rep.from || '—') + ' ~ ' + (rep.to || '—')
                + ' · ' + tuT('tokenUsage.currencyLabel', '币种') + ': ' + (rep.currency || 'CNY');
        }

        const legacyBanner = document.getElementById('tu-legacy-banner');
        if (legacyBanner) {
            const leg = (rep && rep.legacy) || {};
            if ((leg.calls || 0) > 0 || (leg.total_tokens || 0) > 0) {
                legacyBanner.hidden = false;
                legacyBanner.textContent = tuT('tokenUsage.legacyBanner', '历史未归属用量（升级前累计）')
                    + ': ' + tuFmtInt(leg.calls) + ' ' + tuT('tokenUsage.callsUnit', '次')
                    + ' · ' + tuFmtInt(leg.total_tokens) + ' tokens'
                    + ' (' + tuT('tokenUsage.promptTokens', '输入') + ' ' + tuFmtInt(leg.prompt_tokens)
                    + ' / ' + tuT('tokenUsage.completionTokens', '输出') + ' ' + tuFmtInt(leg.completion_tokens) + ')';
            } else {
                legacyBanner.hidden = true;
                legacyBanner.textContent = '';
            }
        }
    }

    function tuBuildTable(headers, rows) {
        const wrap = tuEl('div', 'tu-table-wrap');
        const table = tuEl('table', 'tu-table');
        const thead = tuEl('thead');
        const trHead = tuEl('tr');
        headers.forEach(function (h) {
            trHead.appendChild(tuEl('th', '', h));
        });
        thead.appendChild(trHead);
        table.appendChild(thead);

        const tbody = tuEl('tbody');
        if (!rows || rows.length === 0) {
            const trEmpty = tuEl('tr');
            const tdEmpty = tuEl('td', 'tu-empty-cell', tuT('tokenUsage.empty', '当前条件下暂无记录'));
            tdEmpty.colSpan = headers.length;
            trEmpty.appendChild(tdEmpty);
            tbody.appendChild(trEmpty);
        } else {
            rows.forEach(function (cells) {
                const tr = tuEl('tr');
                cells.forEach(function (cell) {
                    const td = tuEl('td');
                    if (cell instanceof Node) {
                        td.appendChild(cell);
                    } else {
                        td.textContent = cell === undefined || cell === null ? '—' : String(cell);
                    }
                    tr.appendChild(td);
                });
                tbody.appendChild(tr);
            });
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    function tuRenderProjectsTab(container, rep) {
        const currency = (rep && rep.currency) || 'CNY';
        const list = (rep && Array.isArray(rep.projects)) ? rep.projects : [];
        const rows = list.map(function (item) {
            const nameCell = tuEl('span');
            if (item.project_deleted) {
                nameCell.textContent = item.project_id + ' ';
                nameCell.appendChild(tuEl('span', 'tu-badge tu-badge-muted', tuT('tokenUsage.projectDeleted', '已删除')));
            } else {
                nameCell.textContent = item.name || item.project_id;
            }
            const m = item.measured || {};
            const e = item.estimated || {};
            return [
                nameCell,
                item.last_used_at || '—',
                tuFmtInt(m.calls),
                tuFmtInt(m.total_tokens),
                tuFmtCost(m.cost, currency),
                tuFmtInt(e.calls) + ' / ' + tuFmtInt(e.total_tokens),
            ];
        });
        container.appendChild(tuBuildTable([
            tuT('tokenUsage.colProject', '项目'),
            tuT('tokenUsage.colLastUsed', '最近使用'),
            tuT('tokenUsage.colMeasuredCalls', '实测调用'),
            tuT('tokenUsage.colMeasuredTokens', '实测 Token'),
            tuT('tokenUsage.colCost', '金额'),
            tuT('tokenUsage.colEstimated', '估算（次 / Token）'),
        ], rows));
    }

    function tuRenderModelsTab(container, rep) {
        const currency = (rep && rep.currency) || 'CNY';
        const list = (rep && Array.isArray(rep.models)) ? rep.models : [];
        const rows = list.map(function (item) {
            const m = item.measured || {};
            const e = item.estimated || {};
            return [
                item.model || '—',
                tuFmtInt(m.calls),
                tuFmtInt(m.prompt_tokens),
                tuFmtInt(m.cached_tokens),
                tuFmtInt(m.completion_tokens),
                tuFmtInt(m.total_tokens),
                tuFmtCost(m.cost, currency),
                tuFmtInt(e.total_tokens),
            ];
        });
        container.appendChild(tuBuildTable([
            tuT('tokenUsage.colModel', '模型'),
            tuT('tokenUsage.colMeasuredCalls', '实测调用'),
            tuT('tokenUsage.promptTokens', '输入'),
            tuT('tokenUsage.cachedTokens', '缓存命中'),
            tuT('tokenUsage.completionTokens', '输出'),
            tuT('tokenUsage.colMeasuredTokens', '实测 Token'),
            tuT('tokenUsage.colCost', '金额'),
            tuT('tokenUsage.colEstimatedTokens', '估算 Token'),
        ], rows));
    }

    function tuRenderKindsTab(container, rep) {
        const currency = (rep && rep.currency) || 'CNY';
        const list = (rep && Array.isArray(rep.kinds)) ? rep.kinds : [];
        const rows = list.map(function (item) {
            const m = item.measured || {};
            const e = item.estimated || {};
            return [
                tuKindLabel(item.kind),
                item.kind || '—',
                tuFmtInt(m.calls),
                tuFmtInt(m.total_tokens),
                tuFmtCost(m.cost, currency),
                tuFmtInt(e.calls),
                tuFmtInt(e.total_tokens),
            ];
        });
        container.appendChild(tuBuildTable([
            tuT('tokenUsage.colKind', '用途'),
            tuT('tokenUsage.colKindCode', '标识'),
            tuT('tokenUsage.colMeasuredCalls', '实测调用'),
            tuT('tokenUsage.colMeasuredTokens', '实测 Token'),
            tuT('tokenUsage.colCost', '金额'),
            tuT('tokenUsage.colEstimatedCalls', '估算调用'),
            tuT('tokenUsage.colEstimatedTokens', '估算 Token'),
        ], rows));
    }

    function tuRenderUnpricedTab(container, rep) {
        const list = (rep && Array.isArray(rep.unpriced_models)) ? rep.unpriced_models : [];
        const rows = list.map(function (item) {
            const btn = tuEl('button', 'btn-secondary btn-sm', tuT('tokenUsage.addPriceForModel', '去定价'));
            btn.type = 'button';
            btn.setAttribute('data-require-permission', 'usage:write');
            btn.addEventListener('click', function () {
                tuPrefillModelPrice(item.model || '');
            });
            return [
                item.model || '—',
                tuFmtInt(item.calls),
                tuFmtInt(item.total_tokens),
                btn,
            ];
        });
        container.appendChild(tuBuildTable([
            tuT('tokenUsage.colModel', '模型'),
            tuT('tokenUsage.colMeasuredCalls', '未定价调用'),
            tuT('tokenUsage.totalTokens', '未定价 Token'),
            tuT('tokenUsage.colAction', '操作'),
        ], rows));
        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
    }

    function tuRenderSeriesTab(container, rep) {
        const currency = (rep && rep.currency) || 'CNY';
        const list = (rep && Array.isArray(rep.series)) ? rep.series : [];
        let maxTokens = 1;
        list.forEach(function (b) {
            const sum = ((b.measured && b.measured.total_tokens) || 0) + ((b.estimated && b.estimated.total_tokens) || 0);
            if (sum > maxTokens) maxTokens = sum;
        });

        const rows = list.map(function (b) {
            const m = b.measured || {};
            const e = b.estimated || {};
            const total = (m.total_tokens || 0) + (e.total_tokens || 0);
            const barWrap = tuEl('div', 'tu-series-bar-track');
            const fill = tuEl('div', 'tu-series-bar-fill');
            fill.style.width = Math.max(0, Math.min(100, Math.round((total / maxTokens) * 100))) + '%';
            barWrap.appendChild(fill);
            return [
                b.bucket || '—',
                tuFmtInt(m.calls),
                tuFmtInt(m.total_tokens),
                tuFmtCost(m.cost, currency),
                tuFmtInt(e.total_tokens),
                barWrap,
            ];
        });
        container.appendChild(tuBuildTable([
            tuT('tokenUsage.colBucket', '时间桶'),
            tuT('tokenUsage.colMeasuredCalls', '实测调用'),
            tuT('tokenUsage.colMeasuredTokens', '实测 Token'),
            tuT('tokenUsage.colCost', '金额'),
            tuT('tokenUsage.colEstimatedTokens', '估算 Token'),
            tuT('tokenUsage.colTrend', '趋势'),
        ], rows));
    }

    async function tuLoadEntries(append) {
        if (TU_STATE.entriesLoading) return;
        TU_STATE.entriesLoading = true;
        const moreBtn = document.getElementById('tu-entries-more-btn');
        if (moreBtn) moreBtn.disabled = true;

        const f = tuGetFilters();
        const kindEl = document.getElementById('tu-entry-kind-filter');
        const modelEl = document.getElementById('tu-entry-model-filter');
        const actorEl = document.getElementById('tu-entry-actor-filter');

        const params = new URLSearchParams();
        if (f.from) params.set('from', f.from);
        if (f.to) params.set('to', f.to);
        if (f.project_id) params.set('project_id', f.project_id);
        if (kindEl && kindEl.value) params.set('kind', kindEl.value);
        if (modelEl && modelEl.value.trim()) params.set('model', modelEl.value.trim());
        if (actorEl && actorEl.value.trim()) params.set('actor', actorEl.value.trim());
        params.set('limit', '50');
        if (append && TU_STATE.entriesNextBefore) {
            params.set('before', TU_STATE.entriesNextBefore);
        }

        try {
            const resp = await tuFetch('/api/usage/entries?' + params.toString());
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                tuToast(data.error || tuT('tokenUsage.entriesLoadFailed', '加载调用明细失败'), 'error');
                return;
            }
            const pageItems = Array.isArray(data.entries) ? data.entries : [];
            TU_STATE.entries = append ? TU_STATE.entries.concat(pageItems) : pageItems;
            TU_STATE.entriesNextBefore = data.next_before || null;
            TU_STATE.entriesRetained = Number(data.retained || 0);
            TU_STATE.entriesRetainedSince = data.retained_since || null;
            tuRenderEntriesList();
        } catch (err) {
            tuToast(tuT('tokenUsage.entriesLoadFailed', '加载调用明细失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        } finally {
            TU_STATE.entriesLoading = false;
            if (moreBtn) moreBtn.disabled = false;
        }
    }

    function tuRenderEntriesList() {
        const meta = document.getElementById('tu-entries-retained-meta');
        if (meta) {
            const since = TU_STATE.entriesRetainedSince || '—';
            meta.textContent = tuT('tokenUsage.retainedMeta', '保留明细数') + ': '
                + tuFmtInt(TU_STATE.entriesRetained)
                + ' · ' + tuT('tokenUsage.retainedSince', '最早保留时刻') + ': ' + since;
        }

        const listBox = document.getElementById('tu-entries-table-box');
        if (listBox) {
            tuClear(listBox);
            const currency = (TU_STATE.report && TU_STATE.report.currency) || 'CNY';
            const rows = TU_STATE.entries.map(function (e) {
                const modeBadge = tuEl('span', 'tu-badge ' + (e.estimated ? 'tu-badge-warn' : 'tu-badge-ok'),
                    e.estimated ? tuT('tokenUsage.estimatedBadge', '估算') : tuT('tokenUsage.measuredBadge', '实测'));
                return [
                    e.created_at || '—',
                    tuKindLabel(e.kind),
                    e.model || '—',
                    e.actor || '—',
                    e.title || e.run_id || '—',
                    tuFmtInt(e.prompt_tokens) + ' / ' + tuFmtInt(e.completion_tokens) + ' / ' + tuFmtInt(e.total_tokens),
                    modeBadge,
                    e.estimated ? '—' : tuFmtCost(e.cost, currency),
                ];
            });
            listBox.appendChild(tuBuildTable([
                tuT('tokenUsage.colTime', '时间'),
                tuT('tokenUsage.colKind', '用途'),
                tuT('tokenUsage.colModel', '模型'),
                tuT('tokenUsage.colActor', '发起人'),
                tuT('tokenUsage.colTitle', '标题 / Run'),
                tuT('tokenUsage.colTokensTriple', '输入 / 输出 / 合计'),
                tuT('tokenUsage.colMode', '口径'),
                tuT('tokenUsage.colCost', '金额'),
            ], rows));
        }

        const moreBtn = document.getElementById('tu-entries-more-btn');
        if (moreBtn) {
            moreBtn.hidden = !TU_STATE.entriesNextBefore;
        }
    }

    async function tuLoadPrices() {
        try {
            const resp = await tuFetch('/api/usage/prices');
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                tuToast(data.error || tuT('tokenUsage.pricesLoadFailed', '加载单价表失败'), 'error');
                return;
            }
            TU_STATE.priceTable = data;
            TU_STATE.priceRows = Array.isArray(data.prices)
                ? data.prices.map(function (row) {
                    return {
                        model: String(row.model || ''),
                        effective_from: String(row.effective_from || ''),
                        input: row.input !== undefined && row.input !== null ? String(row.input) : '0',
                        cached_input: row.cached_input !== undefined && row.cached_input !== null ? String(row.cached_input) : '',
                        output: row.output !== undefined && row.output !== null ? String(row.output) : '0',
                    };
                })
                : [];
            tuRenderPricesEditor();
        } catch (err) {
            tuToast(tuT('tokenUsage.pricesLoadFailed', '加载单价表失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        }
    }

    function tuRenderPricesEditor() {
        const curInput = document.getElementById('tu-prices-currency');
        if (curInput) curInput.value = TU_STATE.priceTable.currency || 'CNY';

        const updatedEl = document.getElementById('tu-prices-updated');
        if (updatedEl) {
            updatedEl.textContent = tuT('tokenUsage.updatedAt', '最后更新') + ': '
                + (TU_STATE.priceTable.updated_at || tuT('tokenUsage.neverUpdated', '未设置'));
        }

        const tbody = document.getElementById('tu-prices-tbody');
        if (!tbody) return;
        tuClear(tbody);

        if (TU_STATE.priceRows.length === 0) {
            const tr = tuEl('tr');
            const td = tuEl('td', 'tu-empty-cell', tuT('tokenUsage.noPrices', '暂无单价条目，可点击"新增一行"添加'));
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        TU_STATE.priceRows.forEach(function (row, idx) {
            const tr = tuEl('tr');
            const fields = [
                ['model', 'text', 'e.g. gpt-4o'],
                ['effective_from', 'text', 'YYYY-MM-DD'],
                ['input', 'text', '0'],
                ['cached_input', 'text', ''],
                ['output', 'text', '0'],
            ];
            fields.forEach(function (cfg) {
                const td = tuEl('td');
                const input = document.createElement('input');
                input.type = cfg[1];
                input.className = 'form-control tu-price-input';
                input.placeholder = cfg[2];
                input.value = row[cfg[0]] || '';
                input.addEventListener('input', function () {
                    TU_STATE.priceRows[idx][cfg[0]] = input.value;
                });
                td.appendChild(input);
                tr.appendChild(td);
            });

            const actionTd = tuEl('td');
            const delBtn = tuEl('button', 'btn-secondary btn-sm', tuT('common.delete', '删除'));
            delBtn.type = 'button';
            delBtn.setAttribute('data-require-permission', 'usage:write');
            delBtn.addEventListener('click', function () {
                TU_STATE.priceRows.splice(idx, 1);
                tuRenderPricesEditor();
            });
            actionTd.appendChild(delBtn);
            tr.appendChild(actionTd);
            tbody.appendChild(tr);
        });

        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
    }

    function tuAddPriceRow(prefillModel) {
        const today = new Date().toISOString().slice(0, 10);
        TU_STATE.priceRows.push({
            model: typeof prefillModel === 'string' ? prefillModel : '',
            effective_from: today,
            input: '0',
            cached_input: '',
            output: '0',
        });
        tuRenderPricesEditor();
    }

    async function tuPrefillModelPrice(modelName) {
        tuSwitchTab('prices');
        await tuLoadPrices();
        tuAddPriceRow(modelName);
    }

    async function tuSavePrices() {
        const curInput = document.getElementById('tu-prices-currency');
        const currency = curInput ? String(curInput.value || 'CNY').trim().toUpperCase() : 'CNY';

        const pricesPayload = [];
        for (let i = 0; i < TU_STATE.priceRows.length; i++) {
            const r = TU_STATE.priceRows[i];
            const model = String(r.model || '').trim();
            const eff = String(r.effective_from || '').trim();
            const inp = Number(String(r.input || '').trim());
            const out = Number(String(r.output || '').trim());
            if (!model || !eff || !Number.isFinite(inp) || !Number.isFinite(out)) {
                tuToast(tuT('tokenUsage.invalidPriceRow', '请填写合法的模型名、生效日期和数值单价'), 'error');
                return;
            }
            const entry = {
                model: model,
                effective_from: eff,
                input: inp,
                output: out,
            };
            const cachedStr = String(r.cached_input || '').trim();
            if (cachedStr !== '') {
                const cachedNum = Number(cachedStr);
                if (!Number.isFinite(cachedNum)) {
                    tuToast(tuT('tokenUsage.invalidPriceRow', '请填写合法的缓存命中单价'), 'error');
                    return;
                }
                entry.cached_input = cachedNum;
            }
            pricesPayload.push(entry);
        }

        try {
            const resp = await tuFetch('/api/usage/prices', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ currency: currency, prices: pricesPayload }),
            });
            const data = await resp.json().catch(function () { return {}; });
            if (!resp.ok) {
                tuToast(data.error || tuT('tokenUsage.pricesSaveFailed', '保存单价表失败'), 'error');
                return;
            }
            TU_STATE.priceTable = data;
            tuToast(tuT('tokenUsage.pricesSaved', '单价表已保存'), 'success');
            await tuLoadPrices();
            await tuRefresh();
        } catch (err) {
            tuToast(tuT('tokenUsage.pricesSaveFailed', '保存单价表失败') + ': ' + (err && err.message ? err.message : String(err)), 'error');
        }
    }

    function tuRenderActiveTab() {
        const tab = TU_STATE.activeTab;
        const buttons = document.querySelectorAll('#page-token-usage .tu-tab-btn');
        buttons.forEach(function (btn) {
            btn.classList.toggle('active', btn.getAttribute('data-tu-tab') === tab);
        });

        const reportPanel = document.getElementById('tu-report-panel');
        const entriesPanel = document.getElementById('tu-entries-panel');
        const pricesPanel = document.getElementById('tu-prices-panel');

        if (reportPanel) reportPanel.hidden = (tab === 'entries' || tab === 'prices');
        if (entriesPanel) entriesPanel.hidden = (tab !== 'entries');
        if (pricesPanel) pricesPanel.hidden = (tab !== 'prices');

        if (reportPanel && !reportPanel.hidden) {
            tuClear(reportPanel);
            const rep = TU_STATE.report;
            if (tab === 'projects') tuRenderProjectsTab(reportPanel, rep);
            else if (tab === 'models') tuRenderModelsTab(reportPanel, rep);
            else if (tab === 'kinds') tuRenderKindsTab(reportPanel, rep);
            else if (tab === 'unpriced') tuRenderUnpricedTab(reportPanel, rep);
            else if (tab === 'series') tuRenderSeriesTab(reportPanel, rep);
        }
    }

    function tuSwitchTab(tabName) {
        TU_STATE.activeTab = tabName || 'projects';
        tuRenderActiveTab();
        if (TU_STATE.activeTab === 'entries') {
            tuLoadEntries(false);
        } else if (TU_STATE.activeTab === 'prices') {
            tuLoadPrices();
        }
    }

    async function initTokenUsagePage() {
        if (!TU_STATE.initialized) {
            TU_STATE.initialized = true;
            const refreshBtn = document.getElementById('tu-refresh-btn');
            if (refreshBtn) refreshBtn.addEventListener('click', function () { tuRefresh(); });

            const projectSel = document.getElementById('tu-project-select');
            if (projectSel) projectSel.addEventListener('change', function () { tuRefresh(); });

            const bucketSel = document.getElementById('tu-bucket-select');
            if (bucketSel) bucketSel.addEventListener('change', function () { tuRefresh(); });

            const tabs = document.querySelectorAll('#page-token-usage .tu-tab-btn');
            tabs.forEach(function (btn) {
                btn.addEventListener('click', function () {
                    tuSwitchTab(btn.getAttribute('data-tu-tab'));
                });
            });

            const entrySearchBtn = document.getElementById('tu-entries-search-btn');
            if (entrySearchBtn) entrySearchBtn.addEventListener('click', function () { tuLoadEntries(false); });

            const entryMoreBtn = document.getElementById('tu-entries-more-btn');
            if (entryMoreBtn) entryMoreBtn.addEventListener('click', function () { tuLoadEntries(true); });

            const addPriceBtn = document.getElementById('tu-prices-add-btn');
            if (addPriceBtn) addPriceBtn.addEventListener('click', function () { tuAddPriceRow(''); });

            const savePriceBtn = document.getElementById('tu-prices-save-btn');
            if (savePriceBtn) savePriceBtn.addEventListener('click', function () { window.tuSavePrices(); });
        }

        await tuLoadProjects();
        await tuRefresh();
        if (typeof window.applyRBACToUI === 'function') {
            window.applyRBACToUI();
        }
    }

    window.initTokenUsagePage = initTokenUsagePage;
    window.tuRefresh = tuRefresh;
    window.tuSwitchTab = tuSwitchTab;
    window.tuLoadEntries = tuLoadEntries;
    window.tuAddPriceRow = tuAddPriceRow;
    window.tuSavePrices = tuSavePrices;
})();
