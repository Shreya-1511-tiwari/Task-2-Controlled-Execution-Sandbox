/**
 * Controlled Execution Sandbox — Frontend Logic
 * ================================================
 * Handles code execution, pipeline animation, verdict display,
 * demo scenario loading, containment status, and audit log.
 */

document.addEventListener('DOMContentLoaded', () => {

    // ─── Elements ────────────────────────────────────────────────────────
    const codeInput     = document.getElementById('code-input');
    const lineNumbers   = document.getElementById('line-numbers');
    const btnExecute    = document.getElementById('btn-execute');
    const btnClear      = document.getElementById('btn-clear');
    const btnRunAll     = document.getElementById('btn-run-all');
    const btnContainment= document.getElementById('btn-containment');
    const btnAudit      = document.getElementById('btn-audit');
    const verdictContent= document.getElementById('verdict-content');
    const demoGrid      = document.getElementById('demo-grid');

    // Pipeline stages
    const stages = ['parse', 'policy', 'resource', 'execute', 'verdict'];

    // ─── Line Numbers ────────────────────────────────────────────────────
    function updateLineNumbers() {
        const lines = codeInput.value.split('\n').length;
        lineNumbers.textContent = Array.from({length: lines}, (_, i) => i + 1).join('\n');
    }

    codeInput.addEventListener('input', updateLineNumbers);
    codeInput.addEventListener('scroll', () => {
        lineNumbers.scrollTop = codeInput.scrollTop;
    });
    updateLineNumbers();

    // Handle Tab key in editor
    codeInput.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') {
            e.preventDefault();
            const start = codeInput.selectionStart;
            const end = codeInput.selectionEnd;
            codeInput.value = codeInput.value.substring(0, start) + '    ' + codeInput.value.substring(end);
            codeInput.selectionStart = codeInput.selectionEnd = start + 4;
            updateLineNumbers();
        }
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            executeCode();
        }
    });

    // ─── Pipeline Animation ──────────────────────────────────────────────
    function resetPipeline() {
        stages.forEach(id => {
            const el = document.getElementById(`stage-${id}`);
            el.className = 'pipeline-stage';
            el.querySelector('.stage-status').textContent = 'Waiting';
        });
    }

    function setPipelineStage(stageId, state, statusText) {
        const el = document.getElementById(`stage-${stageId}`);
        el.className = `pipeline-stage ${state}`;
        el.querySelector('.stage-status').textContent = statusText;
    }

    async function animatePipeline(verdict) {
        const status = verdict.status;
        const decision = verdict.decision || '';

        // Stage 1: Parse
        setPipelineStage('parse', 'active', 'Analyzing...');
        await sleep(200);

        if (decision === 'REJECT_PARSE') {
            setPipelineStage('parse', 'failed', 'Failed');
            setPipelineStage('verdict', 'failed', 'Rejected');
            return;
        }
        setPipelineStage('parse', 'passed', 'Passed');

        // Stage 2: Policy
        setPipelineStage('policy', 'active', 'Checking...');
        await sleep(200);

        if (decision.startsWith('REJECT_')) {
            setPipelineStage('policy', 'failed', 'Blocked');
            setPipelineStage('verdict', 'failed', 'Rejected');
            return;
        }
        setPipelineStage('policy', 'passed', 'Approved');

        // Stage 3: Resource Guard
        setPipelineStage('resource', 'active', 'Setting limits...');
        await sleep(150);
        setPipelineStage('resource', 'passed', 'Applied');

        // Stage 4: Execute
        setPipelineStage('execute', 'active', 'Running...');
        await sleep(200);

        if (status === 'TERMINATED') {
            setPipelineStage('execute', 'warned', 'Killed');
            setPipelineStage('verdict', 'warned', 'Terminated');
            return;
        }

        setPipelineStage('execute', 'passed', 'Complete');

        // Stage 5: Verdict
        await sleep(100);
        if (status === 'ACCEPTED') {
            setPipelineStage('verdict', 'passed', 'Accepted');
        } else {
            setPipelineStage('verdict', 'failed', status);
        }
    }

    // ─── Execute Code ────────────────────────────────────────────────────
    let isExecuting = false;

    async function executeCode() {
        if (isExecuting) return;
        const code = codeInput.value.trim();
        if (!code) return;

        isExecuting = true;
        btnExecute.disabled = true;
        btnExecute.innerHTML = '<span class="spinner"></span> Running...';

        resetPipeline();
        verdictContent.innerHTML = '<div class="loading-state"><span class="spinner"></span> Executing through security pipeline...</div>';

        try {
            const response = await fetch('/api/execute', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({code}),
            });

            const data = await response.json();
            const verdict = data.verdict;

            await animatePipeline(verdict);
            renderVerdict(verdict);

        } catch (err) {
            verdictContent.innerHTML = `<div class="verdict-card">
                <div class="verdict-badge error">⚠ ERROR</div>
                <div class="verdict-details">
                    <div class="verdict-row">
                        <span class="verdict-label">Error</span>
                        <span class="verdict-value">${escapeHtml(err.message)}</span>
                    </div>
                </div>
            </div>`;
        } finally {
            isExecuting = false;
            btnExecute.disabled = false;
            btnExecute.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><polygon points="5 3 19 12 5 21 5 3"/></svg> Execute`;
        }
    }

    btnExecute.addEventListener('click', executeCode);

    // ─── Render Verdict ──────────────────────────────────────────────────
    function renderVerdict(v) {
        const statusClass = v.status.toLowerCase();
        const statusIcons = {
            'accepted': '✓',
            'rejected': '✗',
            'terminated': '⚠',
            'error': '⚡'
        };
        const icon = statusIcons[statusClass] || '?';

        let html = `<div class="verdict-card">
            <div class="verdict-badge ${statusClass}">${icon} ${v.status}</div>
            <div class="verdict-details">
                <div class="verdict-row">
                    <span class="verdict-label">ID</span>
                    <span class="verdict-value">${escapeHtml(v.input_id || '')}</span>
                </div>
                <div class="verdict-row">
                    <span class="verdict-label">Decision</span>
                    <span class="verdict-value" style="font-weight:600">${escapeHtml(v.decision || '')}</span>
                </div>
                <div class="verdict-row">
                    <span class="verdict-label">Reason</span>
                    <span class="verdict-value">${escapeHtml(v.reason || '')}</span>
                </div>
                <div class="verdict-row">
                    <span class="verdict-label">Time</span>
                    <span class="verdict-value">${(v.execution_time_ms || 0).toFixed(1)} ms</span>
                </div>`;

        // Resource usage
        if (v.resource_usage && Object.keys(v.resource_usage).length > 0) {
            const ru = v.resource_usage;
            const cpu = ((ru.cpu_time_user_sec || 0) + (ru.cpu_time_system_sec || 0)).toFixed(4);
            const mem = ru.max_memory_kb || 0;
            html += `
                <div class="verdict-row">
                    <span class="verdict-label">CPU</span>
                    <span class="verdict-value">${cpu}s</span>
                </div>
                <div class="verdict-row">
                    <span class="verdict-label">Memory</span>
                    <span class="verdict-value">${mem} KB</span>
                </div>`;
        }

        // Termination reason
        if (v.termination_reason) {
            html += `
                <div class="verdict-row">
                    <span class="verdict-label">Killed</span>
                    <span class="verdict-value" style="color:var(--status-terminated)">${escapeHtml(v.termination_reason)}</span>
                </div>`;
        }

        html += `</div>`;

        // Output
        if (v.output && v.output.trim()) {
            html += `<div class="verdict-output">${escapeHtml(v.output.trim())}</div>`;
        }

        // Error output
        if (v.error_output && v.error_output.trim()) {
            html += `<div class="verdict-output verdict-error-output">${escapeHtml(v.error_output.trim())}</div>`;
        }

        html += `</div>`;
        verdictContent.innerHTML = html;
    }

    // ─── Clear Button ────────────────────────────────────────────────────
    btnClear.addEventListener('click', () => {
        codeInput.value = '';
        updateLineNumbers();
        resetPipeline();
        verdictContent.innerHTML = `<div class="verdict-placeholder">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" width="48" height="48">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="M9 12l2 2 4-4" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <p>Submit code to see the security verdict</p>
        </div>`;
    });

    // ─── Demo Scenarios ──────────────────────────────────────────────────
    async function loadDemos() {
        try {
            const response = await fetch('/api/demos');
            const data = await response.json();
            renderDemos(data.scenarios);
        } catch (err) {
            demoGrid.innerHTML = '<p style="color:var(--text-dim); padding: 1rem;">Failed to load demo scenarios.</p>';
        }
    }

    function renderDemos(scenarios) {
        demoGrid.innerHTML = scenarios.map((s, i) => `
            <div class="demo-card" data-index="${i}" data-code="${escapeAttr(s.input)}">
                <div class="demo-card-header">
                    <span class="demo-name">${escapeHtml(s.name)}</span>
                    <span class="demo-expected ${s.expected_status.toLowerCase()}">${s.expected_status}</span>
                </div>
                <code class="demo-code">${escapeHtml(s.input)}</code>
                <span class="demo-desc">${escapeHtml(s.description)}</span>
            </div>
        `).join('');

        // Click to load
        demoGrid.querySelectorAll('.demo-card').forEach(card => {
            card.addEventListener('click', () => {
                codeInput.value = card.dataset.code;
                updateLineNumbers();
                codeInput.focus();
                window.scrollTo({top: 0, behavior: 'smooth'});
            });
        });
    }

    loadDemos();

    // ─── Run All Tests ───────────────────────────────────────────────────
    btnRunAll.addEventListener('click', async () => {
        if (isExecuting) return;
        btnRunAll.disabled = true;
        btnRunAll.textContent = 'Running...';

        try {
            const response = await fetch('/api/demos');
            const data = await response.json();
            const scenarios = data.scenarios;

            let passed = 0, failed = 0;

            for (let i = 0; i < scenarios.length; i++) {
                const s = scenarios[i];
                const card = demoGrid.querySelector(`[data-index="${i}"]`);

                try {
                    const res = await fetch('/api/execute', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({code: s.input}),
                    });
                    const result = await res.json();
                    const actual = result.verdict.status;

                    const isPass = actual === s.expected_status;
                    if (isPass) passed++; else failed++;

                    if (card) {
                        const existing = card.querySelector('.demo-result');
                        if (existing) existing.remove();
                        const badge = document.createElement('span');
                        badge.className = `demo-result ${isPass ? 'pass' : 'fail'}`;
                        badge.textContent = isPass ? `✓ ${actual}` : `✗ Got ${actual}`;
                        card.appendChild(badge);
                    }
                } catch (err) {
                    failed++;
                }

                await sleep(100);
            }

            btnRunAll.textContent = `Done: ${passed}/${scenarios.length} passed`;
            setTimeout(() => {
                btnRunAll.textContent = 'Run All Tests';
                btnRunAll.disabled = false;
            }, 3000);

        } catch (err) {
            btnRunAll.textContent = 'Error';
            setTimeout(() => {
                btnRunAll.textContent = 'Run All Tests';
                btnRunAll.disabled = false;
            }, 2000);
        }
    });

    // ─── Containment Modal ───────────────────────────────────────────────
    const modalContainment = document.getElementById('modal-containment');
    const containmentBody = document.getElementById('containment-body');

    btnContainment.addEventListener('click', async () => {
        modalContainment.classList.add('open');
        containmentBody.innerHTML = '<div class="loading-state"><span class="spinner"></span> Loading containment status...</div>';

        try {
            const response = await fetch('/api/containment');
            const data = await response.json();
            renderContainment(data);
        } catch (err) {
            containmentBody.innerHTML = `<p style="color:var(--status-rejected)">Failed to load: ${err.message}</p>`;
        }
    });

    function renderContainment(data) {
        const summary = data.summary || {};
        const layers = data.layers || [];

        let html = `
            <div style="margin-bottom:1rem; padding:0.75rem 1rem; background:rgba(0,0,0,0.2); border-radius:var(--radius-sm); border:1px solid var(--border-subtle);">
                <div style="font-size:0.78rem; color:var(--text-dim);">
                    Platform: <strong>${summary.platform || 'Unknown'}</strong> · 
                    Kernel: <strong>${summary.kernel || 'Unknown'}</strong> · 
                    Root: <strong>${summary.is_root ? 'Yes' : 'No'}</strong>
                </div>
            </div>
            <div class="containment-grid">`;

        layers.forEach(layer => {
            const stateClass = layer.state.toLowerCase();
            const details = layer.details || {};

            html += `
                <div class="containment-card" onclick="this.classList.toggle('expanded')">
                    <div class="containment-card-header">
                        <span class="containment-name">${escapeHtml(layer.name)}</span>
                        <span class="containment-state ${stateClass}">${layer.state}</span>
                    </div>
                    <div class="containment-desc">${escapeHtml(layer.description)}</div>
                    <div class="containment-details">
                        <pre>${escapeHtml(JSON.stringify(details, null, 2))}</pre>
                    </div>
                </div>`;
        });

        html += '</div>';
        containmentBody.innerHTML = html;
    }

    // ─── Audit Modal ─────────────────────────────────────────────────────
    const modalAudit = document.getElementById('modal-audit');
    const auditBody = document.getElementById('audit-body');

    btnAudit.addEventListener('click', async () => {
        modalAudit.classList.add('open');
        auditBody.innerHTML = '<div class="loading-state"><span class="spinner"></span> Loading audit trail...</div>';

        try {
            const response = await fetch('/api/audit');
            const data = await response.json();
            renderAudit(data);
        } catch (err) {
            auditBody.innerHTML = `<p style="color:var(--status-rejected)">Failed to load: ${err.message}</p>`;
        }
    });

    function renderAudit(data) {
        const entries = (data.entries || []).reverse();
        const stats = data.stats || {};

        let html = `
            <div style="margin-bottom:1rem; padding:0.75rem 1rem; background:rgba(0,0,0,0.2); border-radius:var(--radius-sm); border:1px solid var(--border-subtle); font-size:0.78rem; color:var(--text-dim);">
                Total: <strong>${stats.total_entries || 0}</strong> entries · 
                Log size: <strong>${((stats.log_size_bytes || 0) / 1024).toFixed(1)} KB</strong>
            </div>`;

        if (entries.length === 0) {
            html += '<p style="color:var(--text-dim)">No audit entries yet. Execute some code to generate entries.</p>';
        } else {
            html += `<div style="overflow-x:auto"><table class="audit-table">
                <thead><tr>
                    <th>Timestamp</th>
                    <th>ID</th>
                    <th>Status</th>
                    <th>Decision</th>
                    <th>Input Preview</th>
                    <th>Time</th>
                </tr></thead><tbody>`;

            entries.forEach(e => {
                const sc = (e.status || '').toLowerCase();
                const ts = (e.audit_timestamp || '').substring(11, 19);
                html += `<tr>
                    <td>${ts}</td>
                    <td style="font-family:var(--font-mono)">${e.input_id || ''}</td>
                    <td><span class="audit-status ${sc}">${e.status || ''}</span></td>
                    <td style="font-size:0.72rem">${e.decision || ''}</td>
                    <td style="max-width:200px; overflow:hidden; text-overflow:ellipsis; font-family:var(--font-mono); font-size:0.7rem">${escapeHtml(e.input_preview || '')}</td>
                    <td>${(e.execution_time_ms || 0).toFixed(1)}ms</td>
                </tr>`;
            });

            html += '</tbody></table></div>';
        }

        auditBody.innerHTML = html;
    }

    // ─── Modal Close ─────────────────────────────────────────────────────
    document.querySelectorAll('.modal-backdrop, .modal-close').forEach(el => {
        el.addEventListener('click', () => {
            el.closest('.modal').classList.remove('open');
        });
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal.open').forEach(m => m.classList.remove('open'));
        }
    });

    // ─── Helpers ─────────────────────────────────────────────────────────
    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    function escapeAttr(str) {
        return str.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

});
