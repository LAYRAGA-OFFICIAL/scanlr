(function() {
  const SCAN_ID = window.SCAN_ID;
  const initialStatus = window.SCAN_STATUS;

  let findings = [];
  let technologies = [];
  let toolCalls = [];
  let currentScan = null;

  // ============================================================
  // MARKED.JS + HIGHLIGHT.JS LOADER
  // ============================================================
  let markedLoaded = false;

  function loadMarked(callback) {
    if (markedLoaded && window.marked && window.hljs) {
      callback();
      return;
    }

    if (!document.getElementById('hljs-theme')) {
      const link = document.createElement('link');
      link.id = 'hljs-theme';
      link.rel = 'stylesheet';
      link.href = 'https://cdn.jsdelivr.net/npm/highlight.js@11.9.0/styles/atom-one-dark.min.css';
      document.head.appendChild(link);
    }

    const hljsScriptId = 'hljs-script';
    if (document.getElementById(hljsScriptId)) {
      loadMarkedScript(callback);
      return;
    }

    const hljsScript = document.createElement('script');
    hljsScript.id = hljsScriptId;
    hljsScript.src = 'https://cdn.jsdelivr.net/npm/highlight.js@11.9.0/lib/common.min.js';
    hljsScript.onload = () => loadMarkedScript(callback);
    hljsScript.onerror = () => {
      console.warn('[hljs] Gagal load, fallback tanpa highlight');
      loadMarkedScript(callback);
    };
    document.head.appendChild(hljsScript);
  }

  function loadMarkedScript(callback) {
    if (window.marked) {
      markedLoaded = true;
      configureMarked();
      callback();
      return;
    }

    const markedScriptId = 'marked-script';
    if (document.getElementById(markedScriptId)) {
      const existing = document.getElementById(markedScriptId);
      existing.addEventListener('load', () => {
        markedLoaded = true;
        configureMarked();
        callback();
      });
      return;
    }

    const script = document.createElement('script');
    script.id = markedScriptId;
    script.src = 'https://cdn.jsdelivr.net/npm/marked@12.0.0/marked.min.js';
    script.onload = () => {
      markedLoaded = true;
      configureMarked();
      callback();
    };
    script.onerror = () => {
      console.warn('[marked] Gagal load, fallback ke renderer sederhana');
      callback();
    };
    document.head.appendChild(script);
  }

  function configureMarked() {
    if (!window.marked) return;
    try {
      window.marked.setOptions({
        breaks: true,
        gfm: true,
        headerIds: false,
        mangle: false,
      });

      const renderer = new window.marked.Renderer();
      renderer.code = function(code, lang) {
        const language = (lang || '').toLowerCase();
        let highlighted = code;

        if (window.hljs) {
          try {
            if (language && window.hljs.getLanguage(language)) {
              highlighted = window.hljs.highlight(code, { language }).value;
            } else {
              highlighted = window.hljs.highlightAuto(code).value;
            }
          } catch (e) {
            highlighted = escapeHtml(code);
          }
        } else {
          highlighted = escapeHtml(code);
        }

        const langLabel = language ? `<span class="chat-code-lang">${escapeHtml(language)}</span>` : '';
        return `<div class="chat-code-wrapper">${langLabel}<pre class="chat-code"><code class="hljs">${highlighted}</code></pre></div>`;
      };

      window.marked.use({ renderer });
    } catch (e) {
      console.error('[marked] config error:', e);
    }
  }

  // ============================================================
  // TAB SWITCHING
  // ============================================================
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(`tab-${tab.dataset.tab}`).classList.add('active');
    });
  });

  // ============================================================
  // LOAD DATA
  // ============================================================
  async function loadScan() {
    try {
      currentScan = await apiFetch(`/api/scans/${SCAN_ID}`);
      console.log('[LOAD] scan:', currentScan.status, currentScan.progress + '%', 'findings:', currentScan.findings_count);
      renderOverview();
    } catch (e) { console.error('[LOAD scan]', e); }
  }

  async function loadFindings() {
    try {
      findings = await apiFetch(`/api/scans/${SCAN_ID}/findings`);
      console.log('[LOAD] findings:', findings.length);
      renderFindings();
      renderSeverityChart();
      const fc = document.getElementById('findings-count');
      const ifEl = document.getElementById('info-findings');
      if (fc) fc.textContent = findings.length;
      if (ifEl) ifEl.textContent = findings.length;
    } catch (e) { console.error('[LOAD findings]', e); }
  }

  async function loadTechnologies() {
    try {
      technologies = await apiFetch(`/api/scans/${SCAN_ID}/technologies`);
      console.log('[LOAD] technologies:', technologies.length);
      renderTechnologies();
    } catch (e) { console.error('[LOAD tech]', e); }
  }

  async function loadToolCalls() {
    try {
      toolCalls = await apiFetch(`/api/scans/${SCAN_ID}/tool-calls`);
      console.log('[LOAD] tool-calls:', toolCalls.length);
      renderToolCalls();
    } catch (e) { console.error('[LOAD tools]', e); }
  }

  async function loadChatHistory() {
    try {
      const msgs = await apiFetch(`/api/scans/${SCAN_ID}/chat`);
      msgs.forEach(m => appendChatMessage(m.role, m.content, false));
      if (chatMessages) chatMessages.scrollTop = chatMessages.scrollHeight;
    } catch (e) { console.error('[LOAD chat]', e); }
  }

  // ============================================================
  // REFRESH ALL (untuk dipanggil setelah scan selesai)
  // ============================================================
  async function refreshAllData() {
    console.log('[REFRESH] Loading all data...');
    await Promise.all([
      loadScan(),
      loadFindings(),
      loadTechnologies(),
      loadToolCalls(),
    ]);
  }

  // ============================================================
  // RENDER: OVERVIEW
  // ============================================================
  function renderOverview() {
    if (!currentScan) return;
    const scan = currentScan;

    const riskEl = document.getElementById('risk-score');
    const gradeEl = document.getElementById('grade');
    const durEl = document.getElementById('duration');
    const statusEl = document.getElementById('scan-status');

    if (riskEl) riskEl.textContent = scan.risk_score ?? '-';
    if (gradeEl) gradeEl.textContent = scan.grade ?? '-';
    if (durEl) durEl.textContent = scan.duration_sec ? formatDuration(scan.duration_sec) : '-';
    if (statusEl) statusEl.textContent = scan.status;

    if (riskEl && scan.risk_score) {
      riskEl.style.color = scan.risk_score >= 7 ? '#ff2d55' : scan.risk_score >= 4 ? '#ffb800' : '#00d97e';
    }
    if (gradeEl && scan.grade) {
      const colors = { 'A': '#00d97e', 'B': '#00d9ff', 'C': '#ffb800', 'D': '#ff6b35', 'F': '#ff2d55' };
      gradeEl.style.color = colors[scan.grade[0]] || 'white';
    }

    const progressContainer = document.getElementById('progress-container');
    const progressText = document.getElementById('progress-text');
    const progressFill = document.getElementById('progress-fill');

    if (scan.status === 'running' || scan.status === 'queued') {
      if (progressContainer) progressContainer.style.display = 'block';
      if (progressText) progressText.textContent = `${scan.progress}%`;
      if (progressFill) progressFill.style.width = `${scan.progress}%`;
    } else {
      if (progressContainer) progressContainer.style.display = 'none';
    }

    renderSeverityChart();
  }

  function renderSeverityChart() {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

    const total = findings.length || 1;
    const container = document.getElementById('severity-chart');
    if (!container) return;

    container.innerHTML = Object.entries(counts).map(([sev, count]) => `
      <div class="sev-row">
        <span class="sev-badge sev-${sev}">${sev}</span>
        <div class="sev-bar-container">
          <div class="sev-bar sev-bar-${sev}" style="width: ${(count / total) * 100}%"></div>
        </div>
        <span class="sev-count">${count}</span>
      </div>
    `).join('');
  }

  // ============================================================
  // RENDER: FINDINGS
  // ============================================================
  function renderFindings() {
    const container = document.getElementById('findings-list');
    if (!container) return;

    if (findings.length === 0) {
      container.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">✅</div>
          <h3>Tidak ada temuan</h3>
          <p>Target terlihat aman dari pemeriksaan yang dilakukan</p>
        </div>`;
      return;
    }

    container.innerHTML = findings.map((f, idx) => `
      <div class="finding-item" data-idx="${idx}">
        <div class="finding-header" onclick="toggleFinding(${idx})">
          <span class="sev-badge sev-${f.severity}">${f.severity}</span>
          <div style="flex:1;min-width:0;">
            <div class="finding-title">${escapeHtml(f.title)}</div>
            <div class="finding-meta">CVSS: ${f.cvss_score || '-'} • ${f.tool_source} • ${(f.confidence * 100).toFixed(0)}% confidence</div>
          </div>
          <span class="finding-caret">▶</span>
        </div>
        <div class="finding-body">
          <div class="finding-section">
            <h4>📝 Deskripsi</h4>
            <p>${escapeHtml(f.description || '-')}</p>
          </div>
          <div class="finding-section">
            <h4>💥 Dampak</h4>
            <p>${escapeHtml(f.impact || '-')}</p>
          </div>
          <div class="finding-section remediation">
            <h4>💡 Cara Memperbaiki</h4>
            <p>${escapeHtml(f.remediation || '-')}</p>
          </div>
          ${f.evidence && f.evidence.request ? `
            <div class="finding-section">
              <h4>🔍 Evidence</h4>
              <pre class="finding-evidence">${escapeHtml((f.evidence.request || '') + '\n\n--- Response ---\n\n' + (f.evidence.response || ''))}</pre>
            </div>
          ` : ''}
          ${f.references && f.references.length ? `
            <div class="finding-section">
              <h4>🔗 Referensi</h4>
              <div class="ref-list">
                ${f.references.map(r => `<a href="${escapeHtml(r)}" target="_blank" rel="noopener">🔗 ${escapeHtml(r)}</a>`).join('')}
              </div>
            </div>
          ` : ''}
        </div>
      </div>
    `).join('');
  }

  window.toggleFinding = function(idx) {
    const el = document.querySelector(`.finding-item[data-idx="${idx}"]`);
    if (el) el.classList.toggle('open');
  };

  // ============================================================
  // RENDER: TECHNOLOGIES
  // ============================================================
  function renderTechnologies() {
    const container = document.getElementById('tech-list');
    if (!container) return;

    if (technologies.length === 0) {
      container.innerHTML = '<div class="glass-card"><p style="color:var(--text-muted);">Belum ada teknologi terdeteksi</p></div>';
      return;
    }

    const categories = {};
    technologies.forEach(t => {
      if (!categories[t.category]) categories[t.category] = [];
      categories[t.category].push(t);
    });

    const icons = { server: '🖥️', language: '💻', framework: '🏗️', javascript: '📦', cms: '📋', cdn: '☁️', analytics: '📊', waf: '🛡️', cache: '⚡' };

    container.innerHTML = Object.entries(categories).map(([cat, items]) => `
      <div class="glass-card tech-category">
        <h3>${cat.toUpperCase()}</h3>
        <div class="tech-grid">
          ${items.map(t => `
            <div class="tech-item">
              <div class="tech-icon">${icons[cat] || '📋'}</div>
              <div class="tech-info">
                <div class="tech-name">${escapeHtml(t.name)}</div>
                <div class="tech-version">${t.version ? escapeHtml(t.version) : 'Unknown'} • ${(t.confidence * 100).toFixed(0)}%</div>
              </div>
              <div class="tech-conf ${t.confidence > 0.8 ? 'conf-high' : t.confidence > 0.5 ? 'conf-med' : 'conf-low'}"></div>
            </div>
          `).join('')}
        </div>
      </div>
    `).join('');
  }

  // ============================================================
  // RENDER: TOOL CALLS
  // ============================================================
  function renderToolCalls() {
    const container = document.getElementById('tools-list');
    if (!container) return;

    if (toolCalls.length === 0) {
      container.innerHTML = '<div class="glass-card"><p style="color:var(--text-muted);">Belum ada tool yang dijalankan</p></div>';
      return;
    }

    container.innerHTML = toolCalls.map(tc => `
      <div class="tool-call-item">
        <div class="tool-call-icon tool-${tc.status}">${tc.status === 'success' ? '✅' : tc.status === 'failed' ? '❌' : tc.status === 'skipped' ? '⏭️' : '⏳'}</div>
        <div class="tool-call-info">
          <div class="tool-call-name">${escapeHtml(tc.tool_name)}</div>
          <div class="tool-call-summary">${escapeHtml(tc.result_summary || '')}</div>
        </div>
        <div class="tool-call-duration">${tc.duration_ms}ms</div>
      </div>
    `).join('');
  }

  // ============================================================
  // SSE LOGS
  // ============================================================
  let logEventSource = null;

  function startLogStream() {
    const logsList = document.getElementById('logs-list');
    if (!logsList) return;

    if (logEventSource) logEventSource.close();
    logEventSource = new EventSource(`/api/scans/${SCAN_ID}/logs`);

    logEventSource.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.__done__) {
          console.log('[SSE] Scan done signal received, refreshing...');
          if (logEventSource) { logEventSource.close(); logEventSource = null; }

          // Refresh 3x dengan delay untuk pastikan DB commit selesai
          setTimeout(() => refreshAllData(), 500);
          setTimeout(() => refreshAllData(), 2000);
          setTimeout(() => refreshAllData(), 4000);
          return;
        }
        appendLog(data);
      } catch (err) { console.error(err); }
    };

    logEventSource.onerror = () => {
      if (logEventSource) { logEventSource.close(); logEventSource = null; }
    };
  }

  function appendLog(log) {
    const logsList = document.getElementById('logs-list');
    if (!logsList) return;

    const icons = { info: '🔵', success: '✅', warning: '⚠️', error: '🔴', ai: '🤖' };
    const time = new Date(log.created_at).toLocaleTimeString('id-ID', {
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
    const line = document.createElement('div');
    line.className = `log-line log-${log.level}`;
    line.innerHTML = `
      <span class="log-time">${time}</span>
      <span class="log-icon">${icons[log.level] || '📝'}</span>
      <span class="log-msg">${escapeHtml(log.message)}</span>
    `;
    logsList.appendChild(line);
    logsList.scrollTop = logsList.scrollHeight;
  }

  // ============================================================
  // POLLING PROGRESS
  // ============================================================
  let pollInterval = null;
  let pollCount = 0;
  const MAX_POLLS = 150;

  function startPolling() {
    if (pollInterval) return;
    pollInterval = setInterval(async () => {
      pollCount++;
      if (pollCount > MAX_POLLS) {
        clearInterval(pollInterval);
        pollInterval = null;
        return;
      }
      try {
        const scan = await apiFetch(`/api/scans/${SCAN_ID}`);
        currentScan = scan;
        renderOverview();

        if (scan.status !== 'running' && scan.status !== 'queued') {
          console.log('[POLL] Scan finished, stopping & refreshing...');
          clearInterval(pollInterval);
          pollInterval = null;

          // Refresh data
          await refreshAllData();

          // Refresh lagi setelah 2 detik
          setTimeout(() => refreshAllData(), 2000);
        }
      } catch (e) { console.error(e); }
    }, 2000);
  }

  function stopPolling() {
    if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
  }

  // ============================================================
  // CHAT
  // ============================================================
  const chatInput = document.getElementById('chat-input');
  const chatSend = document.getElementById('chat-send');
  const chatMessages = document.getElementById('chat-messages');

  function renderMarkdown(text) {
    if (window.marked) {
      try {
        return window.marked.parse(text);
      } catch (e) {
        console.error('marked error:', e);
      }
    }
    return simpleMarkdown(text);
  }

  function simpleMarkdown(text) {
    let html = escapeHtml(text);
    html = html.replace(/```(\w+)?\n([\s\S]*?)```/g, (m, lang, code) => {
      return `<div class="chat-code-wrapper">${lang ? `<span class="chat-code-lang">${lang}</span>` : ''}<pre class="chat-code"><code>${code}</code></pre></div>`;
    });
    html = html.replace(/`([^`]+)`/g, '<code class="chat-inline-code">$1</code>');
    html = html.replace(/^######\s+(.+)$/gm, '<h6>$1</h6>');
    html = html.replace(/^#####\s+(.+)$/gm, '<h5>$1</h5>');
    html = html.replace(/^####\s+(.+)$/gm, '<h4>$1</h4>');
    html = html.replace(/^###\s+(.+)$/gm, '<h3>$1</h3>');
    html = html.replace(/^##\s+(.+)$/gm, '<h2>$1</h2>');
    html = html.replace(/^#\s+(.+)$/gm, '<h1>$1</h1>');
    html = html.replace(/^---+$/gm, '<hr>');
    html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
    html = html.replace(/(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)/g, '<em>$1</em>');
    html = html.replace(/\n/g, '<br>');
    html = html.replace(/^[\s]*[-•]\s+(.+)$/gm, '<li>$1</li>');
    html = html.replace(/(<li>.*<\/li>)/g, '<ul>$1</ul>');
    return html;
  }

  function appendChatMessage(role, content, scroll = true) {
    if (!chatMessages) return null;
    const empty = chatMessages.querySelector('.chat-empty');
    if (empty) empty.remove();

    const msg = document.createElement('div');
    msg.className = `chat-msg ${role}`;

    const avatarHtml = role === 'user'
      ? '👤'
      : '<img src="/static/logo.png" alt="SCANLR" style="width:100%;height:100%;object-fit:cover;" />';

    msg.innerHTML = `
      <div class="chat-avatar">${avatarHtml}</div>
      <div class="chat-bubble">${role === 'assistant' ? renderMarkdown(content) : escapeHtml(content)}</div>
    `;
    chatMessages.appendChild(msg);
    if (scroll) chatMessages.scrollTop = chatMessages.scrollHeight;
    return msg;
  }

  let isSendingChat = false;

  async function sendChat() {
    if (isSendingChat) return;
    const text = chatInput.value.trim();
    if (!text) return;

    if (!window.marked) {
      await new Promise(resolve => loadMarked(resolve));
    }

    isSendingChat = true;
    chatInput.value = '';
    chatInput.style.height = 'auto';

    appendChatMessage('user', text);

    const botMsg = appendChatMessage('assistant', '<div class="typing-indicator"><span></span><span></span><span></span></div>');
    const bubble = botMsg.querySelector('.chat-bubble');
    bubble.innerHTML = '<div class="typing-indicator"><span></span><span></span><span></span></div>';

    let accumulated = '';

    try {
      const res = await fetch(`/api/scans/${SCAN_ID}/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text }),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: 'Request gagal' }));
        let msg = err.detail || 'Tidak bisa menghubungi AI';
        bubble.innerHTML = `❌ <strong>Error:</strong> ${escapeHtml(msg)}`;
        isSendingChat = false;
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          try {
            const data = JSON.parse(line.slice(6));
            if (data.delta) {
              accumulated += data.delta;
              bubble.innerHTML = renderMarkdown(accumulated);
              chatMessages.scrollTop = chatMessages.scrollHeight;
            } else if (data.error) {
              bubble.innerHTML = `❌ <strong>Error:</strong> ${escapeHtml(data.error)}`;
            }
          } catch {}
        }
      }

      if (!accumulated) {
        bubble.innerHTML = `⚠️ <strong>Tidak ada respons dari AI.</strong><br><br>
          Cek: <a href="/settings" style="color:#00d9ff;">Pengaturan</a> — pastikan provider sudah di-set sebagai ⭐ DEFAULT.`;
      }
    } catch (e) {
      bubble.innerHTML = `❌ <strong>Error:</strong> ${escapeHtml(e.message)}`;
    }

    isSendingChat = false;
  }

  if (chatSend) chatSend.addEventListener('click', sendChat);
  if (chatInput) {
    chatInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendChat();
      }
    });
    chatInput.addEventListener('input', () => {
      chatInput.style.height = 'auto';
      chatInput.style.height = Math.min(chatInput.scrollHeight, 120) + 'px';
    });
  }

  // ============================================================
  // EXPORT JSON
  // ============================================================
  window.exportJSON = function() {
    const data = {
      scan: currentScan,
      findings,
      technologies,
      tool_calls: toolCalls,
      exported_at: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan-${SCAN_ID}.json`;
    a.click();
    URL.revokeObjectURL(url);
    if (typeof showToast === 'function') showToast('File di-export', 'success');
  };

  // ============================================================
  // HELPERS
  // ============================================================
  function escapeHtml(text) {
    if (text == null) return '';
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDuration(seconds) {
    if (!seconds) return '-';
    if (seconds < 60) return `${seconds}s`;
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    return `${m}m ${s}s`;
  }

  // ============================================================
  // INIT
  // ============================================================
  loadMarked(() => {
    refreshAllData();
    loadChatHistory();
    startLogStream();

    if (initialStatus === 'running' || initialStatus === 'queued') {
      startPolling();
    }
  });

  window.addEventListener('beforeunload', () => {
    stopPolling();
    if (logEventSource) { logEventSource.close(); logEventSource = null; }
  });
})();