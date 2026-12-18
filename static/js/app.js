const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
let lastUrlResult = null;
let toastTimer;

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
function categoryClass(risk) {
  return String(risk || '').toLowerCase().includes('high') ? 'high' : String(risk || '').toLowerCase().includes('medium') ? 'medium' : 'low';
}
function toast(message) {
  const box = $('#toast'); box.textContent = message; box.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => box.classList.remove('show'), 2900);
}
function showView(name) {
  const valid = ['dashboard','url','email','history','intel','reports'].includes(name) ? name : 'dashboard';
  $$('.view').forEach(view => view.classList.toggle('is-active', view.dataset.view === valid));
  $$('.nav-item').forEach(button => button.classList.toggle('active', button.dataset.nav === valid));
  const labels = {dashboard:'Overview',url:'URL scanner',email:'Email analyzer',history:'Scan history',intel:'Threat intelligence',reports:'Reports'};
  $('#pageLabel').textContent = labels[valid];
  $('#sidebar').classList.remove('open');
  history.replaceState(null, '', `#${valid}`);
  if (valid === 'history') loadHistory();
  if (valid === 'reports') loadReports();
}
$$('[data-nav]').forEach(button => button.addEventListener('click', () => showView(button.dataset.nav)));
$('#menuButton').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
window.addEventListener('hashchange', () => showView(location.hash.slice(1)));

async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
  return data;
}
function loadingCard(container, label) {
  container.innerHTML = `<div class="loading-state"><span class="spinner"></span>${esc(label)}</div>`;
}
function showError(container, message) {
  container.innerHTML = `<div class="error-box">${esc(message)}</div>`;
}

function renderResult(result, id) {
  const tone = categoryClass(result.risk);
  const reasons = (result.reasons || []).map(reason => `<div class="finding"><span class="finding-mark">${tone === 'low' ? '·' : '!'}</span><div><strong>${esc(reason.title)}</strong><p>${esc(reason.detail)}</p></div><span class="finding-points">${reason.points ? `+${esc(reason.points)} pts` : 'SIGNAL'}</span></div>`).join('');
  const recs = (result.recommendations || []).map(item => `<li>${esc(item)}</li>`).join('');
  const domain = result.domain;
  let domainHTML = '';
  if (domain) {
    const age = domain.age?.available ? `${domain.age.age_days} days · ${domain.age.created}` : (domain.age?.note || 'Unavailable');
    const chips = `<div class="domain-summary"><div class="domain-chip"><small>HOSTNAME</small><strong>${esc(domain.hostname)}</strong></div><div class="domain-chip"><small>REGISTRABLE DOMAIN</small><strong>${esc(domain.registrable_domain)}</strong></div><div class="domain-chip"><small>REGISTRATION AGE</small><strong>${esc(age)}</strong></div><div class="domain-chip"><small>DNS LOOKUP</small><strong>${Object.keys(domain.dns || {}).some(k => (domain.dns[k] || []).length) ? 'Records available' : 'No records returned / unavailable'}</strong></div></div>`;
    const dns = Object.entries(domain.dns || {}).filter(([, values]) => Array.isArray(values) && values.length).map(([kind, values]) => `<span class="dns-pill">${esc(kind)} · ${esc(values.slice(0,3).join(', '))}</span>`).join('');
    domainHTML = `<div class="link-review"><div class="result-section-title">PASSIVE DOMAIN CONTEXT</div>${chips}<div class="dns-list">${dns || '<span class="dns-pill">No public DNS records returned</span>'}</div><div class="disclaimer">${esc(domain.source_note || '')}</div></div>`;
  }
  let linksHTML = '';
  if (result.links?.length) {
    linksHTML = `<div class="link-review"><div class="result-section-title">EMBEDDED LINKS · STRUCTURAL REVIEW ONLY</div>${result.links.map(link => `<div class="embedded-link"><div class="embedded-link-top"><strong>${esc(link.url)}</strong><span class="risk-badge ${categoryClass(link.risk)}">${esc(link.score)}/100</span></div><small>${(link.reasons || []).map(r => esc(r.title)).join(' · ') || 'No strong structural indicators'}</small></div>`).join('')}</div>`;
  }
  return `<div class="result-card">
    <div class="result-head"><div class="result-title-wrap"><span class="risk-emblem ${tone}">${tone === 'low' ? '✓' : '!'}</span><div><h3>${esc(result.risk)}</h3><small>${result.kind === 'url' ? 'HEURISTIC URL ASSESSMENT' : 'MESSAGE HEURISTIC ASSESSMENT'}</small></div></div><span class="score-label"><b>${esc(result.score)}</b> / 100</span></div>
    <div class="score-track"><div class="score-fill ${tone}" style="width:${Math.max(0,Math.min(100,Number(result.score)||0))}%"></div></div>
    <div class="result-content"><div class="result-section-title">WHY IT WAS FLAGGED</div><div class="finding-list">${reasons}</div>${domainHTML}${linksHTML}
      <div class="recommendations"><div class="result-section-title">RECOMMENDED ACTIONS</div><ul>${recs}</ul></div>
      <div class="result-actions"><a class="result-action" href="/api/reports/${Number(id)}.pdf" download>↓ Download PDF report</a>${result.kind === 'url' ? '<button class="result-action" data-nav="intel">Check existing VirusTotal report ↗</button>' : ''}</div>
      <div class="disclaimer">${esc(result.disclaimer || '')}</div>
    </div></div>`;
}
function paintResult(containerSelector, result, id) {
  $$(containerSelector).forEach(container => { container.innerHTML = renderResult(result, id); });
  $$('[data-nav="intel"]').forEach(button => button.addEventListener('click', () => { if (lastUrlResult) $('#vtUrl').value = lastUrlResult.input; showView('intel'); }));
}

$$('.url-form').forEach(form => form.addEventListener('submit', async event => {
  event.preventDefault();
  const input = $('input[name="url"]', form);
  const value = input.value.trim();
  if (!value) return;
  const button = $('button[type="submit"]', form);
  const oldText = button.innerHTML;
  button.disabled = true; button.classList.add('is-loading'); button.innerHTML = '<span class="spinner"></span> Analyzing…';
  $$('.url-results').forEach(container => loadingCard(container, 'Analyzing structure and passive domain signals…'));
  try {
    const data = await requestJson('/api/scan/url', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:value})});
    lastUrlResult = data.result;
    paintResult('.url-results', data.result, data.id);
    if ($('#vtUrl')) $('#vtUrl').value = data.result.input;
    await loadStats();
    toast('URL analysis saved to local history.');
  } catch (error) {
    $$('.url-results').forEach(container => showError(container, error.message));
  } finally {
    button.disabled = false; button.classList.remove('is-loading'); button.innerHTML = oldText;
  }
}));

const emailBody = $('#emailBody');
emailBody.addEventListener('input', () => $('#emailCharCount').textContent = `${emailBody.value.length.toLocaleString()} / 30,000`);
$('#emailForm').addEventListener('submit', async event => {
  event.preventDefault();
  const subject = $('#emailSubject').value.trim();
  const body = emailBody.value.trim();
  if (!body) return;
  const content = subject ? `Subject: ${subject}\n\n${body}` : body;
  const button = $('.email-submit'); const original = button.innerHTML;
  button.disabled = true; button.innerHTML = '<span class="spinner"></span> Analyzing…';
  loadingCard($('#emailResults'), 'Checking language and links locally…');
  try {
    const data = await requestJson('/api/scan/email', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:content})});
    $('#emailResults').innerHTML = renderResult(data.result, data.id);
    await loadStats(); toast('Email analysis saved to local history.');
  } catch (error) { showError($('#emailResults'), error.message); }
  finally { button.disabled = false; button.innerHTML = original; }
});

async function loadStats() {
  try {
    const stats = await requestJson('/api/stats');
    $('#statTotal').textContent = stats.total.toLocaleString();
    $('#statHigh').textContent = stats.high.toLocaleString();
    $('#statMedium').textContent = stats.medium.toLocaleString();
    $('#statLow').textContent = stats.low.toLocaleString();
    $('#historyNavCount').textContent = String(stats.total).padStart(2, '0');
    renderRecent(stats.recent || []);
  } catch (_) {}
}
function shortDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
}
function renderRecent(items) {
  const root = $('#recentActivity');
  if (!items.length) {
    root.innerHTML = '<div class="empty-state compact"><span class="empty-glyph">⌁</span><strong>No scans yet</strong><p>Your recent analyses will appear here.</p></div>'; return;
  }
  root.innerHTML = items.map(item => `<div class="activity-row"><span class="activity-kind">${item.kind === 'url' ? '↗' : '✉'}</span><div class="activity-main"><strong>${esc(item.kind === 'url' ? item.input_text : item.summary)}</strong><small>${esc(shortDate(item.created_at))} · ${esc(item.kind.toUpperCase())}</small></div><span class="score-mini risk-text-${categoryClass(item.risk)}">${esc(item.score)}</span></div>`).join('');
}

async function loadHistory() {
  const body = $('#historyRows');
  try {
    const data = await requestJson('/api/history');
    $('#historyCount').textContent = `${data.items.length} RECORD${data.items.length === 1 ? '' : 'S'}`;
    if (!data.items.length) {
      body.innerHTML = '<tr><td colspan="6"><div class="empty-state"><span class="empty-glyph">◷</span><strong>No saved scans</strong><p>URL and email analyses will be listed here.</p></div></td></tr>'; return;
    }
    body.innerHTML = data.items.map(item => `<tr><td><span class="type-tag"><i class="type-dot"></i>${esc(item.kind.toUpperCase())}</span></td><td class="input-cell" title="${esc(item.input_text)}">${esc(item.kind === 'url' ? item.input_text : item.summary)}</td><td class="score-cell">${esc(item.score)} / 100</td><td><span class="risk-badge ${categoryClass(item.risk)}">${esc(item.risk)}</span></td><td class="date-cell">${esc(shortDate(item.created_at))}</td><td><div class="row-actions"><button class="row-action" data-open="${Number(item.id)}">View</button><a class="row-action" href="/api/reports/${Number(item.id)}.pdf" download>PDF</a><button class="row-action" data-delete="${Number(item.id)}" aria-label="Delete scan ${Number(item.id)}">×</button></div></td></tr>`).join('');
    $$('[data-open]', body).forEach(button => button.addEventListener('click', () => openDetail(button.dataset.open)));
    $$('[data-delete]', body).forEach(button => button.addEventListener('click', () => removeScan(button.dataset.delete)));
  } catch (error) { body.innerHTML = `<tr><td colspan="6"><div class="error-box">${esc(error.message)}</div></td></tr>`; }
}
async function removeScan(id) {
  if (!window.confirm('Delete this saved scan and its report?')) return;
  try { await requestJson(`/api/history/${Number(id)}`, {method:'DELETE'}); await loadHistory(); await loadStats(); toast('Scan deleted from local history.'); }
  catch (error) { toast(error.message); }
}
async function openDetail(id) {
  try {
    const item = await requestJson(`/api/history/${Number(id)}`);
    $('#modalTitle').textContent = `${item.result.risk} · ${item.kind.toUpperCase()}`;
    $('#modalContent').innerHTML = `<div class="modal-summary">${esc(item.input_text)}</div><div class="modal-indicators"><h4>INDICATORS · ${esc(item.score)} / 100</h4>${item.result.reasons.map(reason => `<p><b>${esc(reason.title)}</b> — ${esc(reason.detail)}</p>`).join('')}<a class="result-action" href="/api/reports/${Number(id)}.pdf" download>↓ Download PDF report</a></div>`;
    $('#scanModal').hidden = false;
  } catch (error) { toast(error.message); }
}
$('#modalClose').addEventListener('click', () => $('#scanModal').hidden = true);
$('#scanModal').addEventListener('click', event => { if (event.target === $('#scanModal')) $('#scanModal').hidden = true; });
window.addEventListener('keydown', event => { if (event.key === 'Escape') $('#scanModal').hidden = true; });
$('#refreshHistory').addEventListener('click', () => loadHistory());

async function loadReports() {
  const root = $('#reportList');
  try {
    const data = await requestJson('/api/history');
    if (!data.items.length) {
      root.innerHTML = '<div class="empty-state"><span class="empty-glyph">▤</span><strong>No reports available yet</strong><p>Run a scan first; each saved scan can be exported as a PDF report.</p></div>'; return;
    }
    root.innerHTML = data.items.map(item => `<div class="report-entry"><span class="pdf-icon">PDF</span><div class="report-entry-main"><strong>${esc(item.kind === 'url' ? item.input_text : item.summary)}</strong><small>${esc(item.kind.toUpperCase())} · ${esc(item.risk)} · ${esc(item.score)}/100 · ${esc(shortDate(item.created_at))}</small></div><a class="report-download" href="/api/reports/${Number(item.id)}.pdf" download>↓ Download</a></div>`).join('');
  } catch (error) { root.innerHTML = `<div class="error-box">${esc(error.message)}</div>`; }
}

$('#useLastUrl').addEventListener('click', () => {
  if (lastUrlResult?.input) $('#vtUrl').value = lastUrlResult.input;
  else toast('Run a URL scan first, or enter a URL manually.');
});
$('#vtForm').addEventListener('submit', async event => {
  event.preventDefault();
  const url = $('#vtUrl').value.trim(); const keyInput = $('#vtKey'); const key = keyInput.value;
  if (!url || !key) return;
  const button = $('button[type="submit"]', event.currentTarget); const original = button.innerHTML;
  button.disabled = true; button.innerHTML = '<span class="spinner"></span> Checking…';
  $('#vtResults').innerHTML = '<div class="loading-state"><span class="spinner"></span>Looking up existing report…</div>';
  try {
    const result = await requestJson('/api/virustotal', {method:'POST',headers:{'Content-Type':'application/json','X-VirusTotal-API-Key':key},body:JSON.stringify({url})});
    const bad = result.confirmed_malicious || ['unauthorized','forbidden','rate_limited','error','unavailable'].includes(result.status);
    const counts = result.status === 'found' ? `<div class="vt-counts"><span>Malicious <b class="${result.malicious ? 'risk-text-high' : ''}">${esc(result.malicious)}</b></span><span>Suspicious <b class="${result.suspicious ? 'risk-text-medium' : ''}">${esc(result.suspicious)}</b></span><span>Harmless ${esc(result.harmless)}</span><span>Undetected ${esc(result.undetected)}</span></div>` : '';
    $('#vtResults').innerHTML = `<div class="vt-result ${bad ? 'is-bad' : ''}"><h3>${result.confirmed_malicious ? 'Confirmed VirusTotal detections' : result.status === 'found' ? 'Existing report returned' : 'Lookup status: ' + esc(result.status)}</h3><p>${esc(result.message)}${result.submission ? ` ${esc(result.submission)}` : ''}</p>${counts}<div class="disclaimer">These provider findings are separate from PhishGuard's heuristic score. A report with zero detections is not proof of safety.</div></div>`;
  } catch (error) { showError($('#vtResults'), error.message); }
  finally { keyInput.value = ''; button.disabled = false; button.innerHTML = original; }
});

loadStats();
if (location.hash) showView(location.hash.slice(1));
