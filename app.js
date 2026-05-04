/* ============================================================
   app.js — UI Controller for Attachment Risk Detector v2
   ============================================================ */

(() => {
  'use strict';

  // ── DOM ────────────────────────────────────────────────────

  const inputSection    = document.getElementById('input-section');
  const resultSection   = document.getElementById('result-section');
  const scanningSection = document.getElementById('scanning-section');
  const dropzone        = document.getElementById('dropzone');
  const filenameInput   = document.getElementById('filename-input');
  const scanBtn         = document.getElementById('scan-btn');
  const resetBtn        = document.getElementById('reset-btn');
  const resultIconWrap  = document.getElementById('result-icon-wrapper');
  const resultIcon      = document.getElementById('result-icon');
  const resultTitle     = document.getElementById('result-title');
  const resultFilename  = document.getElementById('result-filename');
  const verdict         = document.getElementById('verdict');
  const verdictBadge    = document.getElementById('verdict-badge');
  const verdictLabel    = document.getElementById('verdict-label');
  const verdictScore    = document.getElementById('verdict-score');
  const findingsEl      = document.getElementById('findings');
  const breakdownGrid   = document.getElementById('breakdown-grid');
  const riskFill        = document.getElementById('risk-fill');
  const riskPercent     = document.getElementById('risk-percent');
  const riskLevel       = document.getElementById('risk-level');

  let isScanning = false;

  function show(el)  { el.classList.remove('hidden'); }
  function hide(el)  { el.classList.add('hidden'); }
  function wait(ms)  { return new Promise(r => setTimeout(r, ms)); }

  // ── Drag & Drop ────────────────────────────────────────────

  ['dragenter','dragover'].forEach(ev => {
    dropzone.addEventListener(ev, e => { e.preventDefault(); e.stopPropagation(); dropzone.classList.add('dragover'); });
  });
  ['dragleave','drop'].forEach(ev => {
    dropzone.addEventListener(ev, e => { e.preventDefault(); e.stopPropagation(); dropzone.classList.remove('dragover'); });
  });
  dropzone.addEventListener('drop', e => {
    if (e.dataTransfer.files.length > 0) runAnalysis(e.dataTransfer.files[0].name);
  });
  dropzone.addEventListener('click', () => {
    const inp = document.createElement('input'); inp.type = 'file';
    inp.addEventListener('change', () => { if (inp.files.length > 0) runAnalysis(inp.files[0].name); });
    inp.click();
  });

  // ── Manual Input ───────────────────────────────────────────

  scanBtn.addEventListener('click', () => { const n = filenameInput.value.trim(); if (n) runAnalysis(n); });
  filenameInput.addEventListener('keydown', e => { if (e.key === 'Enter') { const n = filenameInput.value.trim(); if (n) runAnalysis(n); } });

  // ── Reset ──────────────────────────────────────────────────

  resetBtn.addEventListener('click', () => {
    hide(resultSection); show(inputSection);
    filenameInput.value = ''; filenameInput.focus();
  });

  // ── Analysis Pipeline ──────────────────────────────────────

  async function runAnalysis(fileName) {
    if (isScanning) return;
    isScanning = true;
    hide(inputSection); hide(resultSection); show(scanningSection);
    await wait(1600);
    const result = RiskEngine.analyzeFileName(fileName);
    hide(scanningSection);
    renderResult(result);
    show(resultSection);
    resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    isScanning = false;
  }

  // ── Render ─────────────────────────────────────────────────

  function renderResult(result) {
    const configs = {
      safe: {
        title: 'File Appears Safe',
        label: 'SAFE',
        emoji: '✓',
        iconPath: '<polyline points="20 6 9 17 4 12"/>',
        cls: 'verdict--safe',
        iconColor: 'var(--clr-green)',
        meterColor: 'var(--clr-green)',
        levelText: 'Low Risk',
        scoreText: `Risk Score: ${result.riskScore}/100 — No significant threats detected`,
      },
      warning: {
        title: 'Potential Risk Detected',
        label: 'CAUTION',
        emoji: '⚠',
        iconPath: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
        cls: 'verdict--warning',
        iconColor: 'var(--clr-amber)',
        meterColor: 'var(--clr-amber)',
        levelText: 'Medium Risk',
        scoreText: `Risk Score: ${result.riskScore}/100 — Anomalies found, review before opening`,
      },
      suspicious: {
        title: 'Suspicious File — Do Not Open',
        label: 'SUSPICIOUS',
        emoji: '✗',
        iconPath: '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
        cls: 'verdict--suspicious',
        iconColor: 'var(--clr-red)',
        meterColor: 'var(--clr-red)',
        levelText: 'High Risk',
        scoreText: `Risk Score: ${result.riskScore}/100 — High probability of malicious intent`,
      },
    };

    const cfg = configs[result.verdict] || configs.safe;

    // Header
    resultTitle.textContent = cfg.title;
    resultFilename.textContent = result.fileName;
    resultIcon.innerHTML = cfg.iconPath;
    resultIconWrap.style.color = cfg.iconColor;

    // Risk Meter
    riskFill.style.width = `${result.riskScore}%`;
    riskFill.style.background = `${cfg.meterColor}`;
    riskPercent.textContent = `${result.riskScore}%`;
    riskPercent.style.color = cfg.meterColor;
    riskLevel.textContent = cfg.levelText;
    riskLevel.style.color = cfg.meterColor;

    // Verdict banner
    verdict.className = `verdict ${cfg.cls}`;
    verdictBadge.textContent = cfg.emoji;
    verdictLabel.textContent = cfg.label;
    verdictScore.textContent = cfg.scoreText;

    // Findings — rich cards
    findingsEl.innerHTML = '';
    result.findings.forEach((f, i) => {
      const icons = { danger: '🚨', warning: '⚠️', safe: '✅', info: 'ℹ️' };
      const div = document.createElement('div');
      div.className = `finding finding--${f.severity}`;
      div.style.animationDelay = `${i * 0.1}s`;

      let html = `
        <div class="finding__header">
          <span class="finding__badge finding__badge--${f.severity}">${icons[f.severity] || 'ℹ️'}</span>
          <h4 class="finding__title">${f.title}</h4>
        </div>
        <div class="finding__body">
          <div class="finding__section">
            <span class="finding__label">What was found</span>
            <p>${f.description}</p>
          </div>`;

      if (f.consequence) {
        html += `
          <div class="finding__section finding__section--consequence">
            <span class="finding__label">⚡ What could happen</span>
            <p>${f.consequence}</p>
          </div>`;
      }
      if (f.recommendation) {
        html += `
          <div class="finding__section finding__section--action">
            <span class="finding__label">🛡️ What you should do</span>
            <p>${f.recommendation}</p>
          </div>`;
      }

      html += `</div>`;
      div.innerHTML = html;
      findingsEl.appendChild(div);
    });

    // Breakdown grid
    breakdownGrid.innerHTML = '';
    const bd = result.breakdown;
    const items = [
      { label: 'Full Name',       value: bd.fullName,       style: '' },
      { label: 'Base Name',       value: bd.baseName,       style: '' },
      { label: 'Final Extension', value: bd.finalExtension, style: getExtStyle(result.verdict) },
      { label: 'All Extensions',  value: bd.allExtensions,  style: '' },
      { label: 'Characters',      value: bd.characterCount, style: '' },
      { label: 'Extension Count', value: bd.extensionCount, style: bd.extensionCount >= 2 ? '--warn' : '' },
    ];
    items.forEach((item, i) => {
      const d = document.createElement('div');
      d.className = 'breakdown__item';
      d.style.animationDelay = `${0.3 + i * 0.06}s`;
      d.innerHTML = `
        <div class="breakdown__label">${item.label}</div>
        <div class="breakdown__value${item.style ? ' breakdown__value' + item.style : ''}">${item.value}</div>`;
      breakdownGrid.appendChild(d);
    });
  }

  function getExtStyle(v) {
    return v === 'suspicious' ? '--danger' : v === 'warning' ? '--warn' : v === 'safe' ? '--safe' : '';
  }
})();
