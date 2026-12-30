(() => {
  'use strict';

  /* =========================================================================
   * PluginGuard Security Console — Vanilla ES2022 Application
   * Strict CSP compliant: zero eval, zero inline handlers, zero inline CSS attrs.
   * Zero XSS: every untrusted API field is escaped or assigned via textContent.
   * ========================================================================= */

  const TOKEN = document.querySelector('meta[name="pg-token"]')?.content || '';

  const VIEW_TITLES = {
    overview: 'Overview',
    artifacts: 'Plugins & skills',
    drift: 'Update drift',
    quarantine: 'Quarantine vault',
    audit: 'Audit log',
  };

  const ECOSYSTEM_LABELS = {
    vscode: 'VS Code',
    cursor: 'Cursor',
    windsurf: 'Windsurf',
    antigravity: 'Antigravity',
    'claude-code': 'Claude Code',
    codex: 'Codex',
    opencode: 'OpenCode',
    workspace: 'Workspace',
    demo: 'Red-team demo',
  };

  const KIND_LABELS = {
    ide_extension: 'IDE extension',
    agent_plugin: 'Agent plugin',
    agent_skill: 'Agent skill',
    agent_rule: 'Agent rule',
    ide_hook: 'Workspace hook',
    npm_script: 'Package script',
    vsix: 'Archive package',
  };

  const CAP_DEFS = [
    { key: 'network_outbound', label: 'Network outbound', chip: 'NETWORK_OUTBOUND', tone: 'accent' },
    { key: 'shell_exec', label: 'Shell execution', chip: 'SHELL_EXEC', tone: 'warn' },
    { key: 'env_access', label: 'Env access', chip: 'ENV_ACCESS', tone: 'warn' },
    { key: 'fs_read_sensitive', label: 'Sensitive file read', chip: 'FS_READ_SENSITIVE', tone: 'danger' },
    { key: 'startup_hook', label: 'Startup hook', chip: 'STARTUP_HOOK', tone: 'warn' },
    { key: 'dynamic_eval', label: 'Dynamic eval', chip: 'DYNAMIC_EVAL', tone: 'danger' },
    { key: 'fs_write', label: 'File write', chip: 'FS_WRITE', tone: 'accent' },
  ];

  const HIGH_RISK_CAPS = new Set(['shell_exec', 'fs_read_sensitive', 'dynamic_eval']);
  const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

  const PIN_LABELS = {
    verified: 'Verified',
    unpinned: 'Unpinned',
    drifted: 'Drifted',
    tampered: 'Tampered',
    quarantined: 'Quarantined',
    revoked: 'Revoked',
  };

  const ICONS = {
    pause: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/></svg>',
    play: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>',
    bell: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>',
    bellOff: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.7 3A6 6 0 0 1 18 8a21.3 21.3 0 0 0 .6 5"/><path d="M17 17H3s3-2 3-9a4.67 4.67 0 0 1 .3-1.7"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/><line x1="2" y1="2" x2="22" y2="22"/></svg>',
    copy: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    eye: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/></svg>',
    x: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
    rotateCcw: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>',
    trash: '<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>',
  };

  /* =========================================================================
   * Application State
   * ========================================================================= */

  const state = {
    view: 'overview',
    health: { status: 'ok', version: '', uptime_sec: 0, watching: true, port: 4041, interval_sec: 5 },
    overview: null,
    artifacts: [],
    artifactById: new Map(),
    quarantine: [],
    audit: [],
    search: '',
    ecoFilter: '',
    artifactFilter: 'all',
    artifactSort: 'risk',
    auditTypeFilter: '',
    drawerOpen: false,
    drawerArtifact: null,
    drawerRequestId: 0,
    modalOpen: false,
    lastUploadArtifact: null,
    pendingDeleteQid: '',
    busyActions: new Set(),
    scanning: false,
    sseState: 'connecting',
    sseController: null,
    sseRetryMs: 1000,
    sseTimer: null,
    refreshTimer: null,
    lastSseToastAt: 0,
    notifyEnabled: readPref('pg_notify_enabled', false),
    sidebarCollapsed: readPref('pg_sidebar_collapsed', false),
    copyStore: new Map(),
    copySeq: 0,
    lastFocusedBeforeOverlay: null,
  };

  /* =========================================================================
   * DOM References
   * ========================================================================= */

  const $ = (id) => document.getElementById(id);

  const dom = {
    appShell: $('appShell'),
    sidebar: $('sidebar'),
    btnSidebarToggle: $('btnSidebarToggle'),
    globalSearch: $('globalSearch'),
    navItems: Array.from(document.querySelectorAll('.nav-item[data-view]')),
    navCountArtifacts: $('navCountArtifacts'),
    navCountDrift: $('navCountDrift'),
    navCountQuarantine: $('navCountQuarantine'),
    ecosystemNav: $('ecosystemNav'),
    watcherDot: $('watcherDot'),
    hubAddr: $('hubAddr'),
    btnWatcherToggle: $('btnWatcherToggle'),
    btnNotifyToggle: $('btnNotifyToggle'),

    topbarTitle: $('topbarTitle'),
    watcherBadge: $('watcherBadge'),
    sseStatus: $('sseStatus'),
    btnDemoQuick: $('btnDemoQuick'),
    btnOpenScanner: $('btnOpenScanner'),
    btnScanAll: $('btnScanAll'),

    views: {
      overview: $('view-overview'),
      artifacts: $('view-artifacts'),
      drift: $('view-drift'),
      quarantine: $('view-quarantine'),
      audit: $('view-audit'),
    },

    overviewSubtitle: $('overviewSubtitle'),
    statTotal: $('statTotal'),
    statTotalMeta: $('statTotalMeta'),
    statFlagged: $('statFlagged'),
    statFlaggedMeta: $('statFlaggedMeta'),
    statDrift: $('statDrift'),
    statDriftMeta: $('statDriftMeta'),
    statQuarantine: $('statQuarantine'),
    statQuarantineMeta: $('statQuarantineMeta'),
    gradeBar: $('gradeBar'),
    gradeLegend: $('gradeLegend'),
    capabilityList: $('capabilityList'),
    attentionCount: $('attentionCount'),
    attentionQueue: $('attentionQueue'),
    btnViewAllAudit: $('btnViewAllAudit'),
    recentActivityBody: $('recentActivityBody'),

    artifactsSubtitle: $('artifactsSubtitle'),
    ecoFilterChip: $('ecoFilterChip'),
    artifactFilterTabs: $('artifactFilterTabs'),
    artifactSort: $('artifactSort'),
    artifactsBody: $('artifactsBody'),
    artifactsEmpty: $('artifactsEmpty'),

    driftSubtitle: $('driftSubtitle'),
    driftList: $('driftList'),

    quarantineSubtitle: $('quarantineSubtitle'),
    quarantineList: $('quarantineList'),

    auditSubtitle: $('auditSubtitle'),
    auditTypeFilter: $('auditTypeFilter'),
    btnExportJson: $('btnExportJson'),
    btnExportCsv: $('btnExportCsv'),
    auditBody: $('auditBody'),

    drawerBackdrop: $('drawerBackdrop'),
    inspectorDrawer: $('inspectorDrawer'),
    drawerGrade: $('drawerGrade'),
    drawerTitle: $('drawerTitle'),
    drawerMeta: $('drawerMeta'),
    drawerCapStrip: $('drawerCapStrip'),
    btnCloseDrawer: $('btnCloseDrawer'),
    drawerActions: $('drawerActions'),
    drawerBody: $('drawerBody'),

    scannerModalBackdrop: $('scannerModalBackdrop'),
    scannerModal: $('scannerModal'),
    btnCloseModal: $('btnCloseModal'),
    uploadDropzone: $('uploadDropzone'),
    uploadFileInput: $('uploadFileInput'),
    pathScanForm: $('pathScanForm'),
    pathScanInput: $('pathScanInput'),
    btnModalDemo: $('btnModalDemo'),
    scannerResult: $('scannerResult'),

    toastStack: $('toastStack'),
  };

  /* =========================================================================
   * Utility & Formatting Helpers
   * ========================================================================= */

  function readPref(key, fallback) {
    try {
      const raw = window.localStorage.getItem(key);
      if (raw === null) return fallback;
      return raw === 'true';
    } catch {
      return fallback;
    }
  }

  function writePref(key, val) {
    try {
      window.localStorage.setItem(key, val ? 'true' : 'false');
    } catch {
      /* ignore storage restrictions */
    }
  }

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function arr(v) {
    return Array.isArray(v) ? v : [];
  }

  function ecoLabel(eco) {
    if (!eco) return 'Unknown';
    return ECOSYSTEM_LABELS[eco] || eco;
  }

  function kindLabel(kind) {
    if (!kind) return 'Artifact';
    return KIND_LABELS[kind] || kind.replace(/_/g, ' ');
  }

  function shortHash(hash) {
    if (!hash || typeof hash !== 'string') return '------';
    return hash.slice(0, 6);
  }

  function shortPath(p, maxLen = 58) {
    if (!p) return '';
    if (p.length <= maxLen) return p;
    const sep = p.includes('\\') ? '\\' : '/';
    const parts = p.split(sep).filter(Boolean);
    if (parts.length <= 2) return '…' + p.slice(-(maxLen - 1));
    const tail = parts.slice(-2).join(sep);
    if (tail.length + 2 < maxLen) return '…' + sep + tail;
    return '…' + p.slice(-(maxLen - 1));
  }

  function formatBreakablePath(p) {
    return esc(p).replace(/([\\/])/g, '$1<wbr>');
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatRelativeTime(iso) {
    if (!iso) return '—';
    const ts = Date.parse(iso);
    if (!Number.isFinite(ts)) return '—';
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 5) return 'just now';
    if (diffSec < 60) return `${diffSec}s ago`;
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    const days = Math.floor(hrs / 24);
    if (days < 30) return `${days}d ago`;
    return new Date(ts).toLocaleDateString();
  }

  function formatExactTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  }

  function parseEcoFromArtifactId(id) {
    if (!id || typeof id !== 'string') return '';
    const idx = id.indexOf(':');
    return idx > 0 ? id.slice(0, idx) : '';
  }

  function parseNameFromArtifactId(id) {
    if (!id || typeof id !== 'string') return '—';
    const found = state.artifactById.get(id);
    if (found && found.name) return found.name;
    const parts = id.split(':');
    return parts.length >= 3 ? parts.slice(2).join(':') : id;
  }

  function maxSeverityRank(artifact) {
    let best = 0;
    for (const f of arr(artifact?.findings)) {
      const r = SEVERITY_RANK[f.severity] || 0;
      if (r > best) best = r;
    }
    return best;
  }

  function isFlaggedArtifact(a) {
    if (!a || a.pin_state === 'quarantined') return false;
    return maxSeverityRank(a) >= 4 || a.grade === 'D' || a.grade === 'F' || a.score >= 35;
  }

  function isDriftedArtifact(a) {
    if (!a || a.pin_state === 'quarantined') return false;
    return a.pin_state === 'drifted' || a.pin_state === 'tampered' || Boolean(a.drift);
  }

  function isEphemeralArtifact(a) {
    return !a || !a.install_path;
  }

  function safeGrade(g) {
    return ['A', 'B', 'C', 'D', 'F'].includes(g) ? g : 'A';
  }

  function severityDotClass(sev) {
    if (sev === 'critical') return 'is-danger';
    if (sev === 'high' || sev === 'medium') return 'is-warn';
    return '';
  }

  function pinStateClass(pinState) {
    switch (pinState) {
      case 'verified':
        return 'is-verified';
      case 'drifted':
        return 'is-drifted';
      case 'tampered':
        return 'is-tampered';
      case 'quarantined':
        return 'is-quarantined';
      default:
        return 'is-unpinned';
    }
  }

  function eventMeta(ev) {
    const type = ev?.type || '';
    const action = ev?.action || '';
    switch (type) {
      case 'artifact_flagged':
        return { label: 'Artifact flagged', dot: 'is-danger', tag: 'is-danger' };
      case 'drift_detected':
        return ev?.state === 'tampered'
          ? { label: 'Tampered in-place', dot: 'is-danger', tag: 'is-danger' }
          : { label: 'Drift detected', dot: 'is-warn', tag: 'is-warn' };
      case 'quarantine_changed':
        if (action === 'restore') return { label: 'Restored from vault', dot: 'is-ok', tag: 'is-ok' };
        if (action === 'rollback') return { label: 'Rolled back', dot: 'is-ok', tag: 'is-ok' };
        if (action === 'delete') return { label: 'Deleted from vault', dot: '', tag: '' };
        return { label: 'Quarantined', dot: 'is-warn', tag: 'is-warn' };
      case 'quarantine_failed':
        return { label: 'Quarantine failed', dot: 'is-danger', tag: 'is-danger' };
      case 'pin_approved':
        return { label: 'Pin approved', dot: 'is-ok', tag: 'is-ok' };
      case 'scan_started':
        return { label: 'Scan started', dot: '', tag: '' };
      case 'scan_completed':
        return { label: 'Scan completed', dot: 'is-ok', tag: '' };
      case 'artifact_removed':
        return { label: 'Artifact removed', dot: '', tag: '' };
      case 'watcher_state':
        return action === 'paused'
          ? { label: 'Watcher paused', dot: 'is-warn', tag: 'is-warn' }
          : { label: 'Watcher resumed', dot: 'is-ok', tag: 'is-ok' };
      default:
        return { label: type ? type.replace(/_/g, ' ') : 'Event', dot: '', tag: '' };
    }
  }

  function registerCopyText(scope, text) {
    state.copySeq += 1;
    const key = `${scope}-${state.copySeq}`;
    state.copyStore.set(key, String(text ?? ''));
    return key;
  }

  function clearCopyScope(scope) {
    const prefix = `${scope}-`;
    for (const k of state.copyStore.keys()) {
      if (k.startsWith(prefix)) state.copyStore.delete(k);
    }
  }

  async function copyToClipboard(text, label = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast(label, 'ok');
        return;
      }
      showToast('Clipboard API unavailable', 'warn');
    } catch {
      showToast('Clipboard access unavailable', 'warn');
    }
  }

  function applyBarWidths(root) {
    if (!root) return;
    root.querySelectorAll('[data-bar-width]').forEach((el) => {
      const pct = el.getAttribute('data-bar-width');
      if (pct) el.style.width = pct;
    });
  }

  /* =========================================================================
   * Toast Notifications (Zero Emojis, Zero Exclamation Marks)
   * ========================================================================= */

  function showToast(message, tone = 'info') {
    if (!dom.toastStack) return;
    const toast = document.createElement('div');
    const toneClass = tone === 'ok' || tone === 'warn' || tone === 'danger' ? ` is-${tone}` : '';
    toast.className = `toast${toneClass}`;
    toast.setAttribute('role', 'status');

    const dot = document.createElement('span');
    dot.className = `status-dot ${tone === 'danger' ? 'is-danger' : tone === 'warn' ? 'is-warn' : tone === 'ok' ? 'is-ok' : 'is-steel'}`;

    const text = document.createElement('span');
    text.textContent = String(message || '').replace(/!/g, '');

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'icon-btn';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.innerHTML = ICONS.x;
    closeBtn.addEventListener('click', () => removeToast(toast));

    toast.append(dot, text, closeBtn);
    dom.toastStack.appendChild(toast);

    while (dom.toastStack.children.length > 4) {
      dom.toastStack.firstElementChild.remove();
    }

    const timer = window.setTimeout(() => removeToast(toast), 4500);
    toast.dataset.timerId = String(timer);
  }

  function removeToast(toast) {
    if (!toast || !toast.parentNode) return;
    if (toast.dataset.timerId) window.clearTimeout(Number(toast.dataset.timerId));
    toast.remove();
  }

  /* =========================================================================
   * Authenticated HTTP API Client
   * ========================================================================= */

  async function apiFetch(path, options = {}) {
    const url = new URL(path, window.location.origin);
    if (url.origin !== window.location.origin || !url.pathname.startsWith('/api/')) {
      throw new Error('Invalid API route');
    }
    const headers = new Headers(options.headers || {});
    if (TOKEN) {
      headers.set('Authorization', `Bearer ${TOKEN}`);
    }
    let body = options.body;
    if (options.json !== undefined) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(options.json);
    }
    const resp = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body,
      signal: options.signal,
      credentials: 'omit',
      mode: 'same-origin',
      redirect: 'error',
    });

    if (!resp.ok) {
      let msg = `Request failed (${resp.status})`;
      try {
        const errData = await resp.json();
        if (errData && errData.error) msg = String(errData.error);
      } catch {
        /* fallback to status message */
      }
      throw new Error(msg);
    }

    if (options.rawResponse) return resp;
    const ct = resp.headers.get('Content-Type') || '';
    if (ct.includes('application/json')) {
      return resp.json();
    }
    return resp.text();
  }

  /* =========================================================================
   * Signature 5-Slot Capability Strip (FS · NET · SH · ENV · HK)
   * ========================================================================= */

  function renderCapStrip(caps) {
    const c = caps || {};
    const domains = arr(c.domains);

    const fsClass = c.fs_read_sensitive ? 'is-danger' : c.fs_write ? 'is-active' : '';
    const fsTitle = c.fs_read_sensitive
      ? 'Sensitive file read detected'
      : c.fs_write
        ? 'File write detected'
        : 'No filesystem capability';

    const netClass = c.network_outbound ? (domains.length > 0 ? 'is-warn' : 'is-active') : '';
    const netTitle = c.network_outbound
      ? domains.length > 0
        ? `Network outbound (${domains.length} ${domains.length === 1 ? 'domain' : 'domains'})`
        : 'Network outbound detected'
      : 'No outbound network capability';

    const shClass = c.dynamic_eval ? 'is-danger' : c.shell_exec ? 'is-warn' : '';
    const shTitle = c.dynamic_eval && c.shell_exec
      ? 'Dynamic eval and shell execution detected'
      : c.dynamic_eval
        ? 'Dynamic code evaluation detected'
        : c.shell_exec
          ? 'Shell execution detected'
          : 'No shell or eval capability';

    const envClass = c.env_access ? 'is-warn' : '';
    const envTitle = c.env_access ? 'Environment variable access detected' : 'No environment access';

    const hkClass = c.startup_hook ? 'is-warn' : '';
    const hkTitle = c.startup_hook ? 'Startup or lifecycle hook detected' : 'No startup hook';

    return [
      '<span class="cap-strip" aria-label="Capabilities">',
      `<span class="cap-slot${fsClass ? ' ' + fsClass : ''}" title="${esc(fsTitle)}">FS</span>`,
      `<span class="cap-slot${netClass ? ' ' + netClass : ''}" title="${esc(netTitle)}">NET</span>`,
      `<span class="cap-slot${shClass ? ' ' + shClass : ''}" title="${esc(shTitle)}">SH</span>`,
      `<span class="cap-slot${envClass ? ' ' + envClass : ''}" title="${esc(envTitle)}">ENV</span>`,
      `<span class="cap-slot${hkClass ? ' ' + hkClass : ''}" title="${esc(hkTitle)}">HK</span>`,
      '</span>',
    ].join('');
  }

  /* =========================================================================
   * Shared Forensic Findings & Unicode X-Ray Renderer
   * Used identically in the Forensic Drawer and Scanner Modal results.
   * ========================================================================= */

  function renderFindingsMarkup(findings, scopePrefix) {
    const list = arr(findings).slice().sort((a, b) => {
      const diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (diff !== 0) return diff;
      return String(a.rule_id || '').localeCompare(String(b.rule_id || ''));
    });

    if (list.length === 0) {
      return [
        '<div class="empty-state">',
        '<div class="empty-state-title">No policy findings detected</div>',
        '<div class="empty-state-desc">Observed capabilities above are recorded as informational telemetry.</div>',
        '</div>',
      ].join('');
    }

    return list
      .map((f, idx) => {
        const ev = f.evidence || {};
        const sev = f.severity || 'info';
        const fileLoc = ev.file ? `${ev.file}${ev.line ? ':' + ev.line : ''}` : '';
        const ctxLines = arr(ev.context_lines);
        const startLine = Number(ev.context_start) > 0 ? Number(ev.context_start) : Math.max(1, Number(ev.line) || 1);

        let codeHtml = '';
        if (ctxLines.length > 0) {
          codeHtml = ctxLines
            .map((lineText, li) => {
              const ln = startLine + li;
              const isTrigger = Number(ev.line) === ln;
              return `<div class="code-line${isTrigger ? ' is-trigger' : ''}"><span class="code-ln">${ln}</span><span class="code-src">${esc(lineText)}</span></div>`;
            })
            .join('');
        } else if (ev.match) {
          const ln = Number(ev.line) || 1;
          codeHtml = `<div class="code-line is-trigger"><span class="code-ln">${ln}</span><span class="code-src">${esc(ev.match)}</span></div>`;
        }

        const hasDecoded = Boolean(ev.decoded_payload);
        const hasCodepoints = Boolean(ev.raw_codepoints);
        let xrayHtml = '';
        if (hasDecoded || hasCodepoints) {
          const panelId = `${scopePrefix}-xray-${idx}`;
          const cpCount = hasCodepoints
            ? ev.raw_codepoints.trim().split(/\s+/).filter(Boolean).length
            : 0;
          const labelClosed = hasCodepoints
            ? `Reveal hidden Unicode${cpCount > 0 ? ` (${cpCount} codepoints)` : ''}`
            : 'Decode payload';
          const labelOpen = hasCodepoints ? 'Hide hidden Unicode' : 'Hide decoded payload';
          const copyKey = hasDecoded ? registerCopyText(scopePrefix, ev.decoded_payload) : '';
          const cpCopyKey = hasCodepoints ? registerCopyText(scopePrefix, ev.raw_codepoints) : '';

          xrayHtml = [
            '<div class="xray-box">',
            `<button type="button" class="xray-toggle" data-action="toggle-xray" data-target="${esc(panelId)}" data-label-closed="${esc(labelClosed)}" data-label-open="${esc(labelOpen)}" aria-expanded="false" aria-controls="${esc(panelId)}">`,
            `<span class="xray-icon">${ICONS.eye}</span>`,
            `<span class="xray-toggle-label">${esc(labelClosed)}</span>`,
            '</button>',
            `<div class="xray-panel" id="${esc(panelId)}" hidden>`,
            '<div class="xray-panel-header">',
            `<span>${hasCodepoints ? 'Hidden Unicode payload' : 'Decoded payload'}</span>`,
            hasDecoded
              ? `<button type="button" class="btn btn-ghost btn-sm" data-action="copy-stored" data-copy-key="${esc(copyKey)}" data-copy-label="Copied decoded payload">${ICONS.copy}<span>Copy decoded</span></button>`
              : '',
            '</div>',
            hasDecoded ? `<pre class="xray-decoded">${esc(ev.decoded_payload)}</pre>` : '',
            hasCodepoints
              ? [
                  '<div class="xray-panel-header">',
                  `<span>Raw Unicode codepoints (${cpCount})</span>`,
                  `<button type="button" class="btn btn-ghost btn-sm" data-action="copy-stored" data-copy-key="${esc(cpCopyKey)}" data-copy-label="Copied Unicode codepoints">${ICONS.copy}<span>Copy codepoints</span></button>`,
                  '</div>',
                  `<div class="xray-codepoints">${esc(ev.raw_codepoints)}</div>`,
                ].join('')
              : '',
            '</div>',
            '</div>',
          ].join('');
        }

        return [
          '<article class="finding-card">',
          '<div class="finding-header">',
          '<div class="finding-title-group">',
          `<span class="status-dot ${severityDotClass(sev)}"></span>`,
          `<h4 class="finding-title">${esc(f.title || f.rule_id)}</h4>`,
          '</div>',
          `<span class="finding-rule">${esc(f.rule_id)}</span>`,
          '</div>',
          fileLoc ? `<div class="finding-loc">${esc(fileLoc)}</div>` : '',
          codeHtml ? `<div class="code-block" role="region" aria-label="Evidence code snippet">${codeHtml}</div>` : '',
          xrayHtml,
          f.remediation ? `<div class="finding-remediation">${esc(f.remediation)}</div>` : '',
          '</article>',
        ].join('');
      })
      .join('');
  }

  /* =========================================================================
   * Capability Matrix & Collapsible Domains Markup
   * ========================================================================= */

  function renderCapMatrixMarkup(caps) {
    const c = caps || {};
    const domains = arr(c.domains);

    const rows = CAP_DEFS.map((def) => {
      const active = Boolean(c[def.key]);
      const toneCls = active ? (def.tone === 'danger' ? ' is-danger' : def.tone === 'warn' ? ' is-warn' : '') : '';
      return [
        `<div class="cap-matrix-item${active ? ' is-detected' : ''}${toneCls}">`,
        `<span class="cap-matrix-name">${esc(def.label)}</span>`,
        `<span class="cap-matrix-state">${active ? 'Detected' : 'Not detected'}</span>`,
        '</div>',
      ].join('');
    }).join('');

    const domainsHtml =
      domains.length > 0
        ? `<div class="domain-list">${domains.map((d) => `<span class="domain-chip">${esc(d)}</span>`).join('')}</div>`
        : '<div class="domain-list"><span class="mono-meta">No external domains or IP endpoints detected</span></div>';

    return [
      `<div class="cap-matrix">${rows}</div>`,
      `<details class="domain-details"${domains.length > 0 ? ' open' : ''}>`,
      `<summary><span>External domains and endpoints</span><span class="mono-meta">${domains.length}</span></summary>`,
      domainsHtml,
      '</details>',
    ].join('');
  }

  /* =========================================================================
   * View 1: Overview
   * ========================================================================= */

  function attentionReason(a) {
    const drift = a.drift;
    if (a.pin_state === 'tampered') {
      return 'Files modified in-place without version change';
    }
    if (drift) {
      const addedCaps = arr(drift.added_caps);
      const addedDomains = arr(drift.added_domains);
      if (addedCaps.length > 0) {
        const capText = addedCaps.slice(0, 2).map((c) => c.toUpperCase()).join(', ');
        const verSuffix = drift.observed_version ? ` in v${drift.observed_version}` : '';
        return `Added ${capText}${verSuffix}`;
      }
      if (addedDomains.length > 0) {
        return `Added endpoint ${addedDomains[0]}`;
      }
      return drift.observed_version
        ? `Updated to v${drift.observed_version} since approval`
        : 'Files changed since approval';
    }

    const findings = arr(a.findings).slice().sort((x, y) => (SEVERITY_RANK[y.severity] || 0) - (SEVERITY_RANK[x.severity] || 0));
    const top = findings[0];
    if (!top) return `Risk score ${Number(a.score) || 0} / 100`;

    switch (top.rule_id) {
      case 'UNICODE_TAG_SMUGGLING':
        return 'Hidden Unicode Tag text';
      case 'UNICODE_BIDI_OVERRIDE':
        return 'Hidden BiDi override characters';
      case 'UNICODE_ZERO_WIDTH':
        return 'Invisible zero-width characters in prompt';
      case 'CODE_OBFUSCATED_EXEC':
        return 'Encoded dynamic execution';
      case 'MAN_TASK_FOLDER_OPEN':
        return 'Auto-runs shell command on folder open';
      case 'CODE_ENV_EXFIL':
        return 'Environment access paired with outbound sink';
      case 'CODE_CRED_HARVEST':
        return 'Reads sensitive credential paths';
      case 'CODE_EXFIL_WEBHOOK':
        return 'Outbound webhook exfiltration endpoint';
      case 'MAN_TYPOSQUAT_ID':
        return 'Extension ID mimics popular package';
      default:
        return top.title || top.rule_id;
    }
  }

  function attentionPriority(a) {
    let p = 0;
    if (a.pin_state === 'tampered') p += 4000;
    else if (a.pin_state === 'drifted') p += 3000;
    p += maxSeverityRank(a) * 200;
    p += Number(a.score) || 0;
    return p;
  }

  function formatEventDetail(ev) {
    const parts = [];
    const rules = arr(ev.rules);
    if (rules.length > 0) {
      parts.push(rules.slice(0, 3).join(', ') + (rules.length > 3 ? ` +${rules.length - 3}` : ''));
    }
    if (ev.grade) parts.push(`Grade ${ev.grade}`);
    if (ev.action && ev.type !== 'watcher_state') parts.push(ev.action);
    if (ev.quarantine_id) parts.push(`vault ${ev.quarantine_id.slice(0, 12)}`);
    return parts.length > 0 ? parts.join(' · ') : '—';
  }

  function renderOverview() {
    const items = state.artifacts;
    const activeItems = items.filter((a) => a.pin_state !== 'quarantined');
    const total = activeItems.length;

    const ecoSet = new Set();
    let critCount = 0;
    let highCount = 0;
    let flaggedCount = 0;
    let driftCount = 0;
    let tamperedCount = 0;
    let escalationCount = 0;
    let newestScanTs = 0;

    const gradeCounts = { A: 0, B: 0, C: 0, D: 0, F: 0 };
    const capCounts = {};
    for (const def of CAP_DEFS) capCounts[def.key] = 0;

    for (const a of items) {
      const ts = Date.parse(a.scanned_at || '');
      if (Number.isFinite(ts) && ts > newestScanTs) newestScanTs = ts;
    }

    for (const a of activeItems) {
      if (a.ecosystem) ecoSet.add(a.ecosystem);
      gradeCounts[safeGrade(a.grade)] += 1;

      const rank = maxSeverityRank(a);
      if (rank >= 5 || a.grade === 'F') critCount += 1;
      else if (rank >= 4 || a.grade === 'D') highCount += 1;
      if (isFlaggedArtifact(a)) flaggedCount += 1;

      if (isDriftedArtifact(a)) {
        driftCount += 1;
        if (a.pin_state === 'tampered' || (a.drift && !a.drift.version_changed)) {
          tamperedCount += 1;
        }
        if (a.drift && (arr(a.drift.added_caps).some((c) => HIGH_RISK_CAPS.has(c)) || arr(a.drift.added_domains).length > 0)) {
          escalationCount += 1;
        }
      }

      const caps = a.capabilities || {};
      for (const def of CAP_DEFS) {
        if (caps[def.key]) capCounts[def.key] += 1;
      }
    }

    const ecoCount = ecoSet.size;
    if (dom.overviewSubtitle) {
      if (items.length === 0) {
        dom.overviewSubtitle.textContent = 'No artifacts scanned yet · run a scan or load the red-team demo';
      } else {
        const lastScanText = newestScanTs > 0 ? `last scan ${formatRelativeTime(new Date(newestScanTs).toISOString())}` : 'ready';
        dom.overviewSubtitle.textContent = `${ecoCount} ${ecoCount === 1 ? 'ecosystem' : 'ecosystems'} · ${lastScanText}`;
      }
    }

    // Stat cards (numbers + comparison meta only)
    if (dom.statTotal) dom.statTotal.textContent = String(total);
    if (dom.statTotalMeta) {
      dom.statTotalMeta.textContent = ecoCount > 0
        ? `${ecoCount} ${ecoCount === 1 ? 'ecosystem' : 'ecosystems'} active`
        : '0 ecosystems active';
    }

    if (dom.statFlagged) {
      dom.statFlagged.textContent = String(flaggedCount);
      dom.statFlagged.classList.toggle('is-danger', critCount > 0);
      dom.statFlagged.classList.toggle('is-warn', critCount === 0 && flaggedCount > 0);
    }
    if (dom.statFlaggedMeta) {
      dom.statFlaggedMeta.textContent = `${critCount} critical · ${highCount} high`;
    }

    if (dom.statDrift) {
      dom.statDrift.textContent = String(driftCount);
      dom.statDrift.classList.toggle('is-danger', tamperedCount > 0);
      dom.statDrift.classList.toggle('is-warn', tamperedCount === 0 && driftCount > 0);
    }
    if (dom.statDriftMeta) {
      if (driftCount === 0) {
        dom.statDriftMeta.textContent = 'All pinned baselines match';
      } else if (tamperedCount === 0) {
        dom.statDriftMeta.textContent = `${escalationCount} capability ${escalationCount === 1 ? 'escalation' : 'escalations'}`;
      } else {
        dom.statDriftMeta.textContent = `${escalationCount} escalated · ${tamperedCount} tampered`;
      }
    }

    const qCount = state.quarantine.length;
    if (dom.statQuarantine) dom.statQuarantine.textContent = String(qCount);
    if (dom.statQuarantineMeta) {
      dom.statQuarantineMeta.textContent = qCount > 0 ? 'Reversible snapshots kept' : 'Vault empty';
    }

    // Trust distribution bar (strictly 3 segments matching 3 legend items: A, B-C, D-F)
    if (dom.gradeBar && dom.gradeLegend) {
      if (total === 0) {
        dom.gradeBar.innerHTML = '';
        dom.gradeLegend.innerHTML = '<span class="grade-legend-item"><span class="grade-swatch grade-swatch-B"></span><span>No active artifacts</span><span class="grade-legend-count">0</span></span>';
      } else {
        const countA = gradeCounts.A;
        const countBC = gradeCounts.B + gradeCounts.C;
        const countDF = gradeCounts.D + gradeCounts.F;
        const segs = [];
        if (countA > 0) {
          const pctA = ((countA / total) * 100).toFixed(2) + '%';
          segs.push(`<div class="grade-seg grade-seg-A" data-grade="A" data-bar-width="${pctA}" title="Grade A: ${countA}"></div>`);
        }
        if (countBC > 0) {
          const pctBC = ((countBC / total) * 100).toFixed(2) + '%';
          segs.push(`<div class="grade-seg grade-seg-C grade-seg-BC" data-grade="C" data-bar-width="${pctBC}" title="Grades B–C: ${countBC}"></div>`);
        }
        if (countDF > 0) {
          const pctDF = ((countDF / total) * 100).toFixed(2) + '%';
          segs.push(`<div class="grade-seg grade-seg-F grade-seg-DF" data-grade="F" data-bar-width="${pctDF}" title="Grades D–F: ${countDF}"></div>`);
        }
        dom.gradeBar.innerHTML = segs.join('');
        dom.gradeLegend.innerHTML = [
          `<span class="grade-legend-item"><span class="grade-swatch grade-swatch-A"></span><span>Grade A</span><span class="grade-legend-count">${countA}</span></span>`,
          `<span class="grade-legend-item"><span class="grade-swatch grade-swatch-C"></span><span>Grades B–C</span><span class="grade-legend-count">${countBC}</span></span>`,
          `<span class="grade-legend-item"><span class="grade-swatch grade-swatch-F"></span><span>Grades D–F</span><span class="grade-legend-count">${countDF}</span></span>`,
        ].join('');
        applyBarWidths(dom.gradeBar);
      }
    }

    // Capability exposure ranked list (single-accent lead bar for #1, calm neutral for rest)
    if (dom.capabilityList) {
      const ranked = CAP_DEFS.map((def) => ({ ...def, count: capCounts[def.key] || 0 }))
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
      const maxCap = Math.max(1, total, ranked[0]?.count || 1);
      const anyObserved = ranked.some((r) => r.count > 0);
      if (!anyObserved) {
        dom.capabilityList.innerHTML = '<div class="mono-meta">No capabilities observed across installed artifacts</div>';
      } else {
        dom.capabilityList.innerHTML = ranked
          .map((item, idx) => {
            const pct = item.count > 0 ? Math.max(2, Math.round((item.count / maxCap) * 100)) : 0;
            const fillCls = idx === 0 && item.count > 0 ? 'cap-bar-fill is-lead' : 'cap-bar-fill';
            return [
              '<div class="cap-bar-row">',
              `<span class="cap-bar-label">${esc(item.label)}</span>`,
              `<div class="cap-bar-track"><div class="${fillCls}" data-bar-width="${pct}%"></div></div>`,
              `<span class="cap-bar-count">${item.count}</span>`,
              '</div>',
            ].join('');
          })
          .join('');
        applyBarWidths(dom.capabilityList);
      }
    }

    // Needs attention queue (top 4)
    const attentionAll = activeItems
      .filter((a) => isDriftedArtifact(a) || isFlaggedArtifact(a))
      .sort((a, b) => attentionPriority(b) - attentionPriority(a) || String(a.name).localeCompare(String(b.name)));

    if (dom.attentionCount) dom.attentionCount.textContent = String(attentionAll.length);
    if (dom.attentionQueue) {
      if (attentionAll.length === 0) {
        dom.attentionQueue.innerHTML = [
          '<div class="empty-state">',
          '<div class="empty-state-title">No urgent threats</div>',
          '<div class="empty-state-desc">All discovered extensions and skills are clear of critical findings and silent drift.</div>',
          '</div>',
        ].join('');
      } else {
        dom.attentionQueue.innerHTML = attentionAll
          .slice(0, 4)
          .map((a, idx) => {
            const g = safeGrade(a.grade);
            const reason = attentionReason(a);
            const severityCls = a.pin_state === 'tampered'
              ? ' is-tampered'
              : maxSeverityRank(a) >= 5 || g === 'F'
                ? ' is-critical'
                : a.pin_state === 'drifted'
                  ? ' is-drifted'
                  : ' is-high';
            const qKeycap = idx === 0 ? ' <kbd class="keycap">Q</kbd>' : '';
            const busy = state.busyActions.has(`quarantine:${a.id}`);
            return [
              `<div class="attention-item${severityCls}">`,
              '<div class="attention-top">',
              '<div class="attention-title-wrap">',
              `<span class="grade-badge grade-${g}">${g}</span>`,
              `<span class="attention-name">${esc(a.name)}</span>`,
              '</div>',
              `<span class="attention-eco">${esc(ecoLabel(a.ecosystem))}</span>`,
              '</div>',
              `<div class="attention-reason">${esc(reason)}</div>`,
              '<div class="attention-actions">',
              `<button type="button" class="btn btn-secondary btn-sm" data-action="inspect" data-id="${esc(a.id)}">Inspect</button>`,
              `<button type="button" class="btn btn-danger btn-sm" data-action="quarantine" data-id="${esc(a.id)}"${busy ? ' disabled' : ''}>${busy ? 'Isolating' : 'Quarantine'}${busy ? '' : qKeycap}</button>`,
              '</div>',
              '</div>',
            ].join('');
          })
          .join('');
      }
    }

    // Recent activity table (last 10 audit events, newest first)
    if (dom.recentActivityBody) {
      const recent = state.audit.slice(-10).reverse();
      if (recent.length === 0) {
        dom.recentActivityBody.innerHTML = '<tr><td colspan="5"><div class="empty-state"><div class="empty-state-desc">No recent events recorded</div></div></td></tr>';
      } else {
        dom.recentActivityBody.innerHTML = recent
          .map((ev) => {
            const meta = eventMeta(ev);
            const eco = parseEcoFromArtifactId(ev.artifact_id);
            const artName = ev.artifact_id ? parseNameFromArtifactId(ev.artifact_id) : '—';
            const clickable = Boolean(ev.artifact_id && state.artifactById.has(ev.artifact_id));
            const detail = formatEventDetail(ev);
            return [
              `<tr${clickable ? ` class="is-clickable" data-artifact-id="${esc(ev.artifact_id)}" data-action="inspect" data-id="${esc(ev.artifact_id)}" tabindex="0"` : ''}>`,
              `<td class="time-cell" title="${esc(formatExactTime(ev.time))}">${esc(formatRelativeTime(ev.time))}</td>`,
              `<td><span class="tag${meta.tag ? ' ' + meta.tag : ''}"><span class="status-dot ${meta.dot}"></span><span>${esc(meta.label)}</span></span></td>`,
              `<td class="eco-label">${eco ? esc(ecoLabel(eco)) : '—'}</td>`,
              `<td class="text-primary">${esc(artName)}</td>`,
              `<td class="detail-cell mono-meta" title="${esc(detail)}">${esc(detail)}</td>`,
              '</tr>',
            ].join('');
          })
          .join('');
      }
    }
  }

  /* =========================================================================
   * View 2: Plugins & Skills Table
   * ========================================================================= */

  function getFilteredArtifacts() {
    const q = state.search.trim().toLowerCase();
    const list = state.artifacts.filter((a) => {
      if (state.ecoFilter && a.ecosystem !== state.ecoFilter) return false;
      switch (state.artifactFilter) {
        case 'flagged':
          if (!isFlaggedArtifact(a)) return false;
          break;
        case 'drifted':
          if (!isDriftedArtifact(a)) return false;
          break;
        case 'unpinned':
          if (a.pin_state !== 'unpinned') return false;
          break;
        case 'verified':
          if (a.pin_state !== 'verified') return false;
          break;
        default:
          break;
      }
      if (q) {
        const hay = [
          a.id,
          a.name,
          a.publisher,
          a.ecosystem,
          ecoLabel(a.ecosystem),
          a.kind,
          a.install_path,
          ...arr(a.capabilities?.domains),
          ...arr(a.findings).map((f) => `${f.rule_id} ${f.title}`),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      if (state.artifactSort === 'name') {
        return String(a.name || '').localeCompare(String(b.name || ''));
      }
      if (state.artifactSort === 'updated') {
        return (Date.parse(b.scanned_at || '') || 0) - (Date.parse(a.scanned_at || '') || 0);
      }
      const scoreDiff = (Number(b.score) || 0) - (Number(a.score) || 0);
      if (scoreDiff !== 0) return scoreDiff;
      const driftDiff = (isDriftedArtifact(b) ? 1 : 0) - (isDriftedArtifact(a) ? 1 : 0);
      if (driftDiff !== 0) return driftDiff;
      return String(a.name || '').localeCompare(String(b.name || ''));
    });

    return list;
  }

  function renderArtifacts() {
    const total = state.artifacts.length;
    const filtered = getFilteredArtifacts();

    if (dom.artifactsSubtitle) {
      const base = `${filtered.length} of ${total} ${total === 1 ? 'artifact' : 'artifacts'}`;
      dom.artifactsSubtitle.textContent = state.search.trim()
        ? `${base} matching "${state.search.trim()}"`
        : base;
    }

    if (dom.ecoFilterChip) {
      if (state.ecoFilter) {
        dom.ecoFilterChip.hidden = false;
        dom.ecoFilterChip.innerHTML = `<span>Ecosystem: ${esc(ecoLabel(state.ecoFilter))}</span>${ICONS.x}`;
      } else {
        dom.ecoFilterChip.hidden = true;
        dom.ecoFilterChip.innerHTML = '';
      }
    }

    if (dom.artifactFilterTabs) {
      dom.artifactFilterTabs.querySelectorAll('.tab-btn[data-filter]').forEach((btn) => {
        const active = btn.dataset.filter === state.artifactFilter;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
    }

    if (dom.artifactSort && dom.artifactSort.value !== state.artifactSort) {
      dom.artifactSort.value = state.artifactSort;
    }

    if (!dom.artifactsBody || !dom.artifactsEmpty) return;

    if (filtered.length === 0) {
      dom.artifactsBody.innerHTML = '';
      dom.artifactsEmpty.hidden = false;
      const hasFilters = Boolean(state.ecoFilter || state.artifactFilter !== 'all' || state.search.trim());
      dom.artifactsEmpty.innerHTML = hasFilters
        ? [
            '<div class="empty-state-title">No matching artifacts</div>',
            '<div class="empty-state-desc">Adjust the active filter or search query to inspect other discovered plugins and skills.</div>',
            '<button type="button" class="btn btn-secondary btn-sm" data-action="clear-filters">Clear filters</button>',
          ].join('')
        : [
            '<div class="empty-state-title">No artifacts discovered</div>',
            '<div class="empty-state-desc">Run a full scan, inspect a local repository, or load the red-team demo fixtures.</div>',
            '<div class="row-actions"><button type="button" class="btn btn-primary btn-sm" data-action="scan-all">Scan all</button><button type="button" class="btn btn-secondary btn-sm" data-action="run-demo">Run red-team demo</button></div>',
          ].join('');
      return;
    }

    dom.artifactsEmpty.hidden = true;
    const selectedId = state.drawerOpen && state.drawerArtifact ? state.drawerArtifact.id : '';

    dom.artifactsBody.innerHTML = filtered
      .map((a) => {
        const g = safeGrade(a.grade);
        const isSelected = selectedId === a.id;
        const findingCount = arr(a.findings).length;
        const pathParts = [];
        if (a.version) pathParts.push(`v${a.version}`);
        if (a.publisher) pathParts.push(a.publisher);
        else if (a.install_path) pathParts.push(shortPath(a.install_path, 48));
        const subPath = pathParts.join(' · ') || a.id;
        const subFindings = findingCount > 0 ? `${findingCount} ${findingCount === 1 ? 'finding' : 'findings'}` : '';
        const pinLabel = PIN_LABELS[a.pin_state] || a.pin_state || 'Unpinned';

        return [
          `<tr class="is-clickable${isSelected ? ' is-selected' : ''}" data-artifact-id="${esc(a.id)}" data-action="inspect" data-id="${esc(a.id)}" tabindex="0">`,
          `<td class="col-grade"><span class="grade-badge grade-${g}" title="Risk score ${Number(a.score) || 0} / 100">${g}</span></td>`,
          '<td>',
          '<div class="artifact-cell">',
          `<span class="artifact-name">${esc(a.name)}</span>`,
          `<div class="artifact-sub" title="${esc(a.install_path || a.id)}"><span class="artifact-sub-path">${esc(subPath)}</span>${subFindings ? `<span class="artifact-sub-findings">${esc(subFindings)}</span>` : ''}</div>`,
          '</div>',
          '</td>',
          `<td><div class="eco-label">${esc(ecoLabel(a.ecosystem))}</div><div class="mono-meta">${esc(kindLabel(a.kind))}</div></td>`,
          `<td class="col-caps">${renderCapStrip(a.capabilities)}</td>`,
          '<td class="col-pin">',
          '<div class="pin-cell">',
          `<span class="hash-seal">${esc(shortHash(a.root_hash))}</span>`,
          `<span class="pin-state ${pinStateClass(a.pin_state)}"><span class="status-dot"></span><span>${esc(pinLabel)}</span></span>`,
          '</div>',
          '</td>',
          `<td class="col-right"><div class="row-actions"><button type="button" class="btn btn-ghost btn-sm" data-action="inspect" data-id="${esc(a.id)}">Inspect</button></div></td>`,
          '</tr>',
        ].join('');
      })
      .join('');
  }

  /* =========================================================================
   * View 3: Update Drift
   * ========================================================================= */

  function renderUnifiedDiff(diffText) {
    const lines = String(diffText || '').split('\n');
    if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
    return lines
      .map((line) => {
        let cls = 'diff-line';
        if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('\\ ')) {
          cls += ' is-meta';
        } else if (line.startsWith('@@')) {
          cls += ' is-hunk';
        } else if (line.startsWith('+')) {
          cls += ' is-add';
        } else if (line.startsWith('-')) {
          cls += ' is-del';
        }
        return `<div class="${cls}">${esc(line)}</div>`;
      })
      .join('');
  }

  function getDriftedArtifacts() {
    const q = state.search.trim().toLowerCase();
    return state.artifacts
      .filter((a) => isDriftedArtifact(a))
      .filter((a) => {
        if (!q) return true;
        const hay = [
          a.id,
          a.name,
          a.ecosystem,
          ecoLabel(a.ecosystem),
          ...arr(a.drift?.added_caps),
          ...arr(a.drift?.added_domains),
          ...arr(a.drift?.added_files),
          ...arr(a.drift?.modified_files).map((f) => f.path),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => attentionPriority(b) - attentionPriority(a));
  }

  function renderDrift() {
    const drifted = getDriftedArtifacts();
    const tamperedCount = drifted.filter((a) => a.pin_state === 'tampered' || (a.drift && !a.drift.version_changed)).length;

    if (dom.driftSubtitle) {
      dom.driftSubtitle.textContent = drifted.length === 0
        ? 'All pinned snapshots match files on disk'
        : `${drifted.length} ${drifted.length === 1 ? 'artifact' : 'artifacts'} diverged from pinned baseline · ${tamperedCount} tampered in-place`;
    }

    if (!dom.driftList) return;
    if (drifted.length === 0) {
      const hasDemo = state.artifacts.some((a) => a.ecosystem === 'demo');
      dom.driftList.innerHTML = [
        '<div class="card empty-state">',
        '<div class="empty-state-title">No silent updates or tampering detected</div>',
        '<div class="empty-state-desc">When a pinned plugin or skill changes on disk, PluginGuard highlights new capabilities, external endpoints, and unified file diffs here.</div>',
        !hasDemo
          ? '<button type="button" class="btn btn-secondary btn-sm" data-action="run-demo">Run red-team demo</button>'
          : '',
        '</div>',
      ].join('');
      return;
    }

    dom.driftList.innerHTML = drifted
      .map((a, idx) => {
        const d = a.drift || {};
        const g = safeGrade(a.grade);
        const tampered = a.pin_state === 'tampered' || d.version_changed === false;
        const pinnedVer = d.pinned_version ? `v${d.pinned_version}` : 'unversioned';
        const obsVer = d.observed_version ? `v${d.observed_version}` : 'unversioned';
        const addedCaps = arr(d.added_caps);
        const addedDomains = arr(d.added_domains);
        const addedFiles = arr(d.added_files);
        const removedFiles = arr(d.removed_files);
        const modFiles = arr(d.modified_files);

        const chips = [
          ...addedCaps.map((cap) => `<span class="delta-chip${HIGH_RISK_CAPS.has(cap) ? ' is-danger' : ''}">+ ${esc(cap.toUpperCase())}</span>`),
          ...addedDomains.map((domName) => `<span class="delta-chip is-danger">+ ${esc(domName)}</span>`),
          ...addedFiles.map((f) => `<span class="delta-chip is-file">+ ${esc(f)}</span>`),
          ...removedFiles.map((f) => `<span class="delta-chip is-file">- ${esc(f)}</span>`),
        ];

        let diffsHtml = '';
        if (modFiles.length > 0) {
          diffsHtml = modFiles
            .map((mf) => {
              const body = mf.unified_diff
                ? `<div class="diff-block" role="region" aria-label="Diff for ${esc(mf.path)}">${renderUnifiedDiff(mf.unified_diff)}</div>`
                : '<div class="mono-meta">Unified diff unavailable (binary file or uncached baseline)</div>';
              return [
                '<div class="diff-entry">',
                `<div class="diff-file-name">${esc(mf.path)}${mf.truncated ? ' (truncated)' : ''}</div>`,
                body,
                '</div>',
              ].join('');
            })
            .join('');
        } else if (addedFiles.length > 0 || removedFiles.length > 0) {
          diffsHtml = '<div class="mono-meta">Added or removed files detected without modified tracked text files. Open the inspector to examine new code evidence.</div>';
        }

        const busyApprove = state.busyActions.has(`approve:${a.id}`);
        const busyQuarantine = state.busyActions.has(`quarantine:${a.id}`);
        const busyRollback = state.busyActions.has(`rollback:${a.id}`);
        const keycapA = idx === 0 ? ' <kbd class="keycap">A</kbd>' : '';
        const keycapQ = idx === 0 ? ' <kbd class="keycap">Q</kbd>' : '';

        return [
          `<article class="drift-card${tampered ? ' is-tampered' : ''}" data-drift-id="${esc(a.id)}">`,
          '<div class="drift-header">',
          '<div class="drift-identity">',
          `<span class="grade-badge grade-${g}">${g}</span>`,
          '<div class="drift-title-col">',
          `<h3 class="drift-name">${esc(a.name)}</h3>`,
          '<div class="drift-versions">',
          `<span>Pinned ${esc(pinnedVer)} (${esc(shortHash(d.pinned_hash))})</span>`,
          '<span>→</span>',
          `<span>Observed ${esc(obsVer)} (${esc(shortHash(d.observed_hash || a.root_hash))})</span>`,
          tampered
            ? '<span class="tag is-danger">Tampered in-place</span>'
            : '<span class="tag is-warn">Version changed</span>',
          '</div>',
          '</div>',
          '</div>',
          renderCapStrip(a.capabilities),
          '</div>',

          chips.length > 0 ? `<div class="drift-deltas">${chips.join('')}</div>` : '',
          diffsHtml ? `<div class="drift-diffs">${diffsHtml}</div>` : '',

          '<div class="drift-actions">',
          `<button type="button" class="btn btn-secondary btn-sm" data-action="approve" data-id="${esc(a.id)}"${busyApprove ? ' disabled' : ''}>${busyApprove ? 'Approving' : 'Approve update'}${busyApprove ? '' : keycapA}</button>`,
          a.has_snapshot
            ? `<button type="button" class="btn btn-secondary btn-sm" data-action="rollback" data-id="${esc(a.id)}"${busyRollback ? ' disabled' : ''}>${ICONS.rotateCcw}<span>${busyRollback ? 'Rolling back' : `Rollback to ${esc(pinnedVer)}`}</span></button>`
            : '',
          `<button type="button" class="btn btn-danger btn-sm" data-action="quarantine" data-id="${esc(a.id)}"${busyQuarantine ? ' disabled' : ''}>${busyQuarantine ? 'Isolating' : 'Quarantine'}${busyQuarantine ? '' : keycapQ}</button>`,
          `<button type="button" class="btn btn-ghost btn-sm" data-action="inspect" data-id="${esc(a.id)}">Inspect</button>`,
          '</div>',
          '</article>',
        ].join('');
      })
      .join('');
  }

  /* =========================================================================
   * View 4: Quarantine Vault
   * ========================================================================= */

  function renderQuarantine() {
    const q = state.search.trim().toLowerCase();
    const list = state.quarantine
      .slice()
      .sort((a, b) => (Date.parse(b.quarantined_at || '') || 0) - (Date.parse(a.quarantined_at || '') || 0))
      .filter((m) => {
        if (!q) return true;
        const hay = [m.quarantine_id, m.artifact_id, m.ecosystem, m.original_path, m.reason, ...arr(m.findings_summary)]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      });

    if (dom.quarantineSubtitle) {
      dom.quarantineSubtitle.textContent = state.quarantine.length === 0
        ? 'Reversible isolation with full backups · vault empty'
        : `${state.quarantine.length} ${state.quarantine.length === 1 ? 'item' : 'items'} isolated · atomic restore available`;
    }

    if (!dom.quarantineList) return;
    if (list.length === 0) {
      dom.quarantineList.innerHTML = [
        '<div class="card empty-state">',
        `<div class="empty-state-title">${state.quarantine.length === 0 ? 'Quarantine vault is empty' : 'No matching quarantined items'}</div>`,
        '<div class="empty-state-desc">Isolated extensions, skills, and neutralized hooks appear here for one-click atomic restore or permanent deletion.</div>',
        '</div>',
      ].join('');
      return;
    }

    dom.quarantineList.innerHTML = list
      .map((m) => {
        const qid = m.quarantine_id;
        const rules = arr(m.findings_summary);
        const confirming = state.pendingDeleteQid === qid;
        const busyRestore = state.busyActions.has(`restore:${qid}`);
        const busyDelete = state.busyActions.has(`delete:${qid}`);

        const deleteControl = confirming
          ? [
              '<div class="inline-confirm">',
              '<span class="inline-confirm-label">Permanent delete</span>',
              `<button type="button" class="btn btn-danger btn-sm" data-action="confirm-delete-quarantine" data-qid="${esc(qid)}"${busyDelete ? ' disabled' : ''}>${busyDelete ? 'Deleting' : 'Confirm delete'}</button>`,
              `<button type="button" class="btn btn-ghost btn-sm" data-action="cancel-delete-quarantine" data-qid="${esc(qid)}">Cancel</button>`,
              '</div>',
            ].join('')
          : `<button type="button" class="btn btn-ghost btn-sm" data-action="ask-delete-quarantine" data-qid="${esc(qid)}">${ICONS.trash}<span>Delete permanently</span></button>`;

        return [
          '<article class="quarantine-card">',
          '<div class="quarantine-info">',
          '<div class="quarantine-top">',
          `<h3 class="quarantine-title">${esc(parseNameFromArtifactId(m.artifact_id))}</h3>`,
          `<span class="tag">${esc(ecoLabel(m.ecosystem))}</span>`,
          `<span class="tag">${esc(kindLabel(m.kind))}</span>`,
          '</div>',
          `<div class="quarantine-path" title="${esc(m.original_path)}">${formatBreakablePath(m.original_path)}</div>`,
          `<div class="quarantine-reason">Reason: ${esc(m.reason || 'manual')}</div>`,
          '<div class="quarantine-meta">',
          `<span title="${esc(formatExactTime(m.quarantined_at))}">${esc(formatRelativeTime(m.quarantined_at))}</span>`,
          `<span>hash ${esc(shortHash(m.root_hash))}</span>`,
          `<span>${esc(m.artifact_id)}</span>`,
          ...rules.map((r) => `<span class="tag tag-mono">${esc(r)}</span>`),
          '</div>',
          '</div>',
          '<div class="quarantine-actions">',
          `<button type="button" class="btn btn-secondary btn-sm" data-action="restore-quarantine" data-qid="${esc(qid)}"${busyRestore ? ' disabled' : ''}>${ICONS.rotateCcw}<span>${busyRestore ? 'Restoring' : 'Restore'}</span></button>`,
          deleteControl,
          '</div>',
          '</article>',
        ].join('');
      })
      .join('');
  }

  /* =========================================================================
   * View 5: Audit Log
   * ========================================================================= */

  function renderAudit() {
    const q = state.search.trim().toLowerCase();
    const typeFilter = state.auditTypeFilter;

    // Newest first
    const rows = state.audit
      .slice()
      .reverse()
      .filter((ev) => {
        if (typeFilter && ev.type !== typeFilter) return false;
        if (q) {
          const hay = [ev.type, ev.action, ev.artifact_id, ev.state, ev.grade, ev.quarantine_id, ...arr(ev.rules)]
            .filter(Boolean)
            .join(' ')
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

    if (dom.auditSubtitle) {
      dom.auditSubtitle.textContent = `${rows.length} ${rows.length === 1 ? 'event' : 'events'} shown · append-only local JSONL`;
    }

    if (!dom.auditBody) return;
    if (rows.length === 0) {
      dom.auditBody.innerHTML = '<tr><td colspan="5"><div class="empty-state"><div class="empty-state-desc">No audit events match the active filter</div></div></td></tr>';
      return;
    }

    dom.auditBody.innerHTML = rows
      .map((ev) => {
        const meta = eventMeta(ev);
        const clickable = Boolean(ev.artifact_id && state.artifactById.has(ev.artifact_id));
        const stateParts = [];
        if (ev.grade) stateParts.push(`<span class="grade-badge grade-${safeGrade(ev.grade)}">${esc(safeGrade(ev.grade))}</span>`);
        if (ev.state) stateParts.push(`<span class="pin-state ${pinStateClass(ev.state)}"><span class="status-dot"></span><span>${esc(PIN_LABELS[ev.state] || ev.state)}</span></span>`);
        const stateCell = stateParts.length > 0 ? `<div class="pin-cell">${stateParts.join('')}</div>` : '<span class="text-muted">—</span>';
        const detail = formatEventDetail(ev);

        return [
          `<tr${clickable ? ` class="is-clickable" data-artifact-id="${esc(ev.artifact_id)}" data-action="inspect" data-id="${esc(ev.artifact_id)}" tabindex="0"` : ''}>`,
          `<td class="time-cell" title="${esc(formatExactTime(ev.time))}">${esc(formatRelativeTime(ev.time))}</td>`,
          `<td><span class="tag${meta.tag ? ' ' + meta.tag : ''}"><span class="status-dot ${meta.dot}"></span><span>${esc(meta.label)}</span></span></td>`,
          `<td class="mono-meta">${ev.artifact_id ? esc(ev.artifact_id) : '—'}</td>`,
          `<td>${stateCell}</td>`,
          `<td class="detail-cell mono-meta" title="${esc(detail)}">${esc(detail)}</td>`,
          '</tr>',
        ].join('');
      })
      .join('');
  }

  /* =========================================================================
   * Sidebar, Ecosystems & Topbar
   * ========================================================================= */

  function renderChrome() {
    if (dom.appShell) {
      dom.appShell.dataset.sidebarCollapsed = state.sidebarCollapsed ? 'true' : 'false';
    }

    dom.navItems.forEach((item) => {
      const active = item.dataset.view === state.view && !(state.view === 'artifacts' && state.ecoFilter);
      item.classList.toggle('is-active', active);
      item.setAttribute('aria-current', active ? 'page' : 'false');
    });

    const driftItems = state.artifacts.filter((a) => isDriftedArtifact(a));
    const hasTampered = driftItems.some((a) => a.pin_state === 'tampered');
    if (dom.navCountArtifacts) dom.navCountArtifacts.textContent = String(state.artifacts.length);
    if (dom.navCountDrift) {
      dom.navCountDrift.textContent = String(driftItems.length);
      dom.navCountDrift.classList.toggle('is-danger', hasTampered);
      dom.navCountDrift.classList.toggle('is-warn', !hasTampered && driftItems.length > 0);
    }
    if (dom.navCountQuarantine) {
      dom.navCountQuarantine.textContent = String(state.quarantine.length);
      dom.navCountQuarantine.classList.toggle('is-warn', state.quarantine.length > 0);
    }

    // Discovered ecosystems in sidebar
    if (dom.ecosystemNav) {
      const map = new Map();
      for (const a of state.artifacts) {
        const eco = a.ecosystem || 'workspace';
        if (!map.has(eco)) map.set(eco, { eco, count: 0, danger: false, warn: false });
        const entry = map.get(eco);
        entry.count += 1;
        if (a.pin_state === 'tampered' || a.grade === 'F' || maxSeverityRank(a) >= 5) {
          entry.danger = true;
        } else if (isDriftedArtifact(a) || a.grade === 'D' || a.grade === 'C' || maxSeverityRank(a) >= 4) {
          entry.warn = true;
        }
      }
      const list = Array.from(map.values()).sort((a, b) => b.count - a.count || ecoLabel(a.eco).localeCompare(ecoLabel(b.eco)));
      if (list.length === 0) {
        dom.ecosystemNav.innerHTML = '<div class="mono-meta">No ecosystems discovered</div>';
      } else {
        dom.ecosystemNav.innerHTML = list
          .map((e) => {
            const dotCls = e.danger ? 'is-danger' : e.warn ? 'is-warn' : 'is-ok';
            const active = state.view === 'artifacts' && state.ecoFilter === e.eco;
            return [
              `<button type="button" class="nav-item eco-item${active ? ' is-active' : ''}" data-action="filter-eco" data-eco="${esc(e.eco)}" title="${esc(ecoLabel(e.eco))}">`,
              `<span class="nav-icon" aria-hidden="true"><span class="status-dot ${dotCls}"></span></span>`,
              `<span class="nav-label">${esc(ecoLabel(e.eco))}</span>`,
              `<span class="nav-count">${e.count}</span>`,
              '</button>',
            ].join('');
          })
          .join('');
      }
    }

    const watching = Boolean(state.health.watching);
    const interval = Number(state.health.interval_sec) || 5;
    if (dom.hubAddr) {
      dom.hubAddr.textContent = `127.0.0.1:${state.health.port || 4041}`;
    }
    if (dom.watcherDot) {
      dom.watcherDot.className = `status-dot ${watching ? 'is-ok' : 'is-paused'}`;
    }
    if (dom.watcherBadge) {
      dom.watcherBadge.textContent = state.scanning
        ? 'Scanning'
        : watching
          ? `Watching · ${interval}s`
          : 'Watcher paused';
    }
    if (dom.btnWatcherToggle) {
      dom.btnWatcherToggle.innerHTML = watching ? ICONS.pause : ICONS.play;
      dom.btnWatcherToggle.title = watching ? 'Pause background watcher' : 'Resume background watcher';
      dom.btnWatcherToggle.setAttribute('aria-label', dom.btnWatcherToggle.title);
      dom.btnWatcherToggle.classList.toggle('is-active', !watching);
    }
    if (dom.btnNotifyToggle) {
      dom.btnNotifyToggle.innerHTML = state.notifyEnabled ? ICONS.bell : ICONS.bellOff;
      dom.btnNotifyToggle.title = state.notifyEnabled ? 'Mute browser notifications' : 'Enable browser notifications';
      dom.btnNotifyToggle.setAttribute('aria-label', dom.btnNotifyToggle.title);
      dom.btnNotifyToggle.classList.toggle('is-active', state.notifyEnabled);
      dom.btnNotifyToggle.classList.toggle('is-muted', !state.notifyEnabled);
    }

    if (dom.topbarTitle) {
      dom.topbarTitle.textContent = VIEW_TITLES[state.view] || 'Overview';
    }
    if (dom.btnDemoQuick) {
      const hasDemo = state.artifacts.some((a) => a.ecosystem === 'demo');
      dom.btnDemoQuick.textContent = hasDemo ? 'Clean demo' : 'Run red-team demo';
      dom.btnDemoQuick.dataset.demoActive = hasDemo ? 'true' : 'false';
    }
    if (dom.btnScanAll) {
      dom.btnScanAll.disabled = state.scanning;
      dom.btnScanAll.textContent = state.scanning ? 'Scanning' : 'Scan all';
    }

    renderSsePill();
  }

  function renderSsePill() {
    if (!dom.sseStatus) return;
    const dot = dom.sseStatus.querySelector('.status-dot');
    const label = dom.sseStatus.querySelector('.sse-label');
    const live = state.sseState === 'live';
    dom.sseStatus.classList.toggle('is-reconnecting', !live);
    if (dot) dot.className = `status-dot ${live ? 'is-ok' : 'is-warn'}`;
    if (label) label.textContent = live ? 'Live' : 'Reconnecting';
  }

  /* =========================================================================
   * View Switching & Master Render
   * ========================================================================= */

  function setView(viewName) {
    if (!dom.views[viewName]) return;
    state.view = viewName;
    for (const [key, panel] of Object.entries(dom.views)) {
      if (panel) panel.hidden = key !== viewName;
    }
    renderAll();
  }

  function renderAll() {
    renderChrome();
    if (state.view === 'overview') renderOverview();
    if (state.view === 'artifacts') renderArtifacts();
    if (state.view === 'drift') renderDrift();
    if (state.view === 'quarantine') renderQuarantine();
    if (state.view === 'audit') renderAudit();
    if (state.drawerOpen && state.drawerArtifact && !isEphemeralArtifact(state.drawerArtifact)) {
      const latest = state.artifactById.get(state.drawerArtifact.id);
      if (latest) {
        state.drawerArtifact = latest;
        renderDrawerContent(latest);
      }
    }
  }

  /* =========================================================================
   * Forensic Code & Unicode X-Ray Drawer
   * ========================================================================= */

  async function openDrawerById(id) {
    const cached = state.artifactById.get(id);
    const reqId = ++state.drawerRequestId;
    if (cached) {
      openDrawerWithArtifact(cached);
    }
    try {
      const fresh = await apiFetch(`/api/artifacts/${encodeURIComponent(id)}`);
      if (reqId !== state.drawerRequestId) return;
      state.artifactById.set(fresh.id, fresh);
      openDrawerWithArtifact(fresh);
    } catch (err) {
      if (!cached) {
        showToast(`Could not load artifact: ${err.message}`, 'danger');
      }
    }
  }

  function openDrawerWithArtifact(artifact) {
    if (!artifact || !dom.inspectorDrawer || !dom.drawerBackdrop) return;
    const switched = !state.drawerOpen || state.drawerArtifact?.id !== artifact.id;
    if (!state.drawerOpen) {
      state.lastFocusedBeforeOverlay = document.activeElement;
    }
    state.drawerOpen = true;
    state.drawerArtifact = artifact;
    renderDrawerContent(artifact);
    if (switched && dom.drawerBody) {
      dom.drawerBody.scrollTop = 0;
    }

    dom.drawerBackdrop.hidden = false;
    dom.inspectorDrawer.hidden = false;

    if (state.view === 'artifacts') renderArtifacts();
    dom.btnCloseDrawer?.focus({ preventScroll: true });
  }

  function closeDrawer() {
    if (!state.drawerOpen || !dom.inspectorDrawer || !dom.drawerBackdrop) return;
    state.drawerOpen = false;
    dom.drawerBackdrop.hidden = true;
    dom.inspectorDrawer.hidden = true;
    if (state.view === 'artifacts') renderArtifacts();
    if (state.lastFocusedBeforeOverlay && typeof state.lastFocusedBeforeOverlay.focus === 'function') {
      state.lastFocusedBeforeOverlay.focus({ preventScroll: true });
      state.lastFocusedBeforeOverlay = null;
    }
  }

  function renderDrawerContent(a) {
    clearCopyScope('drawer');
    const g = safeGrade(a.grade);
    const ephemeral = isEphemeralArtifact(a);
    const quarantined = a.pin_state === 'quarantined';
    const canRollback = Boolean(a.has_snapshot && (a.pin_state === 'drifted' || a.pin_state === 'tampered'));

    if (dom.drawerGrade) {
      dom.drawerGrade.className = `grade-badge grade-${g}`;
      dom.drawerGrade.textContent = g;
    }
    if (dom.drawerTitle) {
      dom.drawerTitle.textContent = a.name || a.id;
    }
    if (dom.drawerMeta) {
      const sep = '<span class="drawer-meta-sep">·</span>';
      const parts = [
        `<span>${esc(ecoLabel(a.ecosystem))}</span>`,
        `<span>${esc(kindLabel(a.kind))}</span>`,
      ];
      if (a.version) parts.push(`<span class="mono">v${esc(a.version)}</span>`);
      if (a.publisher) parts.push(`<span>${esc(a.publisher)}</span>`);
      parts.push(`<span class="drawer-score">${Number(a.score) || 0} / 100</span>`);
      dom.drawerMeta.innerHTML = parts.join(sep);
    }
    if (dom.drawerCapStrip) {
      const hashKey = registerCopyText('drawer', a.root_hash || '');
      const pinLabel = ephemeral ? 'In-memory archive' : PIN_LABELS[a.pin_state] || a.pin_state;
      const hashBtn = a.root_hash
        ? `<button type="button" class="hash-seal" data-action="copy-stored" data-copy-key="${esc(hashKey)}" data-copy-label="Copied full SHA-256 hash" title="Copy full SHA-256 hash: ${esc(a.root_hash)}"><span>${esc(shortHash(a.root_hash))}</span>${ICONS.copy}</button>`
        : '';
      dom.drawerCapStrip.innerHTML = [
        renderCapStrip(a.capabilities),
        `<div class="pin-cell">${hashBtn}<span class="pin-state ${pinStateClass(a.pin_state)}"><span class="status-dot"></span><span>${esc(pinLabel)}</span></span></div>`,
      ].join('');
    }

    if (dom.drawerActions) {
      const busyQ = state.busyActions.has(`quarantine:${a.id}`);
      const busyA = state.busyActions.has(`approve:${a.id}`);
      const busyR = state.busyActions.has(`rollback:${a.id}`);
      const qDisabled = ephemeral || quarantined || busyQ;
      const aDisabled = ephemeral || quarantined || busyA;
      const qTitle = ephemeral
        ? 'Uploaded archive was scanned in memory and is not installed on disk'
        : quarantined
          ? 'Artifact is already quarantined'
          : 'Move artifact into reversible quarantine vault';
      const aTitle = ephemeral
        ? 'Uploaded archive cannot be pinned until installed'
        : quarantined
          ? 'Restore artifact before approving'
          : 'Save SHA-256 baseline and clean snapshot';

      const rollbackVer = a.drift?.pinned_version ? ` to v${a.drift.pinned_version}` : '';
      dom.drawerActions.innerHTML = [
        `<button type="button" class="btn btn-danger btn-sm" data-action="quarantine" data-id="${esc(a.id)}" title="${esc(qTitle)}"${qDisabled ? ' disabled' : ''}>${busyQ ? 'Isolating' : 'Quarantine'} <kbd class="keycap">Q</kbd></button>`,
        `<button type="button" class="btn btn-secondary btn-sm" data-action="approve" data-id="${esc(a.id)}" title="${esc(aTitle)}"${aDisabled ? ' disabled' : ''}>${busyA ? 'Pinning' : 'Approve & pin'} <kbd class="keycap">A</kbd></button>`,
        canRollback
          ? `<button type="button" class="btn btn-secondary btn-sm" data-action="rollback" data-id="${esc(a.id)}"${busyR ? ' disabled' : ''}>${ICONS.rotateCcw}<span>${busyR ? 'Rolling back' : `Rollback${esc(rollbackVer)}`}</span></button>`
          : '',
      ].join('');
    }

    if (dom.drawerBody) {
      const sections = [];
      const fileSummary = `${Number(a.file_count) || 0} ${a.file_count === 1 ? 'file' : 'files'} · ${formatBytes(a.total_bytes)}`;

      sections.push([
        '<div class="drawer-section">',
        `<div class="section-label"><span>Location</span><span class="mono-meta">${esc(fileSummary)}</span></div>`,
        `<div class="drawer-path">${a.install_path ? formatBreakablePath(a.install_path) : 'In-memory archive (not written to disk)'}</div>`,
        '</div>',
      ].join(''));

      if (a.drift) {
        const d = a.drift;
        const tampered = a.pin_state === 'tampered' || d.version_changed === false;
        const chips = [
          ...arr(d.added_caps).map((c) => `<span class="delta-chip${HIGH_RISK_CAPS.has(c) ? ' is-danger' : ''}">+ ${esc(c.toUpperCase())}</span>`),
          ...arr(d.added_domains).map((domName) => `<span class="delta-chip is-danger">+ ${esc(domName)}</span>`),
        ].join('');
        sections.push([
          '<div class="drawer-section">',
          `<div class="section-label"><span class="tag ${tampered ? 'is-danger' : 'is-warn'}">${tampered ? 'Tampered in-place' : 'Update drift detected'}</span><button type="button" class="btn btn-ghost btn-sm" data-action="goto-drift">View unified diff</button></div>`,
          `<div class="mono-meta">Pinned ${esc(d.pinned_version ? 'v' + d.pinned_version : shortHash(d.pinned_hash))} → Observed ${esc(d.observed_version ? 'v' + d.observed_version : shortHash(d.observed_hash))}</div>`,
          chips ? `<div class="domain-list">${chips}</div>` : '',
          '</div>',
        ].join(''));
      }

      sections.push([
        '<div class="drawer-section">',
        '<div class="section-label"><span>Capability matrix</span></div>',
        renderCapMatrixMarkup(a.capabilities),
        '</div>',
      ].join(''));

      const findings = arr(a.findings);
      sections.push([
        '<div class="drawer-section">',
        `<div class="section-label"><span>Forensic findings</span><span class="mono-meta">${findings.length}</span></div>`,
        `<div class="finding-list">${renderFindingsMarkup(findings, 'drawer')}</div>`,
        '</div>',
      ].join(''));

      dom.drawerBody.innerHTML = sections.join('');
    }
  }

  /* =========================================================================
   * Scanner Modal (Upload .vsix/.zip, Scan Local Path, Demo)
   * ========================================================================= */

  function openModal() {
    if (!dom.scannerModalBackdrop || !dom.scannerModal) return;
    if (!state.modalOpen) {
      state.lastFocusedBeforeOverlay = document.activeElement;
    }
    state.modalOpen = true;
    dom.scannerModalBackdrop.hidden = false;
    dom.pathScanInput?.focus({ preventScroll: true });
  }

  function closeModal() {
    if (!state.modalOpen || !dom.scannerModalBackdrop) return;
    state.modalOpen = false;
    dom.scannerModalBackdrop.hidden = true;
    if (state.lastFocusedBeforeOverlay && typeof state.lastFocusedBeforeOverlay.focus === 'function') {
      state.lastFocusedBeforeOverlay.focus({ preventScroll: true });
      state.lastFocusedBeforeOverlay = null;
    }
  }

  function renderModalResult(artifacts, isUpload) {
    if (!dom.scannerResult) return;
    clearCopyScope('modal');
    const list = arr(artifacts);
    dom.scannerResult.hidden = false;

    if (list.length === 0) {
      dom.scannerResult.innerHTML = '<div class="empty-state"><div class="empty-state-desc">Scan completed with no artifacts returned</div></div>';
      return;
    }

    const a = list[0];
    if (isUpload) state.lastUploadArtifact = a;
    const g = safeGrade(a.grade);
    const findings = arr(a.findings);
    const domains = arr(a.capabilities?.domains);

    dom.scannerResult.innerHTML = [
      '<div class="scanner-result-header">',
      '<div class="drift-identity">',
      `<span class="grade-badge grade-${g}">${g}</span>`,
      '<div class="drift-title-col">',
      `<div class="drift-name">${esc(a.name || a.id)}</div>`,
      `<div class="mono-meta">Score ${Number(a.score) || 0} / 100 · ${Number(a.file_count) || 0} files · ${formatBytes(a.total_bytes)}${isUpload ? ' · in-memory archive' : ''}</div>`,
      '</div>',
      '</div>',
      renderCapStrip(a.capabilities),
      '</div>',

      domains.length > 0
        ? `<details class="domain-details" open><summary><span>External domains and endpoints</span><span class="mono-meta">${domains.length}</span></summary><div class="domain-list">${domains.map((d) => `<span class="domain-chip">${esc(d)}</span>`).join('')}</div></details>`
        : '',

      `<div class="finding-list">${renderFindingsMarkup(findings, 'modal')}</div>`,

      '<div class="scanner-result-actions">',
      isUpload
        ? '<button type="button" class="btn btn-secondary btn-sm" data-action="inspect-upload">Open full inspector</button>'
        : `<button type="button" class="btn btn-secondary btn-sm" data-action="inspect-from-modal" data-id="${esc(a.id)}">Open in inspector</button>`,
      !isUpload && a.install_path && a.pin_state !== 'quarantined'
        ? `<button type="button" class="btn btn-danger btn-sm" data-action="quarantine" data-id="${esc(a.id)}">Quarantine</button>`
        : '',
      '</div>',
    ].join('');
  }

  async function handleUploadFile(file) {
    if (!file || !dom.scannerResult) return;
    const lower = (file.name || '').toLowerCase();
    if (!lower.endsWith('.vsix') && !lower.endsWith('.zip')) {
      showToast('Select a .vsix or .zip archive', 'warn');
      return;
    }
    dom.scannerResult.hidden = false;
    dom.scannerResult.innerHTML = `<div class="mono-meta">Inspecting ${esc(file.name)} in memory…</div>`;

    try {
      const fd = new FormData();
      fd.append('file', file, file.name);
      const artifact = await apiFetch('/api/scan/upload', { method: 'POST', body: fd });
      renderModalResult([artifact], true);
      showToast(`Inspected ${artifact.name || file.name} (Grade ${safeGrade(artifact.grade)})`, artifact.score >= 35 ? 'warn' : 'ok');
    } catch (err) {
      dom.scannerResult.innerHTML = `<div class="tag is-danger">${esc(err.message)}</div>`;
      showToast(`Upload inspection failed: ${err.message}`, 'danger');
    }
  }

  async function handlePathScan(pathStr) {
    const target = pathStr.trim();
    if (!target || !dom.scannerResult) return;
    dom.scannerResult.hidden = false;
    dom.scannerResult.innerHTML = `<div class="mono-meta">Scanning ${esc(target)}…</div>`;
    try {
      const items = await apiFetch('/api/scan', {
        method: 'POST',
        json: { scope: 'path', target },
      });
      await refreshAll();
      renderModalResult(items, false);
      const first = arr(items)[0];
      if (first) {
        showToast(`Scanned ${first.name} (Grade ${safeGrade(first.grade)})`, first.score >= 35 ? 'warn' : 'ok');
      }
    } catch (err) {
      dom.scannerResult.innerHTML = `<div class="tag is-danger">${esc(err.message)}</div>`;
      showToast(`Path scan failed: ${err.message}`, 'danger');
    }
  }

  /* =========================================================================
   * Mutations (Scan, Demo, Watcher, Approve, Quarantine, Rollback, Restore)
   * ========================================================================= */

  async function runArtifactAction(action, id) {
    if (!id) return;
    const key = `${action}:${id}`;
    if (state.busyActions.has(key)) return;
    state.busyActions.add(key);
    renderAll();

    try {
      const resp = await apiFetch(`/api/artifacts/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
      const updated = resp?.artifact || (resp?.id ? resp : null);
      if (updated && updated.id) {
        state.artifactById.set(updated.id, updated);
        if (state.drawerOpen && state.drawerArtifact?.id === updated.id) {
          state.drawerArtifact = updated;
        }
      }
      await refreshAll();
      if (action === 'approve') {
        showToast(`Approved and pinned ${parseNameFromArtifactId(id)}`, 'ok');
      } else if (action === 'quarantine') {
        showToast(`Quarantined ${parseNameFromArtifactId(id)}`, 'warn');
      } else if (action === 'rollback') {
        showToast(`Rolled back ${parseNameFromArtifactId(id)} to clean snapshot`, 'ok');
      }
    } catch (err) {
      showToast(`${action.charAt(0).toUpperCase() + action.slice(1)} failed: ${err.message}`, 'danger');
    } finally {
      state.busyActions.delete(key);
      renderAll();
    }
  }

  async function runQuarantineVaultAction(action, qid) {
    if (!qid) return;
    const key = `${action}:${qid}`;
    if (state.busyActions.has(key)) return;
    state.busyActions.add(key);
    renderQuarantine();

    try {
      if (action === 'restore') {
        await apiFetch(`/api/quarantine/${encodeURIComponent(qid)}/restore`, { method: 'POST' });
        showToast('Restored item to original location', 'ok');
      } else if (action === 'delete') {
        await apiFetch(`/api/quarantine/${encodeURIComponent(qid)}`, { method: 'DELETE' });
        state.pendingDeleteQid = '';
        showToast('Deleted quarantined item permanently', 'info');
      }
      await refreshAll();
    } catch (err) {
      showToast(`Vault ${action} failed: ${err.message}`, 'danger');
    } finally {
      state.busyActions.delete(key);
      renderAll();
    }
  }

  async function runScanAll() {
    if (state.scanning) return;
    state.scanning = true;
    renderChrome();
    try {
      const scanned = await apiFetch('/api/scan', { method: 'POST', json: { scope: 'all', target: '' } });
      await refreshAll();
      const n = arr(scanned).length;
      showToast(`Scan completed · ${state.artifacts.length} ${state.artifacts.length === 1 ? 'artifact' : 'artifacts'} indexed (${n} refreshed)`, 'ok');
    } catch (err) {
      showToast(`Scan failed: ${err.message}`, 'danger');
    } finally {
      state.scanning = false;
      renderChrome();
    }
  }

  async function runDemo(clean) {
    try {
      if (clean) {
        await apiFetch('/api/demo/clean', { method: 'POST' });
        if (state.drawerOpen && state.drawerArtifact?.ecosystem === 'demo') {
          closeDrawer();
        }
        if (state.ecoFilter === 'demo') state.ecoFilter = '';
        await refreshAll();
        showToast('Removed red-team demo fixtures', 'info');
      } else {
        await apiFetch('/api/demo/run', { method: 'POST' });
        await refreshAll();
        showToast('Loaded 5 inert red-team demo fixtures', 'ok');
      }
    } catch (err) {
      showToast(`Demo operation failed: ${err.message}`, 'danger');
    }
  }

  async function toggleWatcher() {
    try {
      const resp = await apiFetch('/api/watch/toggle', { method: 'POST' });
      state.health.watching = Boolean(resp?.watching);
      renderChrome();
      showToast(state.health.watching ? 'Background watcher resumed' : 'Background watcher paused', 'info');
    } catch (err) {
      showToast(`Watcher toggle failed: ${err.message}`, 'danger');
    }
  }

  async function toggleNotifications() {
    if (!state.notifyEnabled) {
      if ('Notification' in window) {
        if (Notification.permission === 'default') {
          const perm = await Notification.requestPermission();
          if (perm !== 'granted') {
            showToast('Browser notification permission declined', 'warn');
            return;
          }
        } else if (Notification.permission === 'denied') {
          showToast('Browser notifications blocked in site settings', 'warn');
          return;
        }
      }
      state.notifyEnabled = true;
      writePref('pg_notify_enabled', true);
      showToast('Alert notifications enabled', 'ok');
    } else {
      state.notifyEnabled = false;
      writePref('pg_notify_enabled', false);
      showToast('Alert notifications muted', 'info');
    }
    renderChrome();
  }

  async function exportAudit(format) {
    try {
      const resp = await apiFetch(`/api/audit?limit=5000&export=${encodeURIComponent(format)}`, { rawResponse: true });
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `pluginguard-audit.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Exported audit log (${format.toUpperCase()})`, 'ok');
    } catch (err) {
      showToast(`Export failed: ${err.message}`, 'danger');
    }
  }

  /* =========================================================================
   * Data Loading & Authenticated Fetch SSE Stream
   * ========================================================================= */

  async function refreshAll() {
    try {
      const [health, overview, artifacts, quarantine, audit] = await Promise.all([
        apiFetch('/api/health'),
        apiFetch('/api/overview'),
        apiFetch('/api/artifacts'),
        apiFetch('/api/quarantine'),
        apiFetch('/api/audit?limit=200'),
      ]);

      state.health = { ...state.health, ...(health || {}) };
      state.overview = overview || null;
      state.artifacts = arr(artifacts);
      state.artifactById = new Map(state.artifacts.map((a) => [a.id, a]));
      state.quarantine = arr(quarantine);
      state.audit = arr(audit);
      renderAll();
    } catch (err) {
      showToast(`Failed to synchronize with Hub: ${err.message}`, 'danger');
    }
  }

  function scheduleRefresh() {
    if (state.refreshTimer) window.clearTimeout(state.refreshTimer);
    state.refreshTimer = window.setTimeout(() => {
      state.refreshTimer = null;
      refreshAll();
    }, 220);
  }

  function handleSseEvent(eventName, rawData) {
    let payload = null;
    if (rawData) {
      try {
        payload = JSON.parse(rawData);
      } catch {
        payload = null;
      }
    }

    const type = payload?.type || eventName;
    if (type === 'watcher_state' && payload) {
      state.health.watching = payload.action !== 'paused';
      renderChrome();
    }
    if (type === 'scan_started') {
      state.scanning = true;
      renderChrome();
    }
    if (type === 'scan_completed') {
      state.scanning = false;
      renderChrome();
    }

    const refreshEvents = new Set([
      'scan_started',
      'scan_completed',
      'artifact_flagged',
      'drift_detected',
      'quarantine_changed',
      'watcher_state',
      'pin_approved',
      'artifact_removed',
    ]);
    if (refreshEvents.has(type)) {
      scheduleRefresh();
    }

    if (type === 'artifact_flagged' || type === 'drift_detected') {
      const name = parseNameFromArtifactId(payload?.artifact_id);
      const heading = type === 'drift_detected' ? 'Update drift detected' : 'Artifact flagged';
      const now = Date.now();
      if (now - state.lastSseToastAt > 1200) {
        state.lastSseToastAt = now;
        showToast(`${heading}: ${name}`, type === 'drift_detected' ? 'warn' : 'danger');
      }
      if (state.notifyEnabled && 'Notification' in window && Notification.permission === 'granted') {
        try {
          const rulesText = arr(payload?.rules).slice(0, 2).join(', ');
          new Notification(`PluginGuard: ${heading}`, {
            body: rulesText ? `${name} (${rulesText})` : name,
            icon: '/icon.svg',
            silent: false,
          });
        } catch {
          /* ignore notification errors */
        }
      }
    }
  }

  async function connectSse() {
    if (state.sseTimer) {
      window.clearTimeout(state.sseTimer);
      state.sseTimer = null;
    }
    if (state.sseController) {
      state.sseController.abort();
    }
    const controller = new AbortController();
    state.sseController = controller;

    try {
      const resp = await fetch('/api/events', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          Accept: 'text/event-stream',
        },
        signal: controller.signal,
        credentials: 'omit',
        mode: 'same-origin',
        redirect: 'error',
      });

      if (!resp.ok || !resp.body) {
        throw new Error(`SSE HTTP ${resp.status}`);
      }

      state.sseState = 'live';
      state.sseRetryMs = 1000;
      renderSsePill();

      const reader = resp.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');

        let splitIdx;
        while ((splitIdx = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, splitIdx);
          buffer = buffer.slice(splitIdx + 2);
          parseSseFrame(frame);
        }
      }
    } catch {
      if (controller.signal.aborted) return;
      /* reconnect with exponential backoff */
    }

    if (controller.signal.aborted) return;
    state.sseState = 'reconnecting';
    renderSsePill();
    const delay = state.sseRetryMs;
    state.sseRetryMs = Math.min(10000, state.sseRetryMs * 2);
    state.sseTimer = window.setTimeout(connectSse, delay);
  }

  function parseSseFrame(frame) {
    if (!frame) return;
    const lines = frame.split('\n');
    let eventName = 'message';
    const dataLines = [];
    for (const line of lines) {
      if (!line || line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.startsWith('data: ') ? line.slice(6) : line.slice(5));
      }
    }
    if (dataLines.length > 0) {
      handleSseEvent(eventName, dataLines.join('\n'));
    }
  }

  /* =========================================================================
   * Event Delegation & Keyboard Shortcuts
   * ========================================================================= */

  function isEditableTarget(el) {
    if (!el) return false;
    const tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  function handleActionClick(e) {
    const trigger = e.target.closest('[data-action]');
    if (!trigger) return;

    const action = trigger.dataset.action;
    if (action === 'inspect') {
      e.stopPropagation();
      const id = trigger.dataset.id;
      if (id) openDrawerById(id);
      return;
    }

    e.stopPropagation();

    switch (action) {
      case 'quarantine':
        runArtifactAction('quarantine', trigger.dataset.id);
        break;
      case 'approve':
        runArtifactAction('approve', trigger.dataset.id);
        break;
      case 'rollback':
        runArtifactAction('rollback', trigger.dataset.id);
        break;
      case 'filter-eco': {
        const eco = trigger.dataset.eco || '';
        state.ecoFilter = state.view === 'artifacts' && state.ecoFilter === eco ? '' : eco;
        setView('artifacts');
        break;
      }
      case 'clear-filters':
        state.ecoFilter = '';
        state.artifactFilter = 'all';
        state.search = '';
        if (dom.globalSearch) dom.globalSearch.value = '';
        renderAll();
        break;
      case 'scan-all':
        runScanAll();
        break;
      case 'run-demo':
        runDemo(false);
        break;
      case 'goto-drift':
        closeDrawer();
        setView('drift');
        break;
      case 'toggle-xray': {
        const panelId = trigger.dataset.target;
        const panel = panelId ? document.getElementById(panelId) : null;
        if (!panel) return;
        const willOpen = panel.hidden;
        panel.hidden = !willOpen;
        trigger.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
        trigger.classList.toggle('is-open', willOpen);
        const iconSpan = trigger.querySelector('.xray-icon');
        const labelSpan = trigger.querySelector('.xray-toggle-label');
        if (iconSpan) iconSpan.innerHTML = willOpen ? ICONS.eyeOff : ICONS.eye;
        if (labelSpan) labelSpan.textContent = willOpen ? trigger.dataset.labelOpen : trigger.dataset.labelClosed;
        break;
      }
      case 'copy-stored': {
        const key = trigger.dataset.copyKey || '';
        const text = state.copyStore.get(key);
        if (text !== undefined) {
          copyToClipboard(text, trigger.dataset.copyLabel || 'Copied to clipboard');
        }
        break;
      }
      case 'restore-quarantine':
        runQuarantineVaultAction('restore', trigger.dataset.qid);
        break;
      case 'ask-delete-quarantine':
        state.pendingDeleteQid = trigger.dataset.qid || '';
        renderQuarantine();
        break;
      case 'cancel-delete-quarantine':
        state.pendingDeleteQid = '';
        renderQuarantine();
        break;
      case 'confirm-delete-quarantine':
        runQuarantineVaultAction('delete', trigger.dataset.qid);
        break;
      case 'inspect-upload':
        if (state.lastUploadArtifact) {
          closeModal();
          openDrawerWithArtifact(state.lastUploadArtifact);
        }
        break;
      case 'inspect-from-modal': {
        const id = trigger.dataset.id;
        closeModal();
        if (id) openDrawerById(id);
        break;
      }
      default:
        break;
    }
  }

  function handleKeyDown(e) {
    const active = document.activeElement;

    if (e.key === 'Escape') {
      if (state.modalOpen) {
        e.preventDefault();
        closeModal();
        return;
      }
      if (state.drawerOpen) {
        e.preventDefault();
        closeDrawer();
        return;
      }
      if (active === dom.globalSearch) {
        e.preventDefault();
        if (state.search || dom.globalSearch.value) {
          state.search = '';
          dom.globalSearch.value = '';
          renderAll();
        }
        dom.globalSearch.blur();
      }
      return;
    }

    if (active && active.matches('tr[data-action="inspect"]')) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        const next = active.nextElementSibling;
        if (next && next.matches('tr[data-action="inspect"]')) next.focus();
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        const prev = active.previousElementSibling;
        if (prev && prev.matches('tr[data-action="inspect"]')) prev.focus();
        return;
      }
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        const id = active.dataset.id;
        if (id) openDrawerById(id);
        return;
      }
    }

    if (e.ctrlKey || e.metaKey || e.altKey || isEditableTarget(active)) return;

    if (e.key === '/') {
      e.preventDefault();
      if (dom.globalSearch) {
        dom.globalSearch.focus();
        dom.globalSearch.select();
      }
      return;
    }

    if (state.modalOpen) return;

    const lower = e.key.toLowerCase();
    if (lower === 'd' && !state.drawerOpen) {
      e.preventDefault();
      setView('drift');
      return;
    }

    if (lower === 'q') {
      if (state.drawerOpen && state.drawerArtifact) {
        const a = state.drawerArtifact;
        if (!isEphemeralArtifact(a) && a.pin_state !== 'quarantined') {
          e.preventDefault();
          runArtifactAction('quarantine', a.id);
        }
        return;
      }
      if (state.view === 'drift') {
        const target = resolveActiveDriftArtifact();
        if (target && target.pin_state !== 'quarantined') {
          e.preventDefault();
          runArtifactAction('quarantine', target.id);
        }
        return;
      }
      if (state.view === 'overview') {
        const topAttention = state.artifacts
          .filter((a) => a.pin_state !== 'quarantined' && (isDriftedArtifact(a) || isFlaggedArtifact(a)))
          .sort((a, b) => attentionPriority(b) - attentionPriority(a) || String(a.name).localeCompare(String(b.name)))[0];
        if (topAttention) {
          e.preventDefault();
          runArtifactAction('quarantine', topAttention.id);
        }
      }
      return;
    }

    if (lower === 'a') {
      if (state.drawerOpen && state.drawerArtifact) {
        const a = state.drawerArtifact;
        if (!isEphemeralArtifact(a) && a.pin_state !== 'quarantined') {
          e.preventDefault();
          runArtifactAction('approve', a.id);
        }
        return;
      }
      if (state.view === 'drift') {
        const target = resolveActiveDriftArtifact();
        if (target && target.pin_state !== 'quarantined') {
          e.preventDefault();
          runArtifactAction('approve', target.id);
        }
      }
    }
  }

  function resolveActiveDriftArtifact() {
    const focusedCard = document.activeElement?.closest?.('[data-drift-id]');
    if (focusedCard) {
      const a = state.artifactById.get(focusedCard.dataset.driftId);
      if (a) return a;
    }
    const drifted = getDriftedArtifacts();
    return drifted.length > 0 ? drifted[0] : null;
  }

  function bindEvents() {
    document.addEventListener('click', handleActionClick);
    document.addEventListener('keydown', handleKeyDown);

    dom.btnSidebarToggle?.addEventListener('click', () => {
      state.sidebarCollapsed = !state.sidebarCollapsed;
      writePref('pg_sidebar_collapsed', state.sidebarCollapsed);
      renderChrome();
    });

    dom.navItems.forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetView = btn.dataset.view;
        if (targetView !== 'artifacts' || state.ecoFilter) {
          state.ecoFilter = '';
        }
        setView(targetView);
      });
    });

    dom.globalSearch?.addEventListener('input', (e) => {
      state.search = e.target.value || '';
      if (state.view === 'overview' && state.search.trim().length > 0) {
        setView('artifacts');
      } else {
        renderAll();
      }
    });

    dom.btnScanAll?.addEventListener('click', runScanAll);
    dom.btnOpenScanner?.addEventListener('click', openModal);
    dom.btnDemoQuick?.addEventListener('click', () => {
      const active = dom.btnDemoQuick.dataset.demoActive === 'true';
      runDemo(active);
    });

    dom.btnWatcherToggle?.addEventListener('click', toggleWatcher);
    dom.btnNotifyToggle?.addEventListener('click', toggleNotifications);
    dom.btnViewAllAudit?.addEventListener('click', () => setView('audit'));

    dom.ecoFilterChip?.addEventListener('click', () => {
      state.ecoFilter = '';
      renderAll();
    });

    dom.artifactFilterTabs?.addEventListener('click', (e) => {
      const tab = e.target.closest('.tab-btn[data-filter]');
      if (!tab) return;
      state.artifactFilter = tab.dataset.filter || 'all';
      renderArtifacts();
    });

    dom.artifactSort?.addEventListener('change', (e) => {
      state.artifactSort = e.target.value || 'risk';
      renderArtifacts();
    });

    dom.auditTypeFilter?.addEventListener('change', (e) => {
      state.auditTypeFilter = e.target.value || '';
      renderAudit();
    });
    dom.btnExportJson?.addEventListener('click', () => exportAudit('json'));
    dom.btnExportCsv?.addEventListener('click', () => exportAudit('csv'));

    dom.btnCloseDrawer?.addEventListener('click', closeDrawer);
    dom.drawerBackdrop?.addEventListener('click', closeDrawer);

    dom.btnCloseModal?.addEventListener('click', closeModal);
    dom.scannerModalBackdrop?.addEventListener('click', (e) => {
      if (e.target === dom.scannerModalBackdrop) closeModal();
    });

    if (dom.uploadDropzone && dom.uploadFileInput) {
      dom.uploadDropzone.addEventListener('click', () => dom.uploadFileInput.click());
      dom.uploadDropzone.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          dom.uploadFileInput.click();
        }
      });
      dom.uploadFileInput.addEventListener('change', () => {
        const file = dom.uploadFileInput.files?.[0];
        if (file) handleUploadFile(file);
        dom.uploadFileInput.value = '';
      });
      ['dragenter', 'dragover'].forEach((evt) => {
        dom.uploadDropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          e.stopPropagation();
          dom.uploadDropzone.classList.add('is-dragover');
        });
      });
      ['dragleave', 'dragend'].forEach((evt) => {
        dom.uploadDropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          e.stopPropagation();
          dom.uploadDropzone.classList.remove('is-dragover');
        });
      });
      dom.uploadDropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dom.uploadDropzone.classList.remove('is-dragover');
        const file = e.dataTransfer?.files?.[0];
        if (file) handleUploadFile(file);
      });
    }

    dom.pathScanForm?.addEventListener('submit', (e) => {
      e.preventDefault();
      handlePathScan(dom.pathScanInput?.value || '');
    });

    dom.btnModalDemo?.addEventListener('click', async () => {
      await runDemo(false);
      closeModal();
      setView('overview');
    });

    window.addEventListener('beforeunload', () => {
      if (state.sseController) state.sseController.abort();
      if (state.sseTimer) window.clearTimeout(state.sseTimer);
    });
  }

  /* =========================================================================
   * Bootstrap
   * ========================================================================= */

  function init() {
    bindEvents();
    if (window.location.hash === '#quarantine') setView('quarantine');
    renderChrome();
    refreshAll();
    connectSse();

    window.setInterval(() => {
      if (document.hidden) return;
      if (state.view === 'overview') renderOverview();
      else if (state.view === 'quarantine') renderQuarantine();
      else if (state.view === 'audit') renderAudit();
    }, 30000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
