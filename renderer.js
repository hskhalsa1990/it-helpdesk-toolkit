const out = document.getElementById('out');
const status = document.getElementById('status');
const hostInput = document.getElementById('host');
const portInput = document.getElementById('port');
const buttons = [...document.querySelectorAll('button')];

function flash(msg) {
  status.textContent = msg;
  setTimeout(() => (status.textContent = ''), 2000);
}

// Results history: the last 20 results, kept in memory only (lost when the app closes).
// Anything that may contain a secret or is just a confirmation is not recorded.
const HISTORY_SKIP = /^(Generating password|Decoding token|Checking password|Saving|Waiting for file|Building ticket)/;
const historyItems = [];
const historySel = document.getElementById('historysel');

function recordHistory(label, text) {
  if (HISTORY_SKIP.test(label) || !text) return;
  historyItems.unshift({ label: label.replace(/\s*\(.*\)\s*$/, ''), time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), text });
  historyItems.length = Math.min(historyItems.length, 20);
  historySel.replaceChildren(...historyItems.map((h, i) => Object.assign(document.createElement('option'), { value: String(i), textContent: `${h.time}  ${h.label}` })));
}

async function run(label, fn) {
  buttons.forEach(b => (b.disabled = true));
  out.textContent = `${label}…`;
  try {
    out.textContent = await fn();
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  } finally {
    buttons.forEach(b => (b.disabled = false));
    recordHistory(label, out.textContent);
    if (typeof updateBoardFromText === 'function' && typeof boardStates !== 'undefined') {
      updateBoardFromText(out.textContent);
    }
  }
}

document.getElementById('sys').onclick = () =>
  run('Gathering system info', async () => {
    const info = await window.helpdesk.systemInfo();
    return Object.entries(info).map(([k, v]) => `${k}: ${v}`).join('\n');
  });

function buildDiagnosticReport(sections) {
  const parts = sections.map(({ title, text }) => `== ${title} ==\n${String(text == null ? '' : text).trim() || '(no output)'}`);
  return ['IT Helpdesk diagnostic report', `Generated: ${new Date().toISOString()}`, '', parts.join('\n\n')].join('\n');
}

document.getElementById('fullbtn').onclick = () =>
  run('Running full diagnostic (about 10 seconds)', async () => {
    const info = await window.helpdesk.systemInfo();
    const sections = [{ title: 'System', text: Object.entries(info).map(([k, v]) => `${k}: ${v}`).join('\n') }];
    const steps = [['Network check', () => window.helpdesk.networkCheck()], ['DNS servers', () => window.helpdesk.dnsServers()]];
    for (const [title, fn] of steps) {
      try { sections.push({ title, text: await fn() }); }
      catch (err) { sections.push({ title, text: `Failed: ${err.message}` }); }
    }
    return buildDiagnosticReport(sections);
  });

document.getElementById('net').onclick = () =>
  run('Running network check', () => window.helpdesk.networkCheck());

document.getElementById('port').form?.addEventListener('submit', e => e.preventDefault());
document.getElementById('portbtn').onclick = () =>
  run(`Checking ${hostInput.value}:${portInput.value}`, () =>
    window.helpdesk.portCheck(hostInput.value, portInput.value));

document.getElementById('batchbtn').onclick = () =>
  run('Checking all targets', () => window.helpdesk.batchCheck(document.getElementById('batch').value, Number(document.getElementById('timeout').value), Number(document.getElementById('retries').value)));

document.getElementById('httpbtn').onclick = () =>
  run('Checking website', () => window.helpdesk.httpCheck(document.getElementById('url').value));

document.getElementById('dnsbtn').onclick = () =>
  run('Looking up DNS records', () => window.helpdesk.dnsRecords(document.getElementById('dnshost').value));

document.getElementById('rdnsbtn').onclick = () =>
  run('Looking up reverse DNS', () => window.helpdesk.reverseDns(document.getElementById('rdnsip').value));

document.getElementById('wolbtn').onclick = () =>
  run('Sending magic packet', () => window.helpdesk.wakeOnLan(document.getElementById('wolmac').value));

document.getElementById('subnetbtn').onclick = () =>
  run('Calculating subnet', () => window.helpdesk.subnetCalc(document.getElementById('subnetin').value));

document.getElementById('pwbtn').onclick = () =>
  run('Generating password', () => window.helpdesk.genPassword(Number(document.getElementById('pwlen').value)));

document.getElementById('tracebtn').onclick = () =>
  run('Tracing route (up to 60 seconds)', () => window.helpdesk.traceroute(document.getElementById('tracehost').value));

document.getElementById('latbtn').onclick = () =>
  run('Measuring latency', () => window.helpdesk.latencyTest(document.getElementById('lathost').value, Number(document.getElementById('timeout').value)));

document.getElementById('ipbtn').onclick = () =>
  run('Looking up public IP', () => window.helpdesk.publicIp());

document.getElementById('sumbtn').onclick = () =>
  run('Waiting for file and calculating SHA-256', () => window.helpdesk.fileChecksum(document.getElementById('sumexpected').value));

document.getElementById('clearbtn').onclick = () => {
  out.textContent = 'Choose a check to begin.';
  status.textContent = '';
};

document.getElementById('portqbtn').onclick = () =>
  run('Looking up port', () => window.helpdesk.portLookup(document.getElementById('portq').value));

document.getElementById('timebtn').onclick = () =>
  run('Converting time', () => window.helpdesk.convertTime(document.getElementById('timeq').value));

document.getElementById('emailbtn').onclick = () =>
  run('Checking email DNS records', () => window.helpdesk.emailDns(document.getElementById('emaildom').value));

document.getElementById('dnssrvbtn').onclick = () =>
  run('Reading DNS servers', () => window.helpdesk.dnsServers());

const devicesBox = document.getElementById('devices');
window.helpdesk.loadDevices().then(t => { if (t) devicesBox.value = t; });
const snippetsBox = document.getElementById('snippets');
window.helpdesk.loadSnippets().then(t => { if (t) snippetsBox.value = t; });

document.getElementById('devfindbtn').onclick = () =>
  run('Searching devices', () => window.helpdesk.findDevice(devicesBox.value, document.getElementById('devq').value));

document.getElementById('devwakebtn').onclick = () =>
  run('Waking device', () => window.helpdesk.wakeDevice(devicesBox.value, document.getElementById('devq').value));

document.getElementById('devsavebtn').onclick = () =>
  run('Saving devices', () => window.helpdesk.saveDevices(devicesBox.value));

document.getElementById('pwcheckbtn').onclick = async () => {
  const box = document.getElementById('pwcheck');
  await run('Checking password', () => window.helpdesk.passwordStrength(box.value));
  box.value = '';
};

document.getElementById('ifacebtn').onclick = () =>
  run('Reading network adapters', () => window.helpdesk.interfaces());

document.getElementById('convbtn').onclick = () =>
  run('Converting', () => window.helpdesk.convertText(document.getElementById('convmode').value, document.getElementById('convin').value));

document.getElementById('jwtbtn').onclick = async () => {
  const box = document.getElementById('jwtin');
  await run('Decoding token', () => window.helpdesk.decodeJwt(box.value));
  box.value = '';
};

document.getElementById('redirbtn').onclick = () =>
  run('Tracing redirects', () => window.helpdesk.traceRedirects(document.getElementById('redirurl').value));

document.getElementById('cmpbtn').onclick = () =>
  run('Asking public resolvers', () => window.helpdesk.compareResolvers(document.getElementById('cmphost').value));

document.getElementById('zonebtn').onclick = () =>
  run('Converting time zones', () => window.helpdesk.zoneConvert(document.getElementById('zonein').value));

document.getElementById('classipbtn').onclick = () =>
  run('Classifying address', () => window.helpdesk.classifyIp(document.getElementById('classip').value));

document.getElementById('xferbtn').onclick = () =>
  run('Estimating', () => window.helpdesk.transferTime(document.getElementById('xfer').value));

document.getElementById('tkbtn').onclick = () => {
  const v = id => document.getElementById(id).value;
  const attach = document.getElementById('tkattach').checked && out.textContent !== 'Choose a check to begin.' ? out.textContent : '';
  return run('Building ticket note', () => window.helpdesk.ticketNote({
    user: v('tkuser'), device: v('tkdevice'), issue: v('tkissue'), steps: v('tksteps'), outcome: v('tkoutcome'), followUp: v('tkfollow'), attachment: attach
  }));
};

document.getElementById('snipfindbtn').onclick = () =>
  run('Searching replies', () => window.helpdesk.findSnippet(snippetsBox.value, document.getElementById('snipq').value));

document.getElementById('snipsavebtn').onclick = () =>
  run('Saving replies', () => window.helpdesk.saveSnippets(snippetsBox.value));

document.getElementById('dombtn').onclick = () =>
  run('Looking up domain registration', () => window.helpdesk.domainInfo(document.getElementById('domhost').value));

document.getElementById('timingbtn').onclick = () =>
  run('Timing request', () => window.helpdesk.requestTiming(document.getElementById('timingurl').value));

document.getElementById('hostsbtn').onclick = () =>
  run('Reading hosts file', () => window.helpdesk.hostsFile());

document.getElementById('proxybtn').onclick = () =>
  run('Checking proxy settings', () => window.helpdesk.proxyInfo());

document.getElementById('slabtn').onclick = () =>
  run('Calculating SLA', () => window.helpdesk.slaDue(document.getElementById('slain').value));

document.getElementById('speedbtn').onclick = () =>
  run('Testing download speed (up to 15 seconds)', () => window.helpdesk.speedTest());

document.getElementById('sslbtn').onclick = () =>
  run('Checking certificate', () => window.helpdesk.sslCheck(document.getElementById('sslhost').value));

document.getElementById('discoverbtn').onclick = () =>
  run('Scanning local network (this can take a little while)', () => window.helpdesk.discoverDevices());

document.getElementById('copy').onclick = async () => {
  if (!out.textContent.trim()) return;
  await navigator.clipboard.writeText(out.textContent);
  flash('Copied to clipboard');
};

document.getElementById('csv').onclick = async () => {
  const msg = await window.helpdesk.exportReport(out.textContent, 'csv');
  flash(msg);
};

document.getElementById('save').onclick = async () => {
  const msg = await window.helpdesk.exportReport(out.textContent);
  flash(msg);
};

// ---- Continuous monitoring ----
const monBtn = document.getElementById('monbtn');
const monInterval = document.getElementById('interval');
const monLog = document.getElementById('monlog');
let fullLog = ''; // complete log; the visible box may show a filtered view
let currentDay = null; // local day of the current uptime counts

function localDay() {
  return new Date().toLocaleDateString('sv-SE'); // YYYY-MM-DD in local time
}

// Same rule as checks.js pruneLog (renderer scripts cannot require modules).
function pruneLogLocal(text, maxEntries) {
  const lines = text.split('\n').filter(l => l.length > 0);
  return lines.slice(0, Math.max(0, maxEntries)).map(l => l + '\n').join('');
}

function filterLogLocal(text, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return text;
  return text.split('\n').filter(l => l.toLowerCase().includes(q)).join('\n');
}

function renderLog() {
  monLog.textContent = filterLogLocal(fullLog, document.getElementById('logsearch').value);
}
let monTimer = null;
let monBusy = false;
let lastState = new Map();

function logLine(msg) {
  const t = new Date().toLocaleTimeString();
  fullLog = pruneLogLocal(`[${t}] ${msg}\n` + fullLog, Number(document.getElementById('logmax').value) || 500);
  renderLog();
}

async function monitorTick() {
  if (monBusy) return;
  monBusy = true;
  try {
    const today = localDay();
    if (today !== currentDay) {
      if (document.getElementById('autosummary').checked && uptimeCounts.size) {
        const targets = [...uptimeCounts.entries()].map(([name, c]) => ({ name, up: c.up, total: c.total }));
        const text = await window.helpdesk.buildSummary(targets, fullLog, currentDay);
        logLine(await window.helpdesk.saveSummaryAuto(currentDay, text));
      }
      uptimeCounts.clear();
      renderUptime();
      currentDay = today;
    }
    const text = await window.helpdesk.batchCheck(document.getElementById('batch').value, Number(document.getElementById('timeout').value), Number(document.getElementById('retries').value));
    const current = new Map();
    if (!/^(OPEN|CLOSED|INVALID|DNS FAIL)\s/m.test(text)) {
      out.textContent = text;
      logLine('No targets to monitor. Add host:port lines and run again.');
      clearInterval(monTimer);
      monTimer = null;
      monBtn.textContent = 'Start monitoring';
      return;
    }
    for (const line of text.split('\n')) {
      const m = line.match(/^(OPEN|CLOSED|INVALID|DNS FAIL)\s+(\S+)/);
      if (!m) continue;
      current.set(m[2], m[1]);
      const msMatch = /\((\d+) ms\)/.exec(line);
      recordSample(m[2], m[1], msMatch);
      checkLatency(m[2], m[1], msMatch);
      const prev = lastState.get(m[2]);
      if (prev === 'OPEN' && m[1] !== 'OPEN') {
        downSince.set(m[2], Date.now()); // down alert is sent after the configured delay
      } else if (m[1] === 'OPEN') {
        downSince.delete(m[2]);
        downNotified.delete(m[2]);
      }
      if (prev && prev !== m[1]) {
        logLine(`${m[2]} changed: ${prev} → ${m[1]}`);
        const isDown = prev === 'OPEN' && m[1] !== 'OPEN';
        if (!isDown && document.getElementById('notify').checked) {
          window.helpdesk.notify('Target status changed', `${m[2]}: ${prev} → ${m[1]}`);
        }
      }
    }
    const globalDelay = Number(document.getElementById('downdelay').value) || 0;
    const targetDelays = parseTargetDelays(document.getElementById('batch').value);
    for (const [target, since] of [...downSince]) {
      if (current.get(target) === 'OPEN') continue;
      const delay = targetDelays.has(target) ? targetDelays.get(target) : globalDelay;
      if (!downNotified.has(target) && downAlertDue(since, Date.now(), delay)) {
        logLine(`${target} is down (for ${delay}s or more)`);
        if (document.getElementById('notify').checked) {
          window.helpdesk.notify('Target down', `${target} has been down for ${delay}s or more`);
        }
        downNotified.add(target);
      }
    }
    if (lastState.size === 0) logLine(`Monitoring started (${current.size} targets)`);
    lastState = current;
    out.textContent = text;
    updateBoardFromText(text);
  } catch (err) {
    logLine(`Monitor error: ${err.message}`);
  } finally {
    monBusy = false;
  }
}

document.getElementById('logjson').onclick = async () => {
  const msg = await window.helpdesk.exportReport(fullLog, 'json');
  flash(msg);
};

document.getElementById('savelog').onclick = async () => {
  const msg = await window.helpdesk.exportReport(fullLog);
  flash(msg);
};

monBtn.onclick = () => {
  if (!monTimer) currentDay = localDay();
  if (monTimer) {
    clearInterval(monTimer);
    monTimer = null;
    monBtn.textContent = 'Start monitoring';
    logLine('Monitoring stopped');
    lastState = new Map();
    downSince.clear();
    downNotified.clear();
    return;
  }
  const secs = Math.max(5, Number(monInterval.value) || 30);
  monTimer = setInterval(monitorTick, secs * 1000);
  monBtn.textContent = 'Stop monitoring';
  monitorTick();
};

// ---- Saved targets ----
const batchBox = document.getElementById('batch');
window.helpdesk.loadTargets().then(t => { if (t) batchBox.value = t; });

document.getElementById('savetargets').onclick = async () => {
  flash(await window.helpdesk.saveTargets(batchBox.value));
};

// ---- Local monitor log persistence ----
window.helpdesk.loadLog().then(t => { if (t) { fullLog = t; renderLog(); } });

document.getElementById('savelocal').onclick = async () => {
  flash(await window.helpdesk.saveLog(fullLog));
};

// ---- Monitor graph (inline SVG, no external script) ----
const MAX_POINTS = 60;
const COLORS = ['#7ee787', '#79c0ff', '#d2a8ff', '#ffa657', '#ff7b72', '#e3b341'];
const history = new Map(); // target -> [{ ms, up }]
const chartEl = document.getElementById('chart');

const uptimeCounts = new Map(); // target -> { up, total }

function renderUptime() {
  const el = document.getElementById('uptime');
  if (!el) return;
  const rows = [...uptimeCounts.entries()].map(([name, c]) => `${name}: ${formatUptimeLocal(c.up, c.total)}`);
  el.textContent = rows.length ? 'Uptime: ' + rows.join(' | ') : '';
}

function formatUptimeLocal(up, total) {
  if (!total) return 'no data';
  return `${((up / total) * 100).toFixed(1)}% (${up}/${total})`;
}

// Text record of the most recent samples per target, e.g. "a.com: 12 ms, 15 ms, down, 14 ms".
function renderLatencyRecord() {
  const el = document.getElementById('latrec');
  if (!el) return;
  const lines = [...history.entries()].map(([name, arr]) => {
    const recent = arr.slice(-10).map(p => (p.up && p.ms != null ? `${p.ms} ms` : 'down'));
    return `${name}: ${recent.join(', ')}`;
  });
  el.textContent = lines.length ? 'Recent latency (oldest → newest):\n' + lines.join('\n') : '';
}

function recordSample(target, state, msMatch) {
  const c = uptimeCounts.get(target) || { up: 0, total: 0 };
  c.total++;
  if (state === 'OPEN') c.up++;
  uptimeCounts.set(target, c);
  renderUptime();

  if (!history.has(target)) history.set(target, []);
  const arr = history.get(target);
  arr.push({ ms: msMatch ? Number(msMatch[1]) : null, up: state === 'OPEN' });
  if (arr.length > MAX_POINTS) arr.shift();
  drawChart();
  renderLatencyRecord();
}

function drawChart() {
  const W = 720, H = 180, PAD = 30;
  const series = [...history.entries()];
  if (series.length === 0) {
    chartEl.innerHTML = '<p style="color:#8b949e;font-size:13px">Latency graph appears once monitoring starts.</p>';
    return;
  }
  const maxMs = Math.max(50, ...series.flatMap(([, a]) => a.map(p => p.ms || 0)));
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('width', '100%');
  svg.style.background = '#161b22';
  svg.style.border = '1px solid #30363d';
  svg.style.borderRadius = '6px';

  const axis = document.createElementNS(ns, 'text');
  axis.setAttribute('x', 4); axis.setAttribute('y', 14);
  axis.setAttribute('fill', '#8b949e'); axis.setAttribute('font-size', '11');
  axis.textContent = `max ${maxMs} ms`;
  svg.appendChild(axis);

  series.forEach(([name, arr], i) => {
    const color = COLORS[i % COLORS.length];
    const pts = arr
      .map((p, idx) => {
        const x = PAD + (idx / Math.max(1, MAX_POINTS - 1)) * (W - PAD - 10);
        const y = p.up && p.ms != null ? H - PAD - (p.ms / maxMs) * (H - PAD - 20) : H - 8;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
    const line = document.createElementNS(ns, 'polyline');
    line.setAttribute('points', pts);
    line.setAttribute('fill', 'none');
    line.setAttribute('stroke', color);
    line.setAttribute('stroke-width', '2');
    svg.appendChild(line);

    const label = document.createElementNS(ns, 'text');
    label.setAttribute('x', W - 260 + (i % 2) * 0);
    label.setAttribute('y', 14 + i * 14);
    label.setAttribute('fill', highLatency.has(name) ? '#ff7b72' : color);
    label.setAttribute('font-size', '11');
    label.textContent = `${name} (points at bottom = down)${highLatency.has(name) ? ' ⚠ high latency' : ''}`;
    svg.appendChild(label);
  });

  chartEl.replaceChildren(svg);
}

// Clear graph history when monitoring starts fresh.
monBtn.addEventListener('click', () => {
  if (monTimer) { history.clear(); uptimeCounts.clear(); highLatency.clear(); renderUptime(); renderLatencyWarning(); renderLatencyRecord(); }
});
drawChart();

// ---- High-latency alert ----

// Same rule as checks.js downAlertDue (renderer scripts cannot require modules).
function downAlertDue(downSinceMs, nowMs, delaySec) {
  if (downSinceMs == null) return false;
  return nowMs - downSinceMs >= Math.max(0, delaySec) * 1000;
}

// Reads "host[:port]@seconds" lines from the batch box. Returns Map(host -> seconds).
function parseTargetDelays(text) {
  const map = new Map();
  for (const raw of String(text).split(/\r?\n/)) {
    const m = /^\s*([^\s:@#]+)(?::\d+)?@(\d+)(?:#.*)?\s*$/.exec(raw);
    if (m) map.set(m[1], Number(m[2]));
  }
  return map;
}

const downSince = new Map();    // target -> timestamp when it went down
const downNotified = new Set(); // targets already alerted for the current outage
const highLatency = new Set(); // targets currently above threshold, to avoid repeat alerts

function renderLatencyWarning() {
  const el = document.getElementById('latwarn');
  if (!el) return;
  if (highLatency.size === 0) {
    el.textContent = '';
    el.style.display = 'none';
  } else {
    el.textContent = '⚠ High latency now: ' + [...highLatency].join(', ');
    el.style.display = 'block';
  }
}

function checkLatency(target, state, msMatch) {
  const threshold = Number(document.getElementById('latthresh').value) || 0;
  if (!threshold || state !== 'OPEN' || !msMatch) {
    highLatency.delete(target);
    renderLatencyWarning();
    return;
  }
  const ms = Number(msMatch[1]);
  if (ms > threshold && !highLatency.has(target)) {
    highLatency.add(target);
    renderLatencyWarning();
    logLine(`HIGH LATENCY ${target}: ${ms} ms (limit ${threshold} ms)`);
    if (document.getElementById('notify').checked) {
      window.helpdesk.notify('High latency', `${target}: ${ms} ms (limit ${threshold} ms)`);
    }
  } else if (ms <= threshold) {
    highLatency.delete(target);
    renderLatencyWarning();
  }
}

// ---- Save latency graph as PNG ----
function graphToPngDataUrl() {
  return new Promise((resolve, reject) => {
    const svg = chartEl.querySelector('svg');
    if (!svg) return reject(new Error('No graph yet. Start monitoring first.'));
    const clone = svg.cloneNode(true);
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    const vb = svg.viewBox.baseVal;
    const scale = 2;
    const svgStr = new XMLSerializer().serializeToString(clone);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = vb.width * scale;
      canvas.height = vb.height * scale;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#0d1117';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      resolve(canvas.toDataURL('image/png'));
    };
    img.onerror = () => reject(new Error('Could not render the graph.'));
    img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(svgStr)));
  });
}

document.getElementById('pngbtn').onclick = async () => {
  try {
    const dataUrl = await graphToPngDataUrl();
    flash(await window.helpdesk.savePng(dataUrl));
  } catch (err) {
    flash(err.message);
  }
};

// ---- Daily summary report ----
document.getElementById('summarybtn').onclick = async () => {
  const targets = [...uptimeCounts.entries()].map(([name, c]) => ({ name, up: c.up, total: c.total }));
  const text = await window.helpdesk.buildSummary(targets, fullLog, localDay());
  out.textContent = text;
  flash(await window.helpdesk.exportReport(text, 'txt'));
};

// ---- Settings persistence ----
function readSettings() {
  return {
    timeout: Number(document.getElementById('timeout').value),
    interval: Number(document.getElementById('interval').value),
    latencyLimit: Number(document.getElementById('latthresh').value),
    notify: document.getElementById('notify').checked,
    downDelay: Number(document.getElementById('downdelay').value),
    retries: Number(document.getElementById('retries').value),
    autoStart: document.getElementById('autostart').checked,
    logMax: Number(document.getElementById('logmax').value),
    autoSummary: document.getElementById('autosummary').checked,
    theme: document.getElementById('lighttheme').checked ? 'light' : 'dark'
  };
}

function applySettings(s) {
  document.getElementById('timeout').value = s.timeout;
  document.getElementById('interval').value = s.interval;
  document.getElementById('latthresh').value = s.latencyLimit;
  document.getElementById('notify').checked = s.notify;
  document.getElementById('downdelay').value = s.downDelay;
  document.getElementById('retries').value = s.retries;
  document.getElementById('autostart').checked = s.autoStart;
  document.getElementById('logmax').value = s.logMax;
  document.getElementById('autosummary').checked = s.autoSummary;
  document.getElementById('lighttheme').checked = s.theme === 'light';
  document.body.classList.toggle('light', s.theme === 'light');
}

document.getElementById('lighttheme').addEventListener('change', e => document.body.classList.toggle('light', e.target.checked));

// Enter in a single-line field runs the first button in the same row.
document.querySelectorAll('.row input').forEach(input => input.addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  const btn = input.closest('.row').querySelector('button');
  if (btn && !btn.disabled) btn.click();
}));

// Load settings and saved targets, then start monitoring if auto-start is on.
Promise.all([window.helpdesk.loadSettings(), window.helpdesk.loadTargets()]).then(([s, targets]) => {
  applySettings(s);
  if (targets) batchBox.value = targets;
  if (s.autoStart && batchBox.value.trim() && !monTimer) monBtn.click();
});

document.getElementById('savesettings').onclick = async () => {
  flash(await window.helpdesk.saveSettings(readSettings()));
};

// ---- Monitor log search ----
document.getElementById('logsearch').addEventListener('input', renderLog);

// ---- Full backup (ZIP) ----
document.getElementById('backupbtn').onclick = async () => {
  flash(await window.helpdesk.exportBackup(fullLog));
};

// ---- Reset view and settings ----
const UI_DEFAULTS = {
  timeout: 3, interval: 30, latencyLimit: 300, notify: true,
  downDelay: 0, retries: 0, autoStart: false, logMax: 500, autoSummary: false
};

document.getElementById('resetbtn').onclick = () => {
  const ok = confirm('Reset settings to defaults and clear the monitoring view? The log and saved files are kept.');
  if (!ok) return;
  if (monTimer) monBtn.click(); // stop monitoring first
  history.clear();
  uptimeCounts.clear();
  highLatency.clear();
  downSince.clear();
  downNotified.clear();
  lastState = new Map();
  renderUptime();
  renderLatencyWarning();
  renderLatencyRecord();
  drawChart();
  applySettings(UI_DEFAULTS);
  flash('Reset to defaults. Click "Save settings" to keep them.');
};

// ---- Restore from backup (ZIP) ----
document.getElementById('restorebtn').onclick = async () => {
  const ok = confirm('Restore from a backup? Saved targets, settings and summaries in the backup will replace the current ones.');
  if (!ok) return;
  const res = await window.helpdesk.restoreBackup();
  if (res.log !== undefined && res.log !== null) {
    fullLog = res.log;
    renderLog();
  }
  const [s, targets, devs, snips] = await Promise.all([window.helpdesk.loadSettings(), window.helpdesk.loadTargets(), window.helpdesk.loadDevices(), window.helpdesk.loadSnippets()]);
  applySettings(s);
  batchBox.value = targets || '';
  devicesBox.value = devs || '';
  snippetsBox.value = snips || '';
  flash(res.message);
};

// ---- Common-port scan for the host in the port-check box ----
document.getElementById('scanbtn').onclick = () =>
  run(`Scanning common ports on ${hostInput.value}`, () => window.helpdesk.scanCommon(hostInput.value));

// ---- Settings import / export (JSON) ----
document.getElementById('exportsettings').onclick = async () => {
  flash(await window.helpdesk.exportSettings(readSettings()));
};

document.getElementById('importsettings').onclick = async () => {
  const res = await window.helpdesk.importSettings();
  if (res.settings) applySettings(res.settings);
  flash(res.message);
};

// ---- Status board for the saved target list ----
const boardStates = new Map(); // host -> OPEN | CLOSED | INVALID | DNS FAIL

function hostsFromBatch() {
  const names = [];
  for (const raw of batchBox.value.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const name = line.split(/[:@#]/)[0].trim();
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

function updateBoardFromText(text) {
  for (const line of String(text).split('\n')) {
    const m = /^(OPEN|CLOSED|INVALID|DNS FAIL)\s+(\S+)/.exec(line.trim());
    if (m) boardStates.set(m[2].split(':')[0], m[1]);
  }
  renderBoard();
}

function renderBoard() {
  const el = document.getElementById('board');
  if (!el) return;
  const names = hostsFromBatch();
  el.replaceChildren();
  if (names.length === 0) {
    el.textContent = 'Saved targets will appear here as tiles.';
    el.style.color = '#8b949e';
    return;
  }
  const colors = { OPEN: '#2ea043', CLOSED: '#da3633', 'DNS FAIL': '#9e6a03', INVALID: '#6e7681' };
  for (const name of names) {
    const st = boardStates.get(name) || 'not checked';
    const tile = document.createElement('div');
    tile.style.cssText = 'border-radius:6px;padding:8px 10px;font-size:12px;color:#fff;min-width:120px;background:' +
      (colors[st] || '#30363d');
    const title = document.createElement('div');
    title.style.fontWeight = 'bold';
    title.textContent = name;
    const label = document.createElement('div');
    label.textContent = st;
    tile.append(title, label);
    el.appendChild(tile);
  }
}

batchBox.addEventListener('input', renderBoard);
renderBoard();


// Tool finder: hides tool rows that do not match the typed words. Ctrl/Cmd+K focuses it, Esc clears it.
const toolFilter = document.getElementById('toolfilter');
const toolRows = [...document.querySelectorAll('.row')].map(row => ({
  row,
  text: [row.textContent, ...[...row.querySelectorAll('input, textarea')].map(i => i.placeholder || ''),
    ...[...row.querySelectorAll('option')].map(o => o.textContent)].join(' ').toLowerCase().replace(/\s+/g, ' ')
}));

function applyToolFilter() {
  const words = toolFilter.value.toLowerCase().split(/\s+/).filter(Boolean);
  for (const { row, text } of toolRows) row.classList.toggle('hidden', !words.every(w => text.includes(w)));
}

toolFilter.addEventListener('input', applyToolFilter);
toolFilter.addEventListener('keydown', e => { if (e.key === 'Escape') { toolFilter.value = ''; applyToolFilter(); } });
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); toolFilter.focus(); toolFilter.select(); }
});


document.getElementById('historybtn').onclick = () => {
  const h = historyItems[Number(historySel.value)];
  if (h) { out.textContent = h.text; status.textContent = `Showing result from ${h.time}.`; }
};

document.getElementById('historyclear').onclick = () => {
  historyItems.length = 0;
  historySel.replaceChildren();
  status.textContent = 'History cleared.';
};
