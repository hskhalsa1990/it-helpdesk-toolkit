const { app, BrowserWindow, ipcMain, dialog, Notification, session } = require('electron');
const os = require('os');
const net = require('net');
const fs = require('fs');
const dns = require('dns').promises;
const path = require('path');
const https = require('https');
const { createStoredZip, parseZip, isAllowedBackupName } = require('./zip');
const tls = require('tls');
const { parseTargetLine, summarizeResults, classifyHttpStatus, resultsToCsv, formatDnsRecords, formatCertExpiry, logToJson, hostsForSubnet, ipToInt, buildDailySummary, sanitizeSettings, retryUntil, COMMON_PORTS, formatPortScan, HOST_RE, buildMagicPacket, formatReverseDns, subnetInfo, formatSubnetInfo, generatePassword, traceCommand, latencyStats, formatLatencyStats, formatChecksumResult, portLookup, convertTimestamp, formatTimestamp, formatEmailAuth, parseDevices, findDevices, formatDevices, formatInterfaces, passwordStrength, formatPasswordStrength, convertText, decodeJwt, formatJwt, normalizeUrl, resolveLocation, formatRedirectChain, formatResolverCompare, parseZoneInput, formatZoneTimes, WORLD_ZONES, classifyIp, formatIpClass, parseTransfer, formatTransfer, buildTicketNote, parseSnippets, findSnippets, formatSnippetResult, formatRdapDomain, formatTimings, parseHostsFile, formatHostsFile, formatProxyInfo, parseSla, formatSla, formatSpeedTest } = require('./checks');
const http = require('http');
const dgram = require('dgram');
const crypto = require('crypto');
const { execFile } = require('child_process');

const GB = 2 ** 30;
const fmtGB = n => (n / GB).toFixed(1);

function ipv4Addresses() {
  return Object.entries(os.networkInterfaces()).flatMap(([name, list]) =>
    (list || [])
      .filter(a => a.family === 'IPv4' && !a.internal)
      .map(a => `${name}: ${a.address}`));
}

function lookupWithTimeout(host, timeoutMs = 5000) {
  return Promise.race([
    dns.lookup(host),
    new Promise((_, reject) =>
      setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' })), timeoutMs))
  ]);
}

function tcpCheck(host, port, timeoutMs = 3000) {
  return new Promise(resolve => {
    const start = Date.now();
    const sock = net.connect({ host, port });
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => {
      const ms = Date.now() - start;
      sock.destroy();
      resolve({ ok: true, ms });
    });
    sock.once('timeout', () => { sock.destroy(); resolve({ ok: false, reason: 'timeout' }); });
    sock.once('error', err => resolve({ ok: false, reason: err.code }));
  });
}

ipcMain.handle('system-info', async () => {
  let disk = 'Unknown';
  try {
    const s = await fs.promises.statfs(os.homedir());
    disk = `${fmtGB(s.bavail * s.bsize)} / ${fmtGB(s.blocks * s.bsize)}`;
  } catch { /* leave as Unknown */ }

  const up = os.uptime();
  const d = Math.floor(up / 86400);
  const h = Math.floor((up % 86400) / 3600);
  const m = Math.floor((up % 3600) / 60);
  const cpus = os.cpus();

  return {
    Computer: os.hostname(),
    OS: `${os.type()} ${os.release()} (${os.arch()})`,
    CPU: `${cpus[0]?.model ?? 'Unknown'} × ${cpus.length}`,
    'RAM free / total (GB)': `${fmtGB(os.freemem())} / ${fmtGB(os.totalmem())}`,
    'Disk free / total (GB)': disk,
    Uptime: `${d}d ${h}h ${m}m`,
    'IPv4 addresses': ipv4Addresses().join(', ') || 'None found'
  };
});

ipcMain.handle('network-check', async () => {
  const lines = [];
  try {
    const { address } = await lookupWithTimeout('github.com');
    lines.push(`DNS OK: github.com → ${address}`);
  } catch (err) {
    lines.push(`DNS failed: ${err.code}`);
  }

  const targets = [
    ['Cloudflare DNS', '1.1.1.1', 443],
    ['Google DNS', '8.8.8.8', 443],
    ['GitHub', 'github.com', 443]
  ];
  for (const [name, host, port] of targets) {
    const r = await tcpCheck(host, port);
    lines.push(r.ok
      ? `${name} (${host}:${port}): OK, ${r.ms} ms`
      : `${name} (${host}:${port}): unreachable (${r.reason})`);
  }
  return lines.join('\n');
});

ipcMain.handle('port-check', async (_e, host, port) => {
  if (typeof host !== 'string' || !HOST_RE.test(host.trim())) {
    return 'Invalid host name.';
  }
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) {
    return 'Port must be a number from 1 to 65535.';
  }
  const r = await tcpCheck(host.trim(), p);
  return r.ok
    ? `OPEN: ${host.trim()}:${p} accepted a connection in ${r.ms} ms`
    : `CLOSED or filtered: ${host.trim()}:${p} (${r.reason})`;
});

ipcMain.handle('export-report', async (_e, text, format = 'txt') => {
  if (typeof text !== 'string' || !text.trim()) return 'Nothing to save.';
  if (format === true) format = 'csv'; // backward compatibility
  if (!['txt', 'csv', 'json'].includes(format)) format = 'txt';
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const ext = format;
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: `helpdesk-report-${stamp}.${ext}`,
    filters: [{ name: ext.toUpperCase(), extensions: [ext] }]
  });
  if (canceled || !filePath) return 'Save cancelled.';
  const body = format === 'csv' ? resultsToCsv(text) : format === 'json' ? logToJson(text) : text;
  await fs.promises.writeFile(filePath, body, 'utf8');
  return `Saved: ${filePath}`;
});

ipcMain.handle('batch-check', async (_e, text, timeoutSec, retries) => {
  if (typeof text !== 'string') return 'No targets given.';
  const timeoutMs = Math.min(Math.max(Number(timeoutSec) || 3, 1), 30) * 1000;
  const entries = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, 50);
  if (entries.length === 0) return 'Enter one host:port per line (max 50).';

  const results = await Promise.all(entries.map(async line => {
    const parsed = parseTargetLine(line);
    if (!parsed) return `INVALID   ${line}`;
    const { host, port } = parsed;
    const tag = parsed.label ? `  [${parsed.label}]` : '';
    let ip = '';
    if (!net.isIP(host)) {
      try {
        ip = (await lookupWithTimeout(host)).address;
      } catch (err) {
        return `DNS FAIL  ${host}:${port}  (${err.code})${tag}`;
      }
    } else {
      ip = host;
    }
    const r = await retryUntil(() => tcpCheck(host, port, timeoutMs), retries);
    const where = ip !== host ? `${host} [${ip}]:${port}` : `${host}:${port}`;
    return (r.ok
      ? `OPEN      ${where}  (${r.ms} ms)`
      : `CLOSED    ${where}  (${r.reason})`) + tag;
  }));
  const summary = summarizeResults(results.join('\n'));
  const stamp = `Checked at ${new Date().toLocaleString('sv-SE')}`;
  return [stamp, summary, ...results].filter(Boolean).join('\n');
});

ipcMain.handle('notify', (_e, title, body) => {
  if (typeof title !== 'string' || typeof body !== 'string') return false;
  if (!Notification.isSupported()) return false;
  new Notification({ title: title.slice(0, 120), body: body.slice(0, 300) }).show();
  return true;
});

const targetsFile = () => path.join(app.getPath('userData'), 'targets.txt');

ipcMain.handle('load-targets', async () => {
  try {
    return await fs.promises.readFile(targetsFile(), 'utf8');
  } catch {
    return '';
  }
});

ipcMain.handle('save-targets', async (_e, text) => {
  if (typeof text !== 'string') return 'Nothing to save.';
  await fs.promises.mkdir(app.getPath('userData'), { recursive: true });
  await fs.promises.writeFile(targetsFile(), text.slice(0, 10000), 'utf8');
  return 'Targets saved.';
});

function httpCheck(urlStr, timeoutMs = 10000) {
  return new Promise(resolve => {
    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return resolve({ ok: false, reason: 'Invalid URL' });
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return resolve({ ok: false, reason: 'Only http:// and https:// are supported' });
    }
    const lib = url.protocol === 'https:' ? https : http;
    const start = Date.now();
    const req = lib.request(url, { method: 'GET', timeout: timeoutMs }, res => {
      const ms = Date.now() - start;
      res.resume();
      resolve({ ok: true, status: res.statusCode, ms, final: res.headers.location || null });
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, reason: 'timeout' }); });
    req.on('error', err => resolve({ ok: false, reason: err.code || err.message }));
    req.end();
  });
}

ipcMain.handle('http-check', async (_e, urlStr) => {
  if (typeof urlStr !== 'string' || !urlStr.trim()) return 'Enter a URL, e.g. https://example.com';
  const r = await httpCheck(urlStr.trim());
  const at = `[${new Date().toLocaleString('sv-SE')}] `;
  if (!r.ok) return at + `FAILED: ${urlStr.trim()} (${r.reason})`;
  const kind = classifyHttpStatus(r.status);
  const redirect = r.final ? `  redirects to ${r.final}` : '';
  return at + `${kind} ${r.status}: ${urlStr.trim()} (${r.ms} ms)${redirect}`;
});

async function lookupRecords(host) {
  const run = async (type, fn) => {
    try {
      return { type, values: await fn() };
    } catch (err) {
      return { type, error: err.code || err.message };
    }
  };
  return Promise.all([
    run('A', () => dns.resolve4(host)),
    run('MX', async () => (await dns.resolveMx(host)).map(r => `${r.priority} ${r.exchange}`)),
    run('TXT', async () => (await dns.resolveTxt(host)).map(chunks => chunks.join(''))),
  ]);
}

ipcMain.handle('dns-records', async (_e, host) => {
  if (typeof host !== 'string' || !HOST_RE.test(host.trim())) {
    return 'Invalid host name.';
  }
  const h = host.trim();
  const entries = await lookupRecords(h);
  return formatDnsRecords(h, entries);
});

ipcMain.handle('reverse-dns', async (_e, ip) => {
  const v = typeof ip === 'string' ? ip.trim() : '';
  if (!net.isIP(v)) return 'Enter a valid IPv4 or IPv6 address.';
  try {
    return formatReverseDns(v, await dns.reverse(v));
  } catch (err) {
    return formatReverseDns(v, null, err.code || err.message);
  }
});

function wakeMac(mac) {
  const packet = buildMagicPacket(mac);
  if (!packet) return 'Enter a valid MAC address, e.g. AA:BB:CC:DD:EE:FF.';
  return new Promise(resolve => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', err => { sock.close(); resolve(`Wake-on-LAN failed: ${err.code || err.message}`); });
    sock.bind(() => {
      sock.setBroadcast(true);
      sock.send(packet, 9, '255.255.255.255', err => {
        sock.close();
        resolve(err ? `Wake-on-LAN failed: ${err.code || err.message}`
          : 'Magic packet sent. The device wakes only if Wake-on-LAN is enabled and it is on the same network.');
      });
    });
  });
}

ipcMain.handle('wake-on-lan', async (_e, mac) => wakeMac(mac));

ipcMain.handle('subnet-calc', (_e, text) => formatSubnetInfo(subnetInfo(text)));

ipcMain.handle('gen-password', (_e, length) =>
  generatePassword(length, max => crypto.randomInt(max)) || 'Length must be a whole number from 8 to 64.');

ipcMain.handle('traceroute', (_e, host) => {
  const spec = traceCommand(process.platform, host, net.isIP);
  if (!spec) return 'Enter a valid host name or IP address.';
  return new Promise(resolve => {
    execFile(spec.cmd, spec.args, { timeout: 60000, windowsHide: true, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (err && err.code === 'ENOENT') return resolve(`The "${spec.cmd}" command is not installed on this machine.`);
      const text = String(stdout || '').trim() || String(stderr || '').trim();
      if (err && err.killed) return resolve(`${text}\n\nStopped after 60 seconds.`.trim());
      resolve(text || (err ? `Traceroute failed: ${err.code || err.message}` : 'No output.'));
    });
  });
});

ipcMain.handle('latency-test', async (_e, text, timeoutSec) => {
  const t = parseTargetLine(typeof text === 'string' ? text : '');
  if (!t) return 'Enter host or host:port (port defaults to 443).';
  const timeoutMs = Math.min(30, Math.max(1, Number(timeoutSec) || 3)) * 1000;
  const samples = [];
  for (let i = 0; i < 10; i++) {
    const r = await tcpCheck(t.host, t.port, timeoutMs);
    samples.push(r.ok ? r.ms : null);
    if (i < 9) await new Promise(res => setTimeout(res, 200));
  }
  return formatLatencyStats(`${t.host}:${t.port}`, latencyStats(samples));
});

ipcMain.handle('public-ip', () => new Promise(resolve => {
  const req = https.get('https://api.ipify.org', { timeout: 5000 }, res => {
    let body = '';
    res.setEncoding('utf8');
    res.on('data', c => { if (body.length < 100) body += c; });
    res.on('end', () => {
      const ip = body.trim();
      resolve(res.statusCode === 200 && net.isIP(ip)
        ? `Public IP address: ${ip}\n(looked up through api.ipify.org)`
        : `Could not read a public IP address (HTTP ${res.statusCode}).`);
    });
  });
  req.on('timeout', () => { req.destroy(); resolve('Public IP lookup timed out. Check the internet connection.'); });
  req.on('error', err => resolve(`Public IP lookup failed: ${err.code || err.message}`));
}));

ipcMain.handle('file-checksum', async (_e, expected) => {
  const { canceled, filePaths } = await dialog.showOpenDialog({ title: 'Choose a file to checksum', properties: ['openFile'] });
  if (canceled || !filePaths || !filePaths[0]) return 'Canceled.';
  const file = filePaths[0];
  try {
    const hash = crypto.createHash('sha256');
    let size = 0;
    await new Promise((resolve, reject) => {
      const stream = fs.createReadStream(file);
      stream.on('data', chunk => { size += chunk.length; hash.update(chunk); });
      stream.once('error', reject);
      stream.once('end', resolve);
    });
    return formatChecksumResult(path.basename(file), size, hash.digest('hex'), typeof expected === 'string' ? expected.slice(0, 200) : '');
  } catch (err) {
    return `Could not read the file: ${err.code || err.message}`;
  }
});

ipcMain.handle('port-lookup', (_e, q) => portLookup(typeof q === 'string' ? q.slice(0, 100) : ''));

ipcMain.handle('convert-time', (_e, text) => formatTimestamp(convertTimestamp(typeof text === 'string' ? text.slice(0, 100) : '')));

ipcMain.handle('email-dns', async (_e, domain) => {
  if (typeof domain !== 'string' || !HOST_RE.test(domain.trim())) return 'Enter a valid domain, e.g. example.com.';
  const d = domain.trim();
  const attempt = async fn => {
    try {
      return { values: await Promise.race([fn(), new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' })), 5000))]) };
    } catch (err) {
      return { error: err.code || err.message };
    }
  };
  const txt = h => async () => (await dns.resolveTxt(h)).map(chunks => chunks.join(''));
  const [mx, spf, dmarc] = await Promise.all([
    attempt(async () => (await dns.resolveMx(d)).sort((a, b) => a.priority - b.priority).map(r => `${r.priority} ${r.exchange}`)),
    attempt(txt(d)),
    attempt(txt(`_dmarc.${d}`))
  ]);
  return formatEmailAuth(d, mx, spf, dmarc);
});

ipcMain.handle('dns-servers', () => {
  const list = dns.getServers();
  return list.length ? `DNS servers used by this app:\n${list.map(s => `  ${s}`).join('\n')}` : 'No DNS servers are configured.';
});

const devicesFile = () => path.join(app.getPath('userData'), 'devices.txt');

ipcMain.handle('load-devices', async () => {
  try { return await fs.promises.readFile(devicesFile(), 'utf8'); } catch { return ''; }
});

ipcMain.handle('save-devices', async (_e, text) => {
  if (typeof text !== 'string') return 'Nothing to save.';
  const { devices, errors } = parseDevices(text);
  await fs.promises.mkdir(app.getPath('userData'), { recursive: true });
  await fs.promises.writeFile(devicesFile(), text.slice(0, 20000), 'utf8');
  return `Saved ${devices.length} device${devices.length === 1 ? '' : 's'}.` + (errors.length ? `\n\nProblems:\n${errors.join('\n')}` : '');
});

ipcMain.handle('find-device', (_e, text, query) => {
  const { devices, errors } = parseDevices(typeof text === 'string' ? text : '');
  if (typeof query !== 'string' || !query.trim()) return formatDevices(devices, errors);
  const hits = findDevices(devices, query.slice(0, 100));
  return hits.length ? formatDevices(hits) : `No device matches "${query.trim().slice(0, 100)}".`;
});

ipcMain.handle('wake-device', async (_e, text, query) => {
  const { devices } = parseDevices(typeof text === 'string' ? text : '');
  const hits = findDevices(devices, typeof query === 'string' ? query.slice(0, 100) : '');
  if (hits.length === 0) return 'No device matches that name.';
  if (hits.length > 1) return `More than one device matches (${hits.map(d => d.name).join(', ')}). Type more of the name.`;
  if (!hits[0].mac) return `${hits[0].name} has no MAC address saved.`;
  return `${hits[0].name}: ${await wakeMac(hits[0].mac)}`;
});

ipcMain.handle('interfaces', () => formatInterfaces(os.networkInterfaces()));

ipcMain.handle('password-strength', (_e, pw) =>
  formatPasswordStrength(passwordStrength(typeof pw === 'string' ? pw.slice(0, 200) : '')));

ipcMain.handle('convert-text', (_e, mode, text) => {
  const r = convertText(mode, typeof text === 'string' ? text.slice(0, 100000) : '');
  return r.ok ? r.text : r.error;
});

ipcMain.handle('decode-jwt', (_e, token) => formatJwt(decodeJwt(typeof token === 'string' ? token.slice(0, 20000) : '')));

function headOnce(url, timeoutMs) {
  return new Promise(resolve => {
    const lib = url.startsWith('https:') ? https : http;
    const req = lib.request(url, { method: 'HEAD', timeout: timeoutMs, headers: { 'User-Agent': 'it-helpdesk-toolkit' } }, res => {
      res.resume();
      resolve({ status: res.statusCode, location: res.headers.location, server: res.headers.server, contentType: res.headers['content-type'] });
    });
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timed out' }); });
    req.on('error', err => resolve({ error: err.code || err.message }));
    req.end();
  });
}

ipcMain.handle('trace-redirects', async (_e, text) => {
  let url = normalizeUrl(typeof text === 'string' ? text.slice(0, 2000) : '');
  if (!url) return 'Enter a web address such as example.com or https://example.com/page.';
  const hops = [];
  const seen = new Set();
  for (let i = 0; i < 10; i++) {
    if (seen.has(url)) return formatRedirectChain(hops, 'Stopped: redirect loop detected.');
    seen.add(url);
    const r = await headOnce(url, 8000);
    hops.push({ url, ...r });
    if (r.error || !(r.status >= 300 && r.status < 400 && r.location)) return formatRedirectChain(hops);
    const next = resolveLocation(url, r.location);
    if (!next) return formatRedirectChain(hops, 'Stopped: the redirect target is not a valid web address.');
    url = next;
  }
  return formatRedirectChain(hops, 'Stopped after 10 redirects.');
});

ipcMain.handle('compare-resolvers', async (_e, host) => {
  const h = typeof host === 'string' ? host.trim() : '';
  if (!HOST_RE.test(h) || net.isIP(h)) return 'Enter a host name such as example.com.';
  const servers = [['Google', '8.8.8.8'], ['Cloudflare', '1.1.1.1'], ['Quad9', '9.9.9.9']];
  const results = await Promise.all(servers.map(async ([name, server]) => {
    const resolver = new dns.Resolver({ timeout: 4000, tries: 1 });
    resolver.setServers([server]);
    try { return { name, server, values: await resolver.resolve4(h) }; }
    catch (err) { return { name, server, error: err.code || err.message }; }
  }));
  return formatResolverCompare(h, results);
});

ipcMain.handle('zone-convert', (_e, text) => {
  const local = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return formatZoneTimes(parseZoneInput(typeof text === 'string' ? text.slice(0, 100) : '', local), [local, ...WORLD_ZONES]);
});

ipcMain.handle('classify-ip', (_e, ip) => formatIpClass(classifyIp(typeof ip === 'string' ? ip.slice(0, 100) : '')));

ipcMain.handle('transfer-time', (_e, text) => formatTransfer(parseTransfer(typeof text === 'string' ? text.slice(0, 100) : '')));

ipcMain.handle('ticket-note', (_e, fields) => {
  const f = fields && typeof fields === 'object' ? fields : {};
  const cap = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
  return buildTicketNote({ user: cap(f.user, 200), device: cap(f.device, 200), issue: cap(f.issue, 2000), steps: cap(f.steps, 5000),
    outcome: cap(f.outcome, 2000), followUp: cap(f.followUp, 1000), attachment: cap(f.attachment, 20000) })
    || 'Fill in at least one field to build a note.';
});

const snippetsFile = () => path.join(app.getPath('userData'), 'snippets.txt');

ipcMain.handle('load-snippets', async () => {
  try { return await fs.promises.readFile(snippetsFile(), 'utf8'); } catch { return ''; }
});

ipcMain.handle('save-snippets', async (_e, text) => {
  if (typeof text !== 'string') return 'Nothing to save.';
  await fs.promises.mkdir(app.getPath('userData'), { recursive: true });
  await fs.promises.writeFile(snippetsFile(), text.slice(0, 100000), 'utf8');
  const n = parseSnippets(text).length;
  return `Saved ${n} repl${n === 1 ? 'y' : 'ies'}.`;
});

ipcMain.handle('find-snippet', (_e, text, query) => {
  const q = typeof query === 'string' ? query.slice(0, 100) : '';
  return formatSnippetResult(findSnippets(parseSnippets(typeof text === 'string' ? text : ''), q), q);
});

function getJson(url, hops = 0) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 10000, headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'it-helpdesk-toolkit' } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (hops >= 5) return reject(Object.assign(new Error('too many redirects'), { code: 'EREDIRECT' }));
        let next;
        try { next = new URL(res.headers.location, url); } catch { return reject(new Error('bad redirect')); }
        if (next.protocol !== 'https:') return reject(Object.assign(new Error('insecure redirect'), { code: 'EINSECURE' }));
        return resolve(getJson(next.href, hops + 1));
      }
      let body = '';
      res.setEncoding('utf8');
      res.on('data', c => { if (body.length < 2e6) body += c; });
      res.on('end', () => {
        if (res.statusCode === 404) return reject(Object.assign(new Error('not found'), { code: 'NOTFOUND' }));
        if (res.statusCode !== 200) return reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { code: `HTTP${res.statusCode}` }));
        try { resolve(JSON.parse(body)); } catch { reject(new Error('invalid response')); }
      });
    });
    req.on('timeout', () => { req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })); });
    req.on('error', reject);
  });
}

ipcMain.handle('domain-info', async (_e, domain) => {
  const d = typeof domain === 'string' ? domain.trim().toLowerCase() : '';
  if (!HOST_RE.test(d) || net.isIP(d) || !d.includes('.')) return 'Enter a registered domain name such as example.com.';
  try {
    return formatRdapDomain(await getJson(`https://rdap.org/domain/${encodeURIComponent(d)}`));
  } catch (err) {
    if (err.code === 'NOTFOUND') return `No registration found for ${d}. It may be unregistered, or its registry may not support RDAP.`;
    return `Domain lookup failed: ${err.code || err.message}`;
  }
});

ipcMain.handle('request-timing', (_e, text) => new Promise(resolve => {
  const url = normalizeUrl(typeof text === 'string' ? text.slice(0, 2000) : '');
  if (!url) return resolve(formatTimings(null));
  const lib = url.startsWith('https:') ? https : http;
  const start = process.hrtime.bigint();
  const now = () => Number(process.hrtime.bigint() - start) / 1e6;
  const t = { url, lookup: null, connect: null, secureConnect: null, firstByte: null, end: null, status: 0, bytes: 0, truncated: false, address: '' };
  let done = false;
  const finish = msg => { if (!done) { done = true; resolve(msg); } };
  const req = lib.get(url, { agent: false, timeout: 15000, headers: { 'User-Agent': 'it-helpdesk-toolkit', 'Accept-Encoding': 'identity' } }, res => {
    t.firstByte = now();
    t.status = res.statusCode;
    res.on('data', c => {
      t.bytes += c.length;
      if (t.bytes >= 1e6 && !t.truncated) { t.truncated = true; t.end = now(); res.destroy(); finish(formatTimings(t)); }
    });
    res.on('end', () => { t.end = now(); finish(formatTimings(t)); });
    res.on('error', () => { if (t.end === null) t.end = now(); finish(formatTimings(t)); });
  });
  req.on('socket', s => {
    s.on('lookup', (_err, address) => { t.lookup = now(); t.address = address || ''; });
    s.on('connect', () => { t.connect = now(); });
    s.on('secureConnect', () => { t.secureConnect = now(); });
  });
  req.on('timeout', () => { req.destroy(); finish('The request timed out after 15 seconds.'); });
  req.on('error', err => finish(`Request failed: ${err.code || err.message}`));
}));

ipcMain.handle('hosts-file', async () => {
  const file = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts') : '/etc/hosts';
  try {
    return formatHostsFile(parseHostsFile(await fs.promises.readFile(file, 'utf8')), file);
  } catch (err) {
    return `Could not read ${file}: ${err.code || err.message}`;
  }
});

ipcMain.handle('proxy-info', async () => {
  let resolved = '';
  try { resolved = await session.defaultSession.resolveProxy('https://example.com'); } catch { /* leave unknown */ }
  return formatProxyInfo(process.env, resolved);
});

ipcMain.handle('sla-due', (_e, text) => {
  const local = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return formatSla(parseSla(typeof text === 'string' ? text.slice(0, 120) : '', local));
});

ipcMain.handle('speed-test', () => new Promise(resolve => {
  const host = 'speed.cloudflare.com';
  const limitMs = 15000;
  const start = process.hrtime.bigint();
  const now = () => Number(process.hrtime.bigint() - start) / 1e6;
  const r = { bytes: 0, ms: 0, ttfbMs: null, complete: false, host };
  let firstAt = null;
  let done = false;
  const finish = msg => { if (!done) { done = true; clearTimeout(timer); resolve(msg); } };
  const result = () => { r.ms = firstAt === null ? 0 : now() - firstAt; return formatSpeedTest(r); };
  const req = https.get(`https://${host}/__down?bytes=25000000`, { agent: false, headers: { 'User-Agent': 'it-helpdesk-toolkit', 'Accept-Encoding': 'identity' } }, res => {
    if (res.statusCode !== 200) { res.resume(); return finish(`Speed test server answered HTTP ${res.statusCode}.`); }
    r.ttfbMs = now();
    res.on('data', c => { if (firstAt === null) firstAt = now(); r.bytes += c.length; });
    res.on('end', () => { r.complete = true; finish(result()); });
    res.on('error', () => finish(result()));
  });
  const timer = setTimeout(() => { req.destroy(); finish(result()); }, limitMs);
  req.on('error', err => finish(r.bytes ? result() : `Speed test failed: ${err.code || err.message}`));
}));

function certCheck(host, port, timeoutMs = 5000) {
  return new Promise(resolve => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false });
    sock.setTimeout(timeoutMs);
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate();
      sock.end();
      resolve({ ok: true, validTo: cert && cert.valid_to });
    });
    sock.once('timeout', () => { sock.destroy(); resolve({ ok: false, reason: 'timeout' }); });
    sock.once('error', err => resolve({ ok: false, reason: err.code || err.message }));
  });
}

ipcMain.handle('ssl-check', async (_e, input) => {
  const parsed = typeof input === 'string' ? parseTargetLine(input) : null;
  if (!parsed) return 'Enter a host, e.g. example.com or example.com:8443';
  const { host, port } = parsed;
  const r = await certCheck(host, port);
  if (!r.ok) return `SSL FAILED ${host}:${port} (${r.reason})`;
  return formatCertExpiry(host, port, r.validTo);
});

const logFile = () => path.join(app.getPath('userData'), 'monitor-log.txt');

ipcMain.handle('load-log', async () => {
  try {
    return await fs.promises.readFile(logFile(), 'utf8');
  } catch {
    return '';
  }
});

ipcMain.handle('save-log', async (_e, text) => {
  if (typeof text !== 'string') return 'Nothing to save.';
  await fs.promises.mkdir(app.getPath('userData'), { recursive: true });
  await fs.promises.writeFile(logFile(), text.slice(0, 200000), 'utf8');
  return 'Monitor log saved locally.';
});

ipcMain.handle('save-png', async (_e, dataUrl) => {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/png;base64,')) {
    return 'No graph image to save.';
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: `latency-graph-${stamp}.png`,
    filters: [{ name: 'PNG', extensions: ['png'] }]
  });
  if (canceled || !filePath) return 'Save cancelled.';
  const base64 = dataUrl.slice('data:image/png;base64,'.length);
  await fs.promises.writeFile(filePath, Buffer.from(base64, 'base64'));
  return `Saved: ${filePath}`;
});

ipcMain.handle('discover-devices', async () => {
  const addrs = Object.values(os.networkInterfaces()).flat()
    .filter(a => a && a.family === 'IPv4' && !a.internal);
  if (addrs.length === 0) return 'No active IPv4 network found.';
  const local = addrs[0];
  const hosts = hostsForSubnet(local.address, local.netmask);
  const ports = [22, 80, 443, 445, 3389];
  const found = [];
  let next = 0;

  const worker = async () => {
    while (next < hosts.length) {
      const host = hosts[next++];
      const results = await Promise.all(ports.map(p => tcpCheck(host, p, 500)));
      const open = ports.filter((_, i) => results[i].ok);
      if (open.length) found.push({ host, open });
    }
  };
  await Promise.all(Array.from({ length: 32 }, worker));

  found.sort((a, b) => ipToInt(a.host) - ipToInt(b.host));
  const lines = [
    `Scanned ${hosts.length} addresses on ${local.address}/${local.netmask}.`,
    `Found ${found.length} device(s) with open ports.`
  ];
  for (const f of found) lines.push(`${f.host}  open: ${f.open.join(', ')}`);
  return lines.join('\n');
});

ipcMain.handle('build-summary', (_e, targets, logText, day) => {
  if (!Array.isArray(targets)) targets = [];
  const clean = targets
    .filter(t => t && typeof t.name === 'string')
    .map(t => ({ name: String(t.name).slice(0, 200), up: Number(t.up) || 0, total: Number(t.total) || 0 }));
  const date = /^\d{4}-\d{2}-\d{2}$/.test(day) ? day : new Date().toLocaleDateString('sv-SE');
  return buildDailySummary(date, clean, typeof logText === 'string' ? logText : '');
});

ipcMain.handle('save-summary-auto', async (_e, day, text) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || typeof text !== 'string') return 'Invalid summary.';
  const dir = path.join(app.getPath('userData'), 'summaries');
  await fs.promises.mkdir(dir, { recursive: true });
  const file = path.join(dir, `summary-${day}.txt`);
  await fs.promises.writeFile(file, text, 'utf8');
  return `Daily summary saved: ${file}`;
});

const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');

ipcMain.handle('load-settings', async () => {
  try {
    return sanitizeSettings(JSON.parse(await fs.promises.readFile(settingsFile(), 'utf8')));
  } catch {
    return sanitizeSettings(null);
  }
});

ipcMain.handle('save-settings', async (_e, raw) => {
  const clean = sanitizeSettings(raw);
  await fs.promises.mkdir(app.getPath('userData'), { recursive: true });
  await fs.promises.writeFile(settingsFile(), JSON.stringify(clean, null, 2), 'utf8');
  return 'Settings saved.';
});

ipcMain.handle('export-backup', async (_e, logText) => {
  const dataDir = app.getPath('userData');
  const entries = [{ name: 'monitor-log.txt', data: typeof logText === 'string' ? logText : '' }];
  for (const name of ['targets.txt', 'devices.txt', 'snippets.txt', 'settings.json']) {
    try {
      entries.push({ name, data: await fs.promises.readFile(path.join(dataDir, name)) });
    } catch { /* not saved yet */ }
  }
  const sumDir = path.join(dataDir, 'summaries');
  try {
    for (const f of await fs.promises.readdir(sumDir)) {
      if (f.endsWith('.txt')) {
        entries.push({ name: `summaries/${f}`, data: await fs.promises.readFile(path.join(sumDir, f)) });
      }
    }
  } catch { /* no summaries yet */ }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: `helpdesk-backup-${stamp}.zip`,
    filters: [{ name: 'ZIP', extensions: ['zip'] }]
  });
  if (canceled || !filePath) return 'Save cancelled.';
  await fs.promises.writeFile(filePath, createStoredZip(entries));
  return `Backup saved (${entries.length} files): ${filePath}`;
});

ipcMain.handle('restore-backup', async () => {
  const { canceled, filePaths } = await dialog.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'ZIP', extensions: ['zip'] }]
  });
  if (canceled || !filePaths || !filePaths[0]) return { message: 'Restore cancelled.' };

  const stat = await fs.promises.stat(filePaths[0]);
  if (stat.size > 20 * 1024 * 1024) return { message: 'Backup is too large (over 20 MB).' };

  const entries = parseZip(await fs.promises.readFile(filePaths[0]));
  const dataDir = app.getPath('userData');
  let restored = 0;
  let log = null;
  for (const e of entries) {
    if (!isAllowedBackupName(e.name)) continue;
    if (e.name === 'monitor-log.txt') { log = e.data.toString('utf8'); continue; }
    const target = path.join(dataDir, e.name);
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    await fs.promises.writeFile(target, e.data);
    restored++;
  }
  return { message: `Restored ${restored} file(s).`, log };
});

ipcMain.handle('scan-common', async (_e, host) => {
  if (typeof host !== 'string' || !HOST_RE.test(host.trim())) return 'Invalid host name.';
  const h = host.trim();
  const results = await Promise.all(COMMON_PORTS.map(async ([port, name]) => {
    const r = await tcpCheck(h, port, 2000);
    return { port, name, ok: r.ok };
  }));
  return formatPortScan(h, results);
});

ipcMain.handle('export-settings', async (_e, raw) => {
  const clean = sanitizeSettings(raw);
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: 'helpdesk-settings.json',
    filters: [{ name: 'JSON', extensions: ['json'] }]
  });
  if (canceled || !filePath) return 'Export cancelled.';
  await fs.promises.writeFile(filePath, JSON.stringify(clean, null, 2), 'utf8');
  return `Settings exported: ${filePath}`;
});

ipcMain.handle('import-settings', async () => {
  const { canceled, filePaths } = await dialog.showOpenDialog({
    properties: ['openFile'],
    filters: [{ name: 'JSON', extensions: ['json'] }]
  });
  if (canceled || !filePaths || !filePaths[0]) return { message: 'Import cancelled.' };
  const stat = await fs.promises.stat(filePaths[0]);
  if (stat.size > 64 * 1024) return { message: 'Settings file is too large.' };
  try {
    const parsed = JSON.parse(await fs.promises.readFile(filePaths[0], 'utf8'));
    return { message: 'Settings imported. Click "Save settings" to keep them.', settings: sanitizeSettings(parsed) };
  } catch {
    return { message: 'That file is not valid settings JSON.' };
  }
});

app.whenReady().then(() => {
  const win = new BrowserWindow({
    width: 800, height: 640, backgroundColor: '#0d1117',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      sandbox: true
    }
  });
  win.loadFile('index.html');
});

app.on('window-all-closed', () => app.quit());
