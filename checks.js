// Pure helpers with no Electron dependency, so they can be unit tested with `node --test`.

const HOST_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

// Parses "host", "host:port" (default port 443), optionally followed by "@seconds" for a
// per-target down-alert delay, e.g. "example.com:443@60". Returns null when invalid.
function parseTargetLine(line) {
  let text = String(line).trim();
  let label = null;
  const hash = text.indexOf('#');
  if (hash !== -1) {
    label = text.slice(hash + 1).trim() || null;
    text = text.slice(0, hash).trim();
  }
  let delay = null;
  const at = text.lastIndexOf('@');
  if (at !== -1) {
    const d = Number(text.slice(at + 1));
    if (!Number.isInteger(d) || d < 0 || d > 3600) return null;
    delay = d;
    text = text.slice(0, at).trim();
  }
  const idx = text.lastIndexOf(':');
  const rawHost = idx === -1 ? text : text.slice(0, idx);
  const rawPort = idx === -1 ? '443' : text.slice(idx + 1);
  const host = rawHost.trim();
  const port = Number(rawPort);
  if (!HOST_RE.test(host)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port, delay, label };
}

// Matches one result line produced by the batch check, e.g. "OPEN      example.com:443  (12 ms)".
const RESULT_LINE_RE = /^(OPEN|CLOSED|INVALID|DNS FAIL)\s+(\S+)/;

// Maps an HTTP status code to UP (2xx/3xx) or ERROR.
function classifyHttpStatus(code) {
  return code >= 200 && code < 400 ? 'UP' : 'ERROR';
}

// Counts OPEN / CLOSED / other results in batch output and returns a one-line summary.
function summarizeResults(text) {
  const counts = { OPEN: 0, CLOSED: 0, 'DNS FAIL': 0, INVALID: 0 };
  for (const line of String(text).split('\n')) {
    const m = RESULT_LINE_RE.exec(line);
    if (m) counts[m[1]]++;
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (total === 0) return '';
  return `Summary: ${total} checked, ${counts.OPEN} open, ${counts.CLOSED} closed, ` +
    `${counts['DNS FAIL']} DNS failures, ${counts.INVALID} invalid`;
}

// Converts batch result lines into CSV rows: status,target,detail.
function resultsToCsv(text) {
  const rows = ['status,target,detail,label'];
  const esc = v => `"${String(v).replace(/"/g, '""')}"`;
  for (const line of String(text).split('\n')) {
    // Device discovery lines: "192.168.1.10  open: 22, 80"
    const dev = /^(\d{1,3}(?:\.\d{1,3}){3})\s+open: (.+)$/.exec(line.trim());
    if (dev) {
      rows.push([esc('DEVICE'), esc(dev[1]), esc(`open ports: ${dev[2]}`), esc('')].join(','));
      continue;
    }
    const m = RESULT_LINE_RE.exec(line);
    if (!m) continue;
    // A trailing "[label]" is moved into its own column.
    const lab = /\s+\[([^\]]+)\]\s*$/.exec(line);
    const label = lab ? lab[1] : '';
    const body = lab ? line.slice(0, lab.index) : line;
    const status = m[1];
    const target = m[2];
    const detail = body.slice(m[0].length).trim().replace(/^\(|\)$/g, '');
    rows.push([esc(status), esc(target), esc(detail), esc(label)].join(','));
  }
  return rows.join('\n');
}

// Formats DNS lookup results into readable lines. Each entry is { type, values, error }.
function formatDnsRecords(host, entries) {
  const lines = [`DNS records for ${host}:`];
  for (const e of entries) {
    if (e.error) {
      lines.push(`${e.type}: ${e.error}`);
    } else if (!e.values || e.values.length === 0) {
      lines.push(`${e.type}: none`);
    } else {
      lines.push(`${e.type}: ${e.values.join(', ')}`);
    }
  }
  return lines.join('\n');
}

// Describes a certificate's remaining validity. validTo is the certificate's "valid_to" string.
function formatCertExpiry(host, port, validTo, now = new Date()) {
  const expires = new Date(validTo);
  if (!validTo || Number.isNaN(expires.getTime())) {
    return `SSL ${host}:${port}: could not read expiry date`;
  }
  const days = Math.floor((expires - now) / 86400000);
  const date = expires.toISOString().slice(0, 10);
  if (days < 0) return `EXPIRED ${host}:${port}: expired on ${date} (${-days} days ago)`;
  if (days <= 14) return `WARNING ${host}:${port}: expires on ${date} (${days} days left)`;
  return `OK ${host}:${port}: expires on ${date} (${days} days left)`;
}

// Converts "[time] message" log lines into a JSON array of { time, message } objects.
function logToJson(text) {
  const entries = [];
  for (const line of String(text).split('\n')) {
    const m = /^\[(.+?)\] (.*)$/.exec(line);
    if (m) entries.push({ time: m[1], message: m[2] });
  }
  return JSON.stringify(entries, null, 2);
}

function ipToInt(ip) {
  return ip.split('.').reduce((acc, o) => ((acc << 8) + Number(o)) >>> 0, 0);
}

function intToIp(n) {
  return [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
}

// Lists the usable host addresses of the local subnet. Limited to 256 addresses (a /24)
// so a discovery scan stays small and predictable.
function hostsForSubnet(address, netmask) {
  const ip = ipToInt(address);
  const mask = ipToInt(netmask);
  let bits = 0;
  for (let x = mask; x; x >>>= 1) bits += x & 1;
  let base;
  let size;
  if (bits < 24) {
    base = (ip & 0xffffff00) >>> 0;
    size = 256;
  } else {
    base = (ip & mask) >>> 0;
    size = 2 ** (32 - bits);
    if (size > 256) size = 256;
  }
  const hosts = [];
  for (let i = 1; i < size - 1; i++) hosts.push(intToIp(base + i));
  return hosts;
}

// Formats uptime as a percentage with one decimal place. Returns "no data" when total is 0.
function formatUptime(up, total) {
  if (!total) return 'no data';
  return `${((up / total) * 100).toFixed(1)}% (${up}/${total} checks up)`;
}

// Builds a plain-text daily summary from per-target uptime counts and the monitor log.
// targets: [{ name, up, total }]. logText: the monitor log as "[time] message" lines.
function buildDailySummary(dateStr, targets, logText) {
  const lines = [`Daily summary: ${dateStr}`, `Targets monitored: ${targets.length}`, ''];
  for (const t of targets) lines.push(`${t.name}: ${formatUptime(t.up, t.total)}`);
  const log = String(logText).split('\n').filter(l => /^\[.+?\] /.test(l));
  const changes = log.filter(l => / changed: /.test(l)).length;
  const alerts = log.filter(l => /HIGH LATENCY/.test(l)).length;
  lines.push('');
  lines.push(`State changes: ${changes}`);
  lines.push(`High latency alerts: ${alerts}`);
  lines.push(`Log entries: ${log.length}`);
  return lines.join('\n');
}

const DEFAULT_SETTINGS = { timeout: 3, interval: 30, latencyLimit: 300, notify: true, downDelay: 0, retries: 0, autoStart: false, logMax: 500, autoSummary: false, theme: 'dark' };

// True when a target has been down for at least delaySec seconds.
function downAlertDue(downSinceMs, nowMs, delaySec) {
  if (downSinceMs == null) return false;
  return nowMs - downSinceMs >= Math.max(0, delaySec) * 1000;
}

// Returns a safe settings object. Invalid or missing values fall back to defaults; numbers are clamped.
function sanitizeSettings(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  const int = (v, min, max, fallback) => {
    const n = Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
  };
  return {
    timeout: int(s.timeout, 1, 30, DEFAULT_SETTINGS.timeout),
    interval: int(s.interval, 5, 86400, DEFAULT_SETTINGS.interval),
    latencyLimit: int(s.latencyLimit, 0, 600000, DEFAULT_SETTINGS.latencyLimit),
    notify: typeof s.notify === 'boolean' ? s.notify : DEFAULT_SETTINGS.notify,
    downDelay: int(s.downDelay, 0, 3600, DEFAULT_SETTINGS.downDelay),
    retries: int(s.retries, 0, 5, DEFAULT_SETTINGS.retries),
    autoStart: typeof s.autoStart === 'boolean' ? s.autoStart : DEFAULT_SETTINGS.autoStart,
    logMax: int(s.logMax, 50, 5000, DEFAULT_SETTINGS.logMax),
    autoSummary: typeof s.autoSummary === 'boolean' ? s.autoSummary : DEFAULT_SETTINGS.autoSummary,
    theme: s.theme === 'light' ? 'light' : 'dark'
  };
}

// Calls fn up to (retries + 1) times, stopping at the first result whose .ok is true.
// Returns the last result.
async function retryUntil(fn, retries) {
  const max = Math.max(0, Math.min(5, Math.floor(Number(retries)) || 0));
  let last;
  for (let i = 0; i <= max; i++) {
    last = await fn();
    if (last && last.ok) return last;
  }
  return last;
}

// Returns only the log lines that contain the query (case-insensitive). Empty query returns all lines.
function filterLog(text, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return String(text);
  return String(text).split('\n').filter(l => l.toLowerCase().includes(q)).join('\n');
}

// Keeps only the newest maxEntries lines. The log is stored newest-first, one entry per line.
function pruneLog(text, maxEntries) {
  const lines = String(text).split('\n').filter(l => l.length > 0);
  return lines.slice(0, Math.max(0, maxEntries)).map(l => l + '\n').join('');
}

const COMMON_PORTS = [
  [21, 'FTP'], [22, 'SSH'], [25, 'SMTP'], [53, 'DNS'], [80, 'HTTP'], [110, 'POP3'],
  [143, 'IMAP'], [443, 'HTTPS'], [445, 'SMB'], [3306, 'MySQL'], [3389, 'RDP'],
  [5432, 'PostgreSQL'], [8080, 'HTTP-alt'], [8443, 'HTTPS-alt']
];

// Formats common-port scan results: results is [{ port, name, ok }] in the order given.
function formatPortScan(host, results) {
  const open = results.filter(r => r.ok);
  const lines = [`Common ports on ${host}: ${open.length} open of ${results.length}`];
  for (const r of results) {
    lines.push(`${r.ok ? 'OPEN  ' : 'closed'} ${String(r.port).padEnd(5)} ${r.name}`);
  }
  return lines.join('\n');
}

// Parses a MAC address ("AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff" or "aabbccddeeff") to 6 bytes, or null.
function parseMac(text) {
  const t = String(text).trim();
  if (!/^([0-9a-fA-F]{2}([:-]?)){5}[0-9a-fA-F]{2}$/.test(t)) return null;
  const sep = t.match(/[:-]/);
  if (sep && t.split(sep[0]).length !== 6) return null;
  if (sep && t.split(/[:-]/).length !== 6) return null;
  const hex = t.replace(/[:-]/g, '');
  if (hex.length !== 12) return null;
  return Buffer.from(hex, 'hex');
}

// Wake-on-LAN magic packet: 6 bytes of 0xFF followed by the MAC repeated 16 times (102 bytes).
function buildMagicPacket(mac) {
  const bytes = Buffer.isBuffer(mac) ? mac : parseMac(mac);
  if (!bytes || bytes.length !== 6) return null;
  return Buffer.concat([Buffer.alloc(6, 0xff), ...Array(16).fill(bytes)]);
}

// Formats a reverse DNS (PTR) result for an IPv4 or IPv6 address.
function formatReverseDns(ip, names, errCode) {
  if (errCode) return errCode === 'ENOTFOUND' ? `No PTR record for ${ip}.` : `Reverse lookup for ${ip} failed: ${errCode}`;
  if (!names || names.length === 0) return `No PTR record for ${ip}.`;
  return `Reverse DNS for ${ip}:\n` + names.map(n => `  ${n}`).join('\n');
}

// Subnet calculator for IPv4 CIDR input such as "192.168.1.130/26".
function subnetInfo(text) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(String(text).trim());
  if (!m) return null;
  const octets = m[1].split('.').map(Number);
  const bits = Number(m[2]);
  if (octets.some(o => o > 255) || bits > 32) return null;
  const ip = ((octets[0] * 16777216) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
  const maskInt = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const network = (ip & maskInt) >>> 0;
  const broadcast = (network | (~maskInt >>> 0)) >>> 0;
  const toIp = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const total = 2 ** (32 - bits);
  let usable, first, last;
  if (bits >= 31) { usable = bits === 32 ? 1 : 2; first = network; last = broadcast; }
  else { usable = total - 2; first = network + 1; last = broadcast - 1; }
  return { network: toIp(network), mask: toIp(maskInt), wildcard: toIp(~maskInt >>> 0), broadcast: toIp(broadcast),
    firstHost: toIp(first), lastHost: toIp(last), usableHosts: usable, prefix: bits };
}

function formatSubnetInfo(info) {
  if (!info) return 'Enter an IPv4 address with prefix length, e.g. 192.168.1.130/26.';
  return [`Network:      ${info.network}/${info.prefix}`, `Subnet mask:  ${info.mask}`, `Wildcard:     ${info.wildcard}`,
    `Broadcast:    ${info.broadcast}`, `Host range:   ${info.firstHost} - ${info.lastHost}`, `Usable hosts: ${info.usableHosts}`].join('\n');
}

// Builds a random password from the given random-int function (crypto.randomInt in the app).
// Guarantees at least one lowercase, uppercase, digit and symbol. Length 8 to 64.
function generatePassword(length, randomInt) {
  const n = Number(length);
  if (!Number.isInteger(n) || n < 8 || n > 64) return null;
  const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*-_+='];
  const all = sets.join('');
  const chars = sets.map(set => set[randomInt(set.length)]);
  while (chars.length < n) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

// Builds the traceroute command for a platform, or null if the host is not a valid
// host name or IP address. Arguments are passed as an array (never through a shell).
function traceCommand(platform, host, isIp = () => false) {
  const h = typeof host === 'string' ? host.trim() : '';
  if (!h || h.startsWith('-') || !(HOST_RE.test(h) || isIp(h))) return null;
  if (platform === 'win32') return { cmd: 'tracert', args: ['-d', '-h', '20', '-w', '2000', h] };
  return { cmd: 'traceroute', args: ['-n', '-m', '20', '-w', '2', h] };
}

// Summarizes latency samples: a number is a successful connect time in ms, null is a failure.
function latencyStats(samples) {
  const total = samples.length;
  const ok = samples.filter(v => typeof v === 'number');
  const lost = total - ok.length;
  const lossPct = total ? Math.round((lost / total) * 100) : 0;
  if (ok.length === 0) return { total, received: 0, lost, lossPct, min: null, avg: null, max: null, jitter: null };
  const sum = ok.reduce((a, b) => a + b, 0);
  let diffs = 0;
  for (let i = 1; i < ok.length; i++) diffs += Math.abs(ok[i] - ok[i - 1]);
  return { total, received: ok.length, lost, lossPct, min: Math.min(...ok), avg: Math.round((sum / ok.length) * 10) / 10,
    max: Math.max(...ok), jitter: ok.length > 1 ? Math.round((diffs / (ok.length - 1)) * 10) / 10 : 0 };
}

function formatLatencyStats(target, stats) {
  const head = `Latency to ${target}: ${stats.received}/${stats.total} connected, ${stats.lossPct}% loss`;
  if (stats.received === 0) return `${head}\nNo successful connections.`;
  return `${head}\nmin ${stats.min} ms   avg ${stats.avg} ms   max ${stats.max} ms   jitter ${stats.jitter} ms`;
}

// Cleans a pasted checksum: trims, removes spaces and a "sha256:" style prefix, lowercases.
// Returns null unless it is 64 hex characters (SHA-256).
function normalizeSha256(text) {
  const t = String(text == null ? '' : text).trim().replace(/^sha-?256\s*[:=]\s*/i, '').replace(/\s+/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(t) ? t : null;
}

function formatChecksumResult(name, size, hash, expectedText) {
  const lines = [`File:    ${name}`, `Size:    ${size} bytes`, `SHA-256: ${hash}`];
  const expectedRaw = String(expectedText == null ? '' : expectedText).trim();
  if (expectedRaw) {
    const expected = normalizeSha256(expectedRaw);
    if (!expected) lines.push('Compare: the expected value is not a valid SHA-256 (64 hex characters).');
    else lines.push(expected === hash ? 'Compare: MATCH. The file matches the expected checksum.'
      : 'Compare: MISMATCH. The file does NOT match the expected checksum.');
  }
  return lines.join('\n');
}

const PORT_NAMES = {
  20: 'FTP data', 21: 'FTP', 22: 'SSH / SFTP', 23: 'Telnet', 25: 'SMTP (mail sending)', 53: 'DNS', 67: 'DHCP server', 68: 'DHCP client',
  69: 'TFTP', 80: 'HTTP', 88: 'Kerberos', 110: 'POP3 (mail)', 123: 'NTP (time)', 135: 'Microsoft RPC', 137: 'NetBIOS name',
  139: 'NetBIOS session', 143: 'IMAP (mail)', 161: 'SNMP', 162: 'SNMP trap', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB (Windows file sharing)',
  465: 'SMTPS (mail sending, TLS)', 514: 'Syslog', 587: 'SMTP submission', 636: 'LDAPS', 993: 'IMAPS (mail, TLS)', 995: 'POP3S (mail, TLS)',
  1433: 'Microsoft SQL Server', 1521: 'Oracle database', 3306: 'MySQL / MariaDB', 3389: 'RDP (Remote Desktop)', 5432: 'PostgreSQL',
  5900: 'VNC', 5985: 'WinRM (HTTP)', 5986: 'WinRM (HTTPS)', 6379: 'Redis', 8080: 'HTTP alternate / proxy', 8443: 'HTTPS alternate', 27017: 'MongoDB'
};

// Looks up a port number (1-65535) or searches service names by text. Returns a text answer.
function portLookup(query) {
  const q = String(query == null ? '' : query).trim();
  if (!q) return 'Enter a port number (e.g. 3389) or a service name (e.g. mail).';
  if (/^\d+$/.test(q)) {
    const n = Number(q);
    if (n < 1 || n > 65535) return 'Port must be a number from 1 to 65535.';
    return PORT_NAMES[n] ? `Port ${n}: ${PORT_NAMES[n]}` : `Port ${n}: not in the built-in list of common ports.`;
  }
  const needle = q.toLowerCase();
  const hits = Object.entries(PORT_NAMES).filter(([, name]) => name.toLowerCase().includes(needle));
  if (hits.length === 0) return `No common port matches "${q}".`;
  return hits.map(([port, name]) => `${port}  ${name}`).join('\n');
}

// Converts a Unix timestamp (seconds, or milliseconds when 11+ digits) or a date string.
// Returns null when the input cannot be understood.
function convertTimestamp(text) {
  const t = String(text == null ? '' : text).trim();
  if (!t) return null;
  let ms;
  if (/^-?\d+$/.test(t)) {
    const n = Number(t);
    ms = Math.abs(n) >= 1e11 ? n : n * 1000;
  } else {
    ms = Date.parse(t);
  }
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return null;
  return { utc: d.toISOString(), local: d.toString(), seconds: Math.floor(ms / 1000), milliseconds: ms };
}

function formatTimestamp(info) {
  if (!info) return 'Enter a Unix timestamp (seconds or milliseconds) or a date such as 2026-12-12T08:30:00Z.';
  return [`UTC:           ${info.utc}`, `Local:         ${info.local}`, `Unix seconds:  ${info.seconds}`, `Unix ms:       ${info.milliseconds}`].join('\n');
}

// Email DNS health: MX, SPF and DMARC. Each input is { values: [...] } or { error: 'CODE' }.
function findSpf(txt) {
  const recs = (txt.values || []).filter(r => /^v=spf1(\s|$)/i.test(r.trim()));
  if (recs.length === 0) return 'MISSING: no SPF record found.';
  if (recs.length > 1) return `PROBLEM: ${recs.length} SPF records found (only one is allowed).`;
  const all = /\s([+\-~?]?)all\s*$/i.exec(recs[0].trim());
  const ending = all ? ({ '-': 'strict (-all)', '~': 'soft fail (~all)', '?': 'neutral (?all)', '+': 'allows everyone (+all), unsafe', '': 'allows everyone (+all), unsafe' })[all[1]] : 'no "all" ending';
  return `OK: ${recs[0].trim()}\n    Policy: ${ending}`;
}

function findDmarc(txt) {
  const recs = (txt.values || []).filter(r => /^v=DMARC1\s*;?/i.test(r.trim()));
  if (recs.length === 0) return 'MISSING: no DMARC record found.';
  const tags = {};
  for (const part of recs[0].split(';')) {
    const i = part.indexOf('=');
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  const policy = (tags.p || '').toLowerCase();
  if (!['none', 'quarantine', 'reject'].includes(policy)) return `PROBLEM: DMARC record has no valid p= policy.\n    ${recs[0].trim()}`;
  const extra = [tags.pct ? `pct=${tags.pct}` : null, tags.rua ? `reports to ${tags.rua}` : 'no rua= report address'].filter(Boolean).join(', ');
  const note = policy === 'none' ? ' (monitoring only, mail is not blocked)' : '';
  return `OK: policy ${policy}${note}; ${extra}`;
}

function formatEmailAuth(domain, mx, spf, dmarc) {
  const mxLine = mx.error ? (mx.error === 'ENODATA' || mx.error === 'ENOTFOUND' ? 'MISSING: no MX records (domain cannot receive mail).' : `ERROR: ${mx.error}`)
    : (mx.values.length ? `OK: ${mx.values.join(', ')}` : 'MISSING: no MX records (domain cannot receive mail).');
  const sub = (label, t, fn) => t.error && t.error !== 'ENODATA' && t.error !== 'ENOTFOUND' ? `ERROR: ${label} lookup failed (${t.error})` : fn(t);
  return [`Email DNS check for ${domain}`, `MX:    ${mxLine}`, `SPF:   ${sub('SPF', spf, findSpf)}`, `DMARC: ${sub('DMARC', dmarc, findDmarc)}`].join('\n');
}

// Device book: one device per line as "Name | host | MAC | notes" (host, MAC and notes optional).
// Blank lines and lines starting with # are ignored.
function parseDevices(text) {
  const devices = [];
  const errors = [];
  String(text == null ? '' : text).split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const [name = '', host = '', mac = '', ...rest] = line.split('|').map(x => x.trim());
    const notes = rest.join(' | ');
    if (!name) return errors.push(`Line ${i + 1}: missing device name.`);
    if (host && !HOST_RE.test(host)) return errors.push(`Line ${i + 1}: "${host}" is not a valid host.`);
    if (mac && !parseMac(mac)) return errors.push(`Line ${i + 1}: "${mac}" is not a valid MAC address.`);
    devices.push({ name, host, mac, notes });
  });
  return { devices, errors };
}

function findDevices(devices, query) {
  const q = String(query == null ? '' : query).trim().toLowerCase();
  if (!q) return [];
  const qMac = q.replace(/[:-]/g, '');
  return devices.filter(d => [d.name, d.host, d.notes].some(v => v.toLowerCase().includes(q))
    || (qMac.length >= 4 && d.mac.replace(/[:-]/g, '').toLowerCase().includes(qMac)));
}

function formatDevices(devices, errors = []) {
  const lines = devices.map(d => `${d.name}${d.host ? `  host ${d.host}` : ''}${d.mac ? `  MAC ${d.mac}` : ''}${d.notes ? `\n    ${d.notes}` : ''}`);
  const head = `${devices.length} device${devices.length === 1 ? '' : 's'}`;
  return [head, ...lines, ...(errors.length ? ['', 'Problems:', ...errors] : [])].join('\n');
}

// Joins named sections into one support-ticket style report. sections: [{ title, text }].
function buildDiagnosticReport(sections, date = new Date()) {
  const when = date.toISOString();
  const parts = sections.map(({ title, text }) => `== ${title} ==\n${String(text == null ? '' : text).trim() || '(no output)'}`);
  return [`IT Helpdesk diagnostic report`, `Generated: ${when}`, '', ...parts.flatMap((p, i) => (i ? ['', p] : [p]))].join('\n');
}

// Formats os.networkInterfaces() output: one block per adapter, skipping loopback.
function formatInterfaces(ifaces) {
  const blocks = [];
  for (const name of Object.keys(ifaces || {}).sort()) {
    const addrs = (ifaces[name] || []).filter(a => !a.internal);
    if (addrs.length === 0) continue;
    const mac = (addrs.find(a => a.mac && a.mac !== '00:00:00:00:00:00') || {}).mac;
    const lines = addrs.map(a => `  ${a.family === 'IPv4' || a.family === 4 ? 'IPv4' : 'IPv6'}  ${a.address}${a.cidr ? `  (${a.cidr})` : ''}`);
    blocks.push([`${name}${mac ? `  MAC ${mac}` : ''}`, ...lines].join('\n'));
  }
  return blocks.length ? blocks.join('\n\n') : 'No active network adapters found.';
}

// Local password strength estimate. Never logs or stores the password.
function passwordStrength(pw) {
  const p = String(pw == null ? '' : pw);
  if (!p) return null;
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/[0-9]/.test(p)) pool += 10;
  if (/[^A-Za-z0-9]/.test(p)) pool += 33;
  const bits = Math.round(p.length * Math.log2(pool || 1));
  const issues = [];
  if (p.length < 12) issues.push('shorter than 12 characters');
  if (/^(.)\1+$/.test(p)) issues.push('one character repeated');
  if (/(.)\1{2,}/.test(p)) issues.push('repeats a character 3+ times in a row');
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|zxcv)/i.test(p)) issues.push('contains a keyboard or number sequence');
  if (/^(password|passw0rd|letmein|welcome|admin|qwerty|iloveyou|changeme)/i.test(p) || /(password|qwerty)/i.test(p)) issues.push('contains a very common word');
  if (/^(19|20)\d{2}$|\b(19|20)\d{2}$/.test(p)) issues.push('ends with a year');
  if (pool > 0 && [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(p)).length < 3) issues.push('uses fewer than 3 character types');
  const adjusted = bits - issues.length * 10;
  const rating = adjusted >= 80 ? 'Strong' : adjusted >= 60 ? 'Good' : adjusted >= 40 ? 'Fair' : 'Weak';
  return { length: p.length, bits, rating, issues };
}

function formatPasswordStrength(r) {
  if (!r) return 'Type a password to check. It is analysed on this machine only and is not saved.';
  return [`Rating: ${r.rating}`, `Length: ${r.length}   Estimated entropy: about ${r.bits} bits`, r.issues.length ? `Issues: ${r.issues.join('; ')}` : 'Issues: none found'].join('\n');
}

// Text converters: Base64, URL and hex, in both directions. Returns { ok, text } or { ok: false, error }.
const CONVERT_MODES = ['b64enc', 'b64dec', 'urlenc', 'urldec', 'hexenc', 'hexdec'];

function convertText(mode, input) {
  const t = String(input == null ? '' : input);
  try {
    switch (mode) {
      case 'b64enc': return { ok: true, text: Buffer.from(t, 'utf8').toString('base64') };
      case 'b64dec': {
        const clean = t.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return { ok: false, error: 'Not valid Base64.' };
        return { ok: true, text: Buffer.from(clean, 'base64').toString('utf8') };
      }
      case 'urlenc': return { ok: true, text: encodeURIComponent(t) };
      case 'urldec': return { ok: true, text: decodeURIComponent(t.replace(/\+/g, ' ')) };
      case 'hexenc': return { ok: true, text: Buffer.from(t, 'utf8').toString('hex') };
      case 'hexdec': {
        const clean = t.trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
        if (!/^([0-9a-fA-F]{2})*$/.test(clean)) return { ok: false, error: 'Not valid hex (needs pairs of 0-9 and a-f).' };
        return { ok: true, text: Buffer.from(clean, 'hex').toString('utf8') };
      }
      default: return { ok: false, error: 'Unknown conversion.' };
    }
  } catch {
    return { ok: false, error: 'Could not convert that text.' };
  }
}

// Decodes a JWT's header and payload WITHOUT verifying its signature.
function decodeJwt(token) {
  const parts = String(token == null ? '' : token).trim().replace(/^Bearer\s+/i, '').split('.');
  if (parts.length !== 3 || parts.slice(0, 2).some(p => !/^[A-Za-z0-9_-]+$/.test(p))) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (typeof header !== 'object' || typeof payload !== 'object' || !header || !payload) return null;
    return { header, payload, hasSignature: parts[2].length > 0 };
  } catch {
    return null;
  }
}

function formatJwt(info, now = Date.now()) {
  if (!info) return 'That does not look like a JWT (three dot-separated parts with JSON header and payload).';
  const lines = ['Header:', JSON.stringify(info.header, null, 2), '', 'Payload:', JSON.stringify(info.payload, null, 2), ''];
  for (const [claim, label] of [['iat', 'Issued at'], ['nbf', 'Not before'], ['exp', 'Expires']]) {
    const v = info.payload[claim];
    if (typeof v === 'number' && Number.isFinite(v) && Math.abs(v) < 1e11) lines.push(`${label}: ${new Date(v * 1000).toISOString()}`);
  }
  const exp = info.payload.exp;
  if (typeof exp === 'number') lines.push(exp * 1000 < now ? 'Status: EXPIRED' : 'Status: not expired yet');
  lines.push(info.hasSignature ? 'Signature: present, NOT verified by this tool.' : 'Signature: empty (unsigned token).');
  return lines.join('\n');
}

// Redirect tracing helpers.
function normalizeUrl(text) {
  const t = String(text == null ? '' : text).trim();
  if (!t) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

function resolveLocation(base, location) {
  try {
    const u = new URL(location, base);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

// hops: [{ url, status, location?, server?, contentType?, error? }]
function formatRedirectChain(hops, stoppedReason) {
  if (!hops.length) return 'No response.';
  const lines = hops.map((h, i) => {
    const head = `${i + 1}. ${h.url}\n   ${h.error ? `Error: ${h.error}` : `Status ${h.status}`}`;
    const extra = [h.location ? `-> ${h.location}` : null, h.server ? `server: ${h.server}` : null, h.contentType ? `type: ${h.contentType}` : null].filter(Boolean);
    return extra.length ? `${head}  (${extra.join(', ')})` : head;
  });
  const last = hops[hops.length - 1];
  lines.push('', stoppedReason || (last.error ? 'Stopped: the last request failed.' : `Final destination: ${last.url} (status ${last.status}) after ${hops.length - 1} redirect${hops.length === 2 ? '' : 's'}.`));
  return lines.join('\n');
}

// results: [{ server, name, values } | { server, name, error }]. Flags resolvers that disagree.
function formatResolverCompare(host, results) {
  const lines = results.map(r => `${r.name} (${r.server}): ${r.error ? `ERROR ${r.error}` : r.values.length ? [...r.values].sort().join(', ') : 'no A records'}`);
  const ok = results.filter(r => !r.error).map(r => [...r.values].sort().join(','));
  const unique = new Set(ok);
  const note = results.every(r => r.error) ? 'All resolvers failed.'
    : unique.size <= 1 && ok.length === results.length ? 'All resolvers agree.'
    : unique.size <= 1 ? 'Resolvers that answered agree, but some failed.'
    : 'Resolvers DISAGREE. This can be normal for CDNs or load balancers, or a sign of a recent DNS change still spreading.';
  return [`A records for ${host}`, ...lines, '', note].join('\n');
}

// Time zone converter. Input: "2026-12-12 09:00 America/New_York" (zone optional, defaults to defaultZone).
const WORLD_ZONES = ['UTC', 'America/Los_Angeles', 'America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Dubai', 'Asia/Kolkata', 'Asia/Singapore', 'Asia/Tokyo', 'Australia/Sydney'];

function validZone(zone) {
  try { new Intl.DateTimeFormat('en-US', { timeZone: zone }); return true; } catch { return false; }
}

function zoneParts(ms, zone) {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }).formatToParts(new Date(ms));
  const get = t => (parts.find(p => p.type === t) || {}).value;
  return { y: +get('year'), mo: +get('month'), d: +get('day'), h: +get('hour'), mi: +get('minute'), name: get('timeZoneName') };
}

// Wall-clock time in a zone to a UTC timestamp in ms (tries twice to settle across DST changes).
function zonedToUtc(y, mo, d, h, mi, zone) {
  const target = Date.UTC(y, mo - 1, d, h, mi);
  let guess = target;
  for (let i = 0; i < 2; i++) {
    const p = zoneParts(guess, zone);
    guess -= Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi) - target;
  }
  return guess;
}

function parseZoneInput(text, defaultZone = 'UTC') {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?:\s+(\S+))?$/.exec(String(text == null ? '' : text).trim());
  if (!m) return null;
  const [y, mo, d, h, mi] = m.slice(1, 6).map(Number);
  const zone = m[6] || defaultZone;
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || !validZone(zone)) return null;
  const ms = zonedToUtc(y, mo, d, h, mi, zone);
  const back = zoneParts(ms, zone);
  if (back.y !== y || back.mo !== mo || back.d !== d) return null;
  return { ms, zone };
}

function formatZoneTimes(parsed, zones = WORLD_ZONES) {
  if (!parsed) return 'Enter a time like 2026-12-12 09:00 America/New_York (zone optional). Zone names are IANA names such as Europe/London.';
  const list = [...new Set([parsed.zone, ...zones])];
  const rows = list.map(z => {
    const p = zoneParts(parsed.ms, z);
    const pad = n => String(n).padStart(2, '0');
    return `${z.padEnd(22)} ${p.y}-${pad(p.mo)}-${pad(p.d)} ${pad(p.h)}:${pad(p.mi)}  ${p.name}${z === parsed.zone ? '  <- input' : ''}`;
  });
  return rows.join('\n');
}

// IP address classifier (IPv4 and IPv6).
function expandV6(ip) {
  let a = ip.toLowerCase().split('%')[0];
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (v4) {
    const o = v4[1].split('.').map(Number);
    a = a.replace(v4[1], ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16));
  }
  const [head, tail] = a.split('::');
  const h = head ? head.split(':') : [];
  const t = tail === undefined ? [] : (tail ? tail.split(':') : []);
  const fill = tail === undefined ? [] : Array(8 - h.length - t.length).fill('0');
  const groups = [...h, ...fill, ...t].map(g => parseInt(g || '0', 16));
  return groups.length === 8 && groups.every(g => g >= 0 && g <= 0xffff) ? groups : null;
}

function classifyIp(text) {
  const ip = String(text == null ? '' : text).trim();
  const net = require('net');
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    let kind, note = '';
    if (ip === '255.255.255.255') kind = 'Limited broadcast';
    else if (a === 0) kind = 'This network (0.0.0.0/8)';
    else if (a === 10) kind = 'Private (10.0.0.0/8)';
    else if (a === 100 && b >= 64 && b <= 127) { kind = 'Carrier-grade NAT (100.64.0.0/10)'; note = 'Shared ISP address space, not directly reachable from the internet.'; }
    else if (a === 127) kind = 'Loopback (127.0.0.0/8)';
    else if (a === 169 && b === 254) { kind = 'Link-local / APIPA (169.254.0.0/16)'; note = 'A device with this address could not get one from DHCP. Check the DHCP server, cable or Wi-Fi.'; }
    else if (a === 172 && b >= 16 && b <= 31) kind = 'Private (172.16.0.0/12)';
    else if (a === 192 && b === 0 && c === 0) kind = 'Reserved for protocol assignments (192.0.0.0/24)';
    else if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) kind = 'Documentation range';
    else if (a === 192 && b === 168) kind = 'Private (192.168.0.0/16)';
    else if (a === 198 && (b === 18 || b === 19)) kind = 'Benchmark testing (198.18.0.0/15)';
    else if (a >= 224 && a <= 239) kind = 'Multicast (224.0.0.0/4)';
    else if (a >= 240) kind = 'Reserved (240.0.0.0/4)';
    else kind = 'Public';
    return { version: 4, ip, kind, note };
  }
  if (net.isIPv6(ip)) {
    const g = expandV6(ip);
    if (!g) return null;
    let kind, note = '';
    if (g.every(x => x === 0)) kind = 'Unspecified (::)';
    else if (g.slice(0, 7).every(x => x === 0) && g[7] === 1) kind = 'Loopback (::1)';
    else if (g.slice(0, 5).every(x => x === 0) && g[5] === 0xffff) {
      const inner = classifyIp(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
      kind = `IPv4-mapped address, ${inner.kind}`;
    }
    else if ((g[0] & 0xffc0) === 0xfe80) { kind = 'Link-local (fe80::/10)'; note = 'Only valid on the local network segment.'; }
    else if ((g[0] & 0xfe00) === 0xfc00) kind = 'Unique local, private (fc00::/7)';
    else if ((g[0] & 0xff00) === 0xff00) kind = 'Multicast (ff00::/8)';
    else if (g[0] === 0x2001 && g[1] === 0x0db8) kind = 'Documentation (2001:db8::/32)';
    else kind = 'Global unicast, public';
    return { version: 6, ip, kind, note };
  }
  return null;
}

function formatIpClass(info) {
  if (!info) return 'Enter a valid IPv4 or IPv6 address.';
  return [`IPv${info.version} address ${info.ip}`, `Type: ${info.kind}`, ...(info.note ? [info.note] : [])].join('\n');
}

// Transfer time estimator. Input like "10 GB at 50 Mbps". Sizes use decimal units (1 GB = 1,000,000,000 bytes).
const SIZE_UNITS = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12 };
const SPEED_UNITS = { kbps: 1e3 / 8, mbps: 1e6 / 8, gbps: 1e9 / 8, 'kb/s': 1e3, 'mb/s': 1e6, 'gb/s': 1e9 };

function parseTransfer(text) {
  const m = /^([\d.]+)\s*(b|kb|mb|gb|tb)\s+(?:at|@|over)?\s*([\d.]+)\s*(kbps|mbps|gbps|kb\/s|mb\/s|gb\/s)$/i.exec(String(text == null ? '' : text).trim());
  if (!m) return null;
  const size = Number(m[1]);
  const speed = Number(m[3]);
  if (!Number.isFinite(size) || !Number.isFinite(speed) || size <= 0 || speed <= 0) return null;
  return { bytes: size * SIZE_UNITS[m[2].toLowerCase()], bytesPerSec: speed * SPEED_UNITS[m[4].toLowerCase()], label: `${m[1]} ${m[2].toUpperCase()} at ${m[3]} ${m[4]}` };
}

function formatDuration(totalSeconds) {
  const s = Math.max(1, Math.round(totalSeconds));
  if (s < 60) return `${s} s`;
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  return [d ? `${d} d` : '', h ? `${h} h` : '', m ? `${m} min` : '', !d && !h && sec ? `${sec} s` : ''].filter(Boolean).join(' ');
}

function formatTransfer(p) {
  if (!p) return 'Enter a size and speed like 10 GB at 50 Mbps (sizes KB/MB/GB/TB, speeds Kbps/Mbps/Gbps or MB/s).';
  const ideal = p.bytes / p.bytesPerSec;
  return [`${p.label}`, `Ideal: ${formatDuration(ideal)}`, `Realistic (about 80% of line speed): ${formatDuration(ideal / 0.8)}`,
    'Real transfers are slower than the line speed because of protocol overhead, Wi-Fi quality and disk speed.'].join('\n');
}

// Support ticket note builder. fields: { user, device, issue, steps, outcome, followUp, attachment }.
// "steps" is one step per line and is numbered. Empty fields are left out.
function buildTicketNote(fields, date = new Date()) {
  const f = fields || {};
  const clean = v => String(v == null ? '' : v).trim();
  const lines = [`Ticket note, ${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`];
  const add = (label, v) => { const t = clean(v); if (t) lines.push(`${label}: ${t}`); };
  add('User', f.user);
  add('Device', f.device);
  add('Issue', f.issue);
  const steps = clean(f.steps).split(/\r?\n/).map(x => x.trim().replace(/^(\d+[.)]|[-*])\s*/, '')).filter(Boolean);
  if (steps.length) lines.push('Steps taken:', ...steps.map((x, i) => `  ${i + 1}. ${x}`));
  add('Outcome', f.outcome);
  add('Follow-up', f.followUp);
  const att = clean(f.attachment);
  if (att) lines.push('', 'Tool output:', att);
  return lines.length === 1 ? null : lines.join('\n');
}

// Canned replies. Format: a line "## Name" followed by the reply text, up to the next "## " line.
function parseSnippets(text) {
  const snippets = [];
  let cur = null;
  for (const raw of String(text == null ? '' : text).split(/\r?\n/)) {
    const m = /^##\s+(.+?)\s*$/.exec(raw);
    if (m) { cur = { name: m[1], lines: [] }; snippets.push(cur); }
    else if (cur) cur.lines.push(raw);
  }
  return snippets.map(x => ({ name: x.name, body: x.lines.join('\n').trim() })).filter(x => x.body);
}

function findSnippets(snippets, query) {
  const words = String(query == null ? '' : query).toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return snippets;
  return snippets.filter(s => words.every(w => s.name.toLowerCase().includes(w) || s.body.toLowerCase().includes(w)));
}

// One match: the reply text itself, ready to copy. Several: a list of names. None: a hint.
function formatSnippetResult(matches, query = '') {
  if (matches.length === 0) return String(query).trim() ? `No saved reply matches "${String(query).trim()}".` : 'No saved replies yet. Add some in the box using "## Name" lines, then press Save replies.';
  if (matches.length === 1) return matches[0].body;
  return `${matches.length} replies match. Type more of the name to pick one:\n` + matches.map(m => `  ${m.name}`).join('\n');
}

// Domain registration details from an RDAP JSON response.
function vcardName(entity) {
  const props = (((entity || {}).vcardArray || [])[1]) || [];
  const fn = props.find(p => p[0] === 'fn');
  return fn ? String(fn[3]) : null;
}

function formatRdapDomain(json, now = Date.now()) {
  if (!json || typeof json !== 'object' || (!json.ldhName && !json.events)) return 'No registration details were returned for that domain.';
  const event = action => ((json.events || []).find(e => e.eventAction === action) || {}).eventDate;
  const day = v => (v ? String(v).slice(0, 10) : 'unknown');
  const lines = [`Domain: ${String(json.ldhName || '').toLowerCase()}`];
  const registrar = (json.entities || []).filter(e => (e.roles || []).includes('registrar')).map(vcardName).find(Boolean);
  lines.push(`Registrar: ${registrar || 'unknown'}`);
  lines.push(`Registered: ${day(event('registration'))}`);
  const exp = event('expiration');
  const t = exp ? Date.parse(exp) : NaN;
  if (Number.isNaN(t)) lines.push('Expires: unknown');
  else {
    const days = Math.floor((t - now) / 86400000);
    const note = days < 0 ? `EXPIRED ${-days} day${days === -1 ? '' : 's'} ago` : days <= 30 ? `WARNING: ${days} day${days === 1 ? '' : 's'} left` : `${days} days left`;
    lines.push(`Expires: ${day(exp)} (${note})`);
  }
  lines.push(`Last changed: ${day(event('last changed'))}`);
  const ns = (json.nameservers || []).map(n => String(n.ldhName || '').toLowerCase()).filter(Boolean);
  lines.push(`Name servers: ${ns.length ? ns.join(', ') : 'none listed'}`);
  if ((json.status || []).length) lines.push(`Status: ${json.status.join(', ')}`);
  return lines.join('\n');
}

// Request timing breakdown. t holds timestamps in ms since the request started (null when a phase did not happen):
// { lookup, connect, secureConnect, firstByte, end }, plus status, bytes, url, address, truncated.
function formatTimings(t) {
  if (!t) return 'Enter a web address such as example.com.';
  const phases = [];
  let prev = 0;
  const add = (label, at) => {
    if (typeof at !== 'number') return;
    phases.push([label, Math.max(0, Math.round(at - prev))]);
    prev = at;
  };
  add('DNS lookup', t.lookup);
  add('TCP connect', t.connect);
  add('TLS handshake', t.secureConnect);
  add('Waiting for first byte', t.firstByte);
  add(t.truncated ? 'Download (stopped at 1 MB)' : 'Download', t.end);
  const total = Math.round(typeof t.end === 'number' ? t.end : prev);
  const slow = phases.slice().sort((a, b) => b[1] - a[1])[0];
  const width = Math.max(...phases.map(p => p[0].length), 5);
  const lines = [`${t.url}${t.address ? `  (${t.address})` : ''}`, `Status ${t.status}, ${t.bytes} bytes${t.truncated ? '+' : ''}`, '',
    ...phases.map(([label, ms]) => `${label.padEnd(width)}  ${String(ms).padStart(5)} ms`), `${'Total'.padEnd(width)}  ${String(total).padStart(5)} ms`];
  if (slow && total > 0 && slow[1] / total >= 0.5 && total >= 300) lines.push('', `Slowest part: ${slow[0].toLowerCase()} (${slow[1]} ms of ${total} ms).`);
  return lines.join('\n');
}

// Hosts file: parse entries (ignoring comments) and format a readable summary.
function parseHostsFile(text) {
  const entries = [];
  for (const raw of String(text == null ? '' : text).split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const [ip, ...names] = line.split(/\s+/);
    if (names.length && require('net').isIP(ip)) entries.push({ ip, names });
  }
  return entries;
}

function formatHostsFile(entries, filePath = 'hosts file') {
  if (!entries) return `Could not read ${filePath}.`;
  const local = e => /^(127\.|::1$|0\.0\.0\.0$)/.test(e.ip) && e.names.every(n => /^(localhost|localhost\.localdomain|ip6-localhost|ip6-loopback|broadcasthost|local)$/i.test(n));
  const extra = entries.filter(e => !local(e));
  const lines = [`${filePath}: ${entries.length} active entr${entries.length === 1 ? 'y' : 'ies'}`];
  if (!extra.length) { lines.push('Only standard localhost entries. Nothing here redirects other sites.'); return lines.join('\n'); }
  lines.push(`${extra.length} custom entr${extra.length === 1 ? 'y' : 'ies'} (these override DNS on this machine):`, ...extra.map(e => `  ${e.ip}  ${e.names.join(' ')}`));
  return lines.join('\n');
}

// Proxy info. env: process.env-like object; resolved: result of Electron's resolveProxy for a sample URL.
function formatProxyInfo(env, resolved, sampleUrl = 'https://example.com') {
  const names = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY'];
  const lines = [];
  for (const n of names) {
    const v = (env || {})[n] || (env || {})[n.toLowerCase()];
    if (v) lines.push(`${n}: ${String(v).replace(/\/\/([^:@/]+):[^@/]*@/, '//$1:***@')}`);
  }
  const direct = String(resolved || '').trim().toUpperCase() === 'DIRECT';
  return [`Proxy used for ${sampleUrl}: ${resolved ? (direct ? 'none (direct connection)' : resolved) : 'unknown'}`,
    lines.length ? ['Environment variables:', ...lines.map(l => `  ${l}`)].join('\n') : 'Environment variables: no proxy variables set.'].join('\n');
}

// SLA due-time calculator. Business hours are Mon-Fri 09:00-17:00 in the chosen zone (no holidays).
function addBusinessMinutes(startMs, minutes, zone, openH = 9, closeH = 17) {
  let t = startMs;
  let left = minutes;
  for (let guard = 0; guard < 2000 && left > 0; guard++) {
    const p = zoneParts(t, zone);
    const dow = new Date(Date.UTC(p.y, p.mo - 1, p.d)).getUTCDay();
    const mins = p.h * 60 + p.mi;
    const nextOpen = () => {
      const n = new Date(Date.UTC(p.y, p.mo - 1, p.d + 1));
      return zonedToUtc(n.getUTCFullYear(), n.getUTCMonth() + 1, n.getUTCDate(), openH, 0, zone);
    };
    if (dow === 0 || dow === 6 || mins >= closeH * 60) { t = nextOpen(); continue; }
    if (mins < openH * 60) { t = zonedToUtc(p.y, p.mo, p.d, openH, 0, zone); continue; }
    const room = closeH * 60 - mins;
    if (left <= room) return t + left * 60000;
    left -= room;
    t = nextOpen();
  }
  return t;
}

function parseSla(text, defaultZone = 'UTC') {
  const m = /^(\d{4}-\d{2}-\d{2}[ T]\d{1,2}:\d{2})\s+(?:([A-Za-z_]+\/[A-Za-z_\/+-]+|UTC)\s+)?(\d+(?:\.\d+)?)\s*h(?:ours?)?(\s+business)?$/i.exec(String(text == null ? '' : text).trim());
  if (!m) return null;
  const hours = Number(m[3]);
  if (!(hours > 0) || hours > 2000) return null;
  const start = parseZoneInput(`${m[1].replace('T', ' ')}${m[2] ? ' ' + m[2] : ''}`, defaultZone);
  if (!start) return null;
  const business = !!m[4];
  const dueMs = business ? addBusinessMinutes(start.ms, Math.round(hours * 60), start.zone) : start.ms + hours * 3600000;
  return { startMs: start.ms, zone: start.zone, hours, business, dueMs };
}

function formatSla(r, now = Date.now()) {
  if (!r) return 'Enter the ticket start, zone (optional) and SLA, e.g. 2026-12-11 16:30 Europe/London 8h business  (or 4h for round-the-clock).';
  const fmt = ms => { const p = zoneParts(ms, r.zone); const pad = n => String(n).padStart(2, '0'); return `${p.y}-${pad(p.mo)}-${pad(p.d)} ${pad(p.h)}:${pad(p.mi)} ${p.name}`; };
  const diff = Math.round((r.dueMs - now) / 60000);
  const abs = Math.abs(diff);
  const span = `${Math.floor(abs / 60)} h ${abs % 60} min`;
  const status = diff < 0 ? `BREACHED ${span} ago` : diff <= 60 ? `DUE SOON: ${span} left` : `${span} left`;
  return [`Start: ${fmt(r.startMs)}`, `SLA:   ${r.hours} ${r.business ? 'business hours (Mon-Fri 09:00-17:00, no holidays)' : 'hours (round the clock)'}`, `Due:   ${fmt(r.dueMs)}`, `Now:   ${status}`].join('\n');
}

// Download speed test result. r: { bytes, ms, ttfbMs, complete, host }.
function formatSpeedTest(r) {
  if (!r || !(r.bytes > 0) || !(r.ms > 0)) return 'The speed test did not receive any data.';
  const mbps = (r.bytes * 8) / (r.ms / 1000) / 1e6;
  const shown = mbps >= 100 ? Math.round(mbps) : Math.round(mbps * 10) / 10;
  const mb = Math.round((r.bytes / 1e6) * 10) / 10;
  const rating = mbps < 3 ? 'Very slow: video calls and large downloads will struggle.'
    : mbps < 10 ? 'Slow: fine for email and browsing, poor for video calls.'
    : mbps < 50 ? 'Fair: fine for most office work and a video call or two.'
    : mbps < 200 ? 'Good.' : 'Very fast.';
  const lines = [`Download speed: ${shown} Mbps (${Math.round((mbps / 8) * 10) / 10} MB/s)`,
    `Downloaded ${mb} MB in ${Math.round(r.ms) / 1000} s${r.complete ? '' : ' (stopped early at the time limit)'}`];
  if (typeof r.ttfbMs === 'number') lines.push(`Time to first byte: ${Math.round(r.ttfbMs)} ms`);
  lines.push(rating, `Measured against ${r.host || 'a test server'} over one connection; a single test can vary, so repeat it before drawing conclusions.`);
  return lines.join('\n');
}

module.exports = { formatSpeedTest, parseSla, formatSla, addBusinessMinutes, parseHostsFile, formatHostsFile, formatProxyInfo, formatTimings, formatRdapDomain, parseSnippets, findSnippets, formatSnippetResult, buildTicketNote, classifyIp, formatIpClass, parseTransfer, formatTransfer, WORLD_ZONES, parseZoneInput, formatZoneTimes, normalizeUrl, resolveLocation, formatRedirectChain, formatResolverCompare, CONVERT_MODES, convertText, decodeJwt, formatJwt, formatInterfaces, passwordStrength, formatPasswordStrength, buildDiagnosticReport, parseDevices, findDevices, formatDevices, formatEmailAuth, portLookup, convertTimestamp, formatTimestamp, normalizeSha256, formatChecksumResult, latencyStats, formatLatencyStats, traceCommand, subnetInfo, formatSubnetInfo, generatePassword, parseMac, buildMagicPacket, formatReverseDns, COMMON_PORTS, formatPortScan, pruneLog, filterLog, retryUntil, HOST_RE, parseTargetLine, RESULT_LINE_RE, classifyHttpStatus, summarizeResults, resultsToCsv, formatDnsRecords, formatCertExpiry, logToJson, ipToInt, hostsForSubnet, formatUptime, buildDailySummary, DEFAULT_SETTINGS, sanitizeSettings, downAlertDue };
