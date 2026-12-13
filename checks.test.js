const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseTargetLine, RESULT_LINE_RE, HOST_RE, classifyHttpStatus, summarizeResults, resultsToCsv, formatDnsRecords, formatCertExpiry, logToJson, hostsForSubnet, ipToInt, formatUptime, buildDailySummary, sanitizeSettings, DEFAULT_SETTINGS, downAlertDue, retryUntil, filterLog, pruneLog, formatPortScan, COMMON_PORTS, parseMac, buildMagicPacket, formatReverseDns, subnetInfo, formatSubnetInfo, generatePassword, traceCommand, latencyStats, formatLatencyStats, normalizeSha256, formatChecksumResult, portLookup, convertTimestamp, formatTimestamp, formatEmailAuth, parseDevices, findDevices, formatDevices, buildDiagnosticReport, formatInterfaces, passwordStrength, formatPasswordStrength, convertText, decodeJwt, formatJwt, normalizeUrl, resolveLocation, formatRedirectChain, formatResolverCompare, parseZoneInput, formatZoneTimes, classifyIp, formatIpClass, parseTransfer, formatTransfer, buildTicketNote, parseSnippets, findSnippets, formatSnippetResult, formatRdapDomain, formatTimings, parseHostsFile, formatHostsFile, formatProxyInfo, parseSla, formatSla, formatSpeedTest } = require('./checks');

test('host without port defaults to 443', () => {
  assert.deepEqual(parseTargetLine('example.com'), { host: 'example.com', port: 443, delay: null, label: null });
});

test('host with explicit port', () => {
  assert.deepEqual(parseTargetLine('10.0.0.1:22'), { host: '10.0.0.1', port: 22, delay: null, label: null });
});

test('surrounding whitespace is trimmed', () => {
  assert.deepEqual(parseTargetLine('  example.com:80  '), { host: 'example.com', port: 80, delay: null, label: null });
});

test('rejects out-of-range and non-numeric ports', () => {
  assert.equal(parseTargetLine('example.com:0'), null);
  assert.equal(parseTargetLine('example.com:70000'), null);
  assert.equal(parseTargetLine('example.com:abc'), null);
});

test('rejects invalid host names', () => {
  assert.equal(parseTargetLine('-bad.com:443'), null);
  assert.equal(parseTargetLine('exa mple.com:443'), null);
  assert.equal(parseTargetLine(':443'), null);
});

test('HOST_RE accepts labels up to 63 chars and rejects longer', () => {
  assert.ok(HOST_RE.test('a'.repeat(63) + '.com'));
  assert.ok(!HOST_RE.test('a'.repeat(64) + '.com'));
});

test('result line regex captures status and target for every result type', () => {
  assert.equal(RESULT_LINE_RE.exec('OPEN      example.com:443  (12 ms)')[1], 'OPEN');
  assert.equal(RESULT_LINE_RE.exec('CLOSED    10.0.0.1:22  (timeout)')[2], '10.0.0.1:22');
  assert.equal(RESULT_LINE_RE.exec('DNS FAIL  nope.invalid:443  (ENOTFOUND)')[1], 'DNS FAIL');
  assert.equal(RESULT_LINE_RE.exec('INVALID   bad line')[1], 'INVALID');
  assert.equal(RESULT_LINE_RE.exec('Enter one host:port per line'), null);
});

test('HTTP status classification', () => {
  assert.equal(classifyHttpStatus(200), 'UP');
  assert.equal(classifyHttpStatus(301), 'UP');
  assert.equal(classifyHttpStatus(404), 'ERROR');
  assert.equal(classifyHttpStatus(500), 'ERROR');
});

test('summary counts each result type', () => {
  const text = [
    'OPEN      a.com:443  (5 ms)',
    'CLOSED    b.com:22  (timeout)',
    'DNS FAIL  c.invalid:443  (ENOTFOUND)',
    'INVALID   bad line',
    'OPEN      d.com:80  (9 ms)'
  ].join('\n');
  assert.equal(summarizeResults(text),
    'Summary: 5 checked, 2 open, 1 closed, 1 DNS failures, 1 invalid');
});

test('summary is empty when there are no result lines', () => {
  assert.equal(summarizeResults('Enter one host:port per line (max 50).'), '');
});

test('CSV export has header and one row per result', () => {
  const text = 'OPEN      a.com:443  (5 ms)\nCLOSED    b.com:22  (timeout)\nSummary: 2 checked';
  assert.equal(resultsToCsv(text),
    'status,target,detail,label\n"OPEN","a.com:443","5 ms",""\n"CLOSED","b.com:22","timeout",""');
});

test('DNS records formatting shows values, none, and errors', () => {
  const out = formatDnsRecords('example.com', [
    { type: 'A', values: ['93.184.215.14'] },
    { type: 'MX', values: [] },
    { type: 'TXT', error: 'ENODATA' }
  ]);
  assert.equal(out,
    'DNS records for example.com:\nA: 93.184.215.14\nMX: none\nTXT: ENODATA');
});

test('certificate expiry: OK, WARNING, EXPIRED, and unreadable', () => {
  const now = new Date('2026-12-12T00:00:00Z');
  assert.match(formatCertExpiry('a.com', 443, 'Jan  1 00:00:00 2027 GMT', now), /^OK a\.com:443: expires on 2027-01-01 \(20 days left\)/);
  assert.match(formatCertExpiry('a.com', 443, 'Dec 20 00:00:00 2026 GMT', now), /^WARNING/);
  assert.match(formatCertExpiry('a.com', 443, 'Dec  1 00:00:00 2026 GMT', now), /^EXPIRED .*11 days ago/);
  assert.match(formatCertExpiry('a.com', 443, undefined, now), /could not read expiry/);
});

test('log to JSON keeps time and message, skips other lines', () => {
  const text = '[10:00:01] Monitoring started (2 targets)\nnot a log line\n[10:00:31] a.com changed: OPEN → CLOSED';
  const parsed = JSON.parse(logToJson(text));
  assert.deepEqual(parsed, [
    { time: '10:00:01', message: 'Monitoring started (2 targets)' },
    { time: '10:00:31', message: 'a.com changed: OPEN → CLOSED' }
  ]);
});

test('subnet host list for a /24 excludes network and broadcast', () => {
  const hosts = hostsForSubnet('192.168.1.42', '255.255.255.0');
  assert.equal(hosts.length, 254);
  assert.equal(hosts[0], '192.168.1.1');
  assert.equal(hosts[253], '192.168.1.254');
});

test('subnet host list for a /30 returns the two usable addresses', () => {
  assert.deepEqual(hostsForSubnet('10.0.0.5', '255.255.255.252'), ['10.0.0.5', '10.0.0.6']);
});

test('ipToInt converts dotted addresses', () => {
  assert.equal(ipToInt('0.0.1.0'), 256);
});

test('uptime formatting shows percentage and counts', () => {
  assert.equal(formatUptime(19, 20), '95.0% (19/20 checks up)');
  assert.equal(formatUptime(0, 0), 'no data');
});

test('daily summary lists uptime, state changes, alerts and log count', () => {
  const log = [
    '[10:00:01] Monitoring started (2 targets)',
    '[10:05:00] a.com changed: OPEN → CLOSED',
    '[10:06:00] HIGH LATENCY b.com: 900 ms (limit 300 ms)',
    'stray line without timestamp'
  ].join('\n');
  const text = buildDailySummary('2026-12-12', [
    { name: 'a.com', up: 9, total: 10 },
    { name: 'b.com', up: 10, total: 10 }
  ], log);
  assert.equal(text,
    'Daily summary: 2026-12-12\nTargets monitored: 2\n\n' +
    'a.com: 90.0% (9/10 checks up)\nb.com: 100.0% (10/10 checks up)\n\n' +
    'State changes: 1\nHigh latency alerts: 1\nLog entries: 3');
});

test('settings: valid values are kept and clamped to safe ranges', () => {
  assert.deepEqual(sanitizeSettings({ timeout: 5, interval: 60, latencyLimit: 200, notify: false }),
    { timeout: 5, interval: 60, latencyLimit: 200, notify: false, downDelay: 0, retries: 0, autoStart: false, logMax: 500, autoSummary: false, theme: 'dark' });
  assert.equal(sanitizeSettings({ timeout: 999 }).timeout, 30);
  assert.equal(sanitizeSettings({ interval: 1 }).interval, 5);
  assert.equal(sanitizeSettings({ latencyLimit: -10 }).latencyLimit, 0);
});

test('settings: missing or invalid values fall back to defaults', () => {
  assert.deepEqual(sanitizeSettings(null), DEFAULT_SETTINGS);
  assert.deepEqual(sanitizeSettings({ timeout: 'abc', notify: 'yes' }), DEFAULT_SETTINGS);
});

test('down alert waits for the configured delay', () => {
  assert.equal(downAlertDue(null, 10000, 30), false);
  assert.equal(downAlertDue(0, 29999, 30), false);
  assert.equal(downAlertDue(0, 30000, 30), true);
  assert.equal(downAlertDue(0, 0, 0), true);
});

test('down delay setting is clamped', () => {
  assert.equal(sanitizeSettings({ downDelay: -5 }).downDelay, 0);
  assert.equal(sanitizeSettings({ downDelay: 99999 }).downDelay, 3600);
});

test('target line accepts an optional per-target delay with @seconds', () => {
  assert.deepEqual(parseTargetLine('example.com:8443@60'), { host: 'example.com', port: 8443, delay: 60, label: null });
  assert.deepEqual(parseTargetLine('example.com@0'), { host: 'example.com', port: 443, delay: 0, label: null });
  assert.equal(parseTargetLine('example.com@abc'), null);
  assert.equal(parseTargetLine('example.com@99999'), null);
});

test('CSV export includes device discovery lines', () => {
  const text = 'Scanned 254 addresses on 192.168.1.5/255.255.255.0.\nFound 1 device(s) with open ports.\n192.168.1.10  open: 22, 80';
  assert.equal(resultsToCsv(text),
    'status,target,detail,label\n"DEVICE","192.168.1.10","open ports: 22, 80",""');
});

test('retry stops at the first success', async () => {
  let calls = 0;
  const fn = async () => { calls++; return calls === 2 ? { ok: true } : { ok: false }; };
  const r = await retryUntil(fn, 3);
  assert.equal(r.ok, true);
  assert.equal(calls, 2);
});

test('retry gives up after retries+1 attempts and returns last failure', async () => {
  let calls = 0;
  const fn = async () => { calls++; return { ok: false, reason: 'timeout' }; };
  const r = await retryUntil(fn, 2);
  assert.equal(calls, 3);
  assert.equal(r.reason, 'timeout');
});

test('zero retries means a single attempt', async () => {
  let calls = 0;
  await retryUntil(async () => { calls++; return { ok: false }; }, 0);
  assert.equal(calls, 1);
});

test('settings: retries are clamped to 0..5', () => {
  assert.equal(sanitizeSettings({ retries: 9 }).retries, 5);
  assert.equal(sanitizeSettings({ retries: -1 }).retries, 0);
  assert.equal(sanitizeSettings({ retries: 2 }).retries, 2);
});

test('log search keeps matching lines only, case-insensitively', () => {
  const log = '[10:00] a.com changed: OPEN → CLOSED\n[10:01] b.org HIGH LATENCY\n[10:02] a.com changed: CLOSED → OPEN';
  assert.equal(filterLog(log, 'A.COM'), '[10:00] a.com changed: OPEN → CLOSED\n[10:02] a.com changed: CLOSED → OPEN');
  assert.equal(filterLog(log, '  '), log);
  assert.equal(filterLog(log, 'nothing-here'), '');
});

test('settings: autoStart defaults to false and accepts only booleans', () => {
  assert.equal(sanitizeSettings(null).autoStart, false);
  assert.equal(sanitizeSettings({ autoStart: true }).autoStart, true);
  assert.equal(sanitizeSettings({ autoStart: 'yes' }).autoStart, false);
});

test('log pruning keeps only the newest entries', () => {
  const log = 'newest\nmiddle\noldest\n';
  assert.equal(pruneLog(log, 2), 'newest\nmiddle\n');
  assert.equal(pruneLog(log, 10), log);
  assert.equal(pruneLog('', 5), '');
});

test('logMax setting is clamped to 50..5000', () => {
  assert.equal(sanitizeSettings({ logMax: 1 }).logMax, 50);
  assert.equal(sanitizeSettings({ logMax: 999999 }).logMax, 5000);
  assert.equal(sanitizeSettings(null).logMax, 500);
});

test('autoSummary setting defaults to false and accepts only booleans', () => {
  assert.equal(sanitizeSettings(null).autoSummary, false);
  assert.equal(sanitizeSettings({ autoSummary: true }).autoSummary, true);
  assert.equal(sanitizeSettings({ autoSummary: 1 }).autoSummary, false);
});

const { crc32, createStoredZip, parseZip, isAllowedBackupName } = require('./zip');

test('crc32 matches the standard check value', () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926);
});

test('stored zip has correct signatures and entry count', () => {
  const z = createStoredZip([{ name: 'a.txt', data: 'hello' }, { name: 'b/c.txt', data: 'x' }]);
  assert.equal(z.readUInt32LE(0), 0x04034b50);
  const eocd = z.length - 22;
  assert.equal(z.readUInt32LE(eocd), 0x06054b50);
  assert.equal(z.readUInt16LE(eocd + 10), 2);
});

test('zip round trip returns the same names and contents', () => {
  const z = createStoredZip([{ name: 'monitor-log.txt', data: 'hello log' }, { name: 'summaries/s.txt', data: 'sum' }]);
  const back = parseZip(z);
  assert.deepEqual(back.map(e => e.name), ['monitor-log.txt', 'summaries/s.txt']);
  assert.equal(back[0].data.toString('utf8'), 'hello log');
  assert.equal(back[1].data.toString('utf8'), 'sum');
});

test('restore accepts only expected backup names', () => {
  assert.equal(isAllowedBackupName('settings.json'), true);
  assert.equal(isAllowedBackupName('devices.txt'), true);
  assert.equal(isAllowedBackupName('snippets.txt'), true);
  assert.equal(isAllowedBackupName('summaries/summary-2026-12-12.txt'), true);
  assert.equal(isAllowedBackupName('../evil.txt'), false);
  assert.equal(isAllowedBackupName('summaries/../../x.txt'), false);
  assert.equal(isAllowedBackupName('other.exe'), false);
});

test('port scan formatting lists open count and each port', () => {
  const out = formatPortScan('srv.local', [
    { port: 22, name: 'SSH', ok: true },
    { port: 80, name: 'HTTP', ok: false }
  ]);
  assert.equal(out,
    'Common ports on srv.local: 1 open of 2\nOPEN   22    SSH\nclosed 80    HTTP');
});

test('common port list is non-empty and has unique port numbers', () => {
  const ports = COMMON_PORTS.map(([p]) => p);
  assert.ok(ports.length >= 10);
  assert.equal(new Set(ports).size, ports.length);
});

test('settings JSON round trip keeps every value', () => {
  const s = sanitizeSettings({ timeout: 7, interval: 45, latencyLimit: 250, notify: false,
    downDelay: 60, retries: 2, autoStart: true, logMax: 800, autoSummary: true });
  assert.deepEqual(sanitizeSettings(JSON.parse(JSON.stringify(s))), s);
});

test('target line accepts an optional #label', () => {
  assert.deepEqual(parseTargetLine('example.com:443#Web server'),
    { host: 'example.com', port: 443, delay: null, label: 'Web server' });
  assert.deepEqual(parseTargetLine('example.com:22@30#SSH box'),
    { host: 'example.com', port: 22, delay: 30, label: 'SSH box' });
});

test('CSV puts a trailing [label] into its own column', () => {
  const csv = resultsToCsv('OPEN      example.com:443  (12 ms)  [Web server]');
  assert.equal(csv, 'status,target,detail,label\n"OPEN","example.com:443","12 ms","Web server"');
});

test('parseMac accepts colon, dash and plain formats', () => {
  const expected = Buffer.from('aabbccddeeff', 'hex');
  assert.deepEqual(parseMac('AA:BB:CC:DD:EE:FF'), expected);
  assert.deepEqual(parseMac('aa-bb-cc-dd-ee-ff'), expected);
  assert.deepEqual(parseMac('aabbccddeeff'), expected);
});

test('parseMac rejects bad input', () => {
  for (const bad of ['', 'AA:BB:CC:DD:EE', 'AA:BB:CC:DD:EE:GG', 'AA:BB-CC:DD:EE:FF', 'aabbccddeeff00', null]) {
    assert.equal(parseMac(bad), null, String(bad));
  }
});

test('buildMagicPacket is 102 bytes: 6x FF then MAC 16 times', () => {
  const p = buildMagicPacket('AA:BB:CC:DD:EE:FF');
  assert.equal(p.length, 102);
  assert.deepEqual(p.subarray(0, 6), Buffer.alloc(6, 0xff));
  for (let i = 0; i < 16; i++) assert.deepEqual(p.subarray(6 + i * 6, 12 + i * 6), Buffer.from('aabbccddeeff', 'hex'));
  assert.equal(buildMagicPacket('nope'), null);
});

test('formatReverseDns formats names, empty results and errors', () => {
  assert.equal(formatReverseDns('8.8.8.8', ['dns.google']), 'Reverse DNS for 8.8.8.8:\n  dns.google');
  assert.equal(formatReverseDns('10.0.0.9', []), 'No PTR record for 10.0.0.9.');
  assert.equal(formatReverseDns('10.0.0.9', null, 'ENOTFOUND'), 'No PTR record for 10.0.0.9.');
  assert.equal(formatReverseDns('10.0.0.9', null, 'ETIMEOUT'), 'Reverse lookup for 10.0.0.9 failed: ETIMEOUT');
});

test('subnetInfo calculates a /26', () => {
  assert.deepEqual(subnetInfo('192.168.1.130/26'), { network: '192.168.1.128', mask: '255.255.255.192', wildcard: '0.0.0.63',
    broadcast: '192.168.1.191', firstHost: '192.168.1.129', lastHost: '192.168.1.190', usableHosts: 62, prefix: 26 });
});

test('subnetInfo handles /0, /31, /32 and rejects bad input', () => {
  assert.equal(subnetInfo('10.1.2.3/0').network, '0.0.0.0');
  assert.equal(subnetInfo('10.1.2.3/0').usableHosts, 4294967294);
  assert.equal(subnetInfo('10.0.0.4/31').usableHosts, 2);
  assert.equal(subnetInfo('10.0.0.4/32').usableHosts, 1);
  for (const bad of ['10.0.0.1', '10.0.0.256/24', '10.0.0.1/33', 'a.b.c.d/8', '']) assert.equal(subnetInfo(bad), null, bad);
  assert.match(formatSubnetInfo(null), /Enter an IPv4/);
});

test('generatePassword respects length and character classes', () => {
  const rnd = max => Math.floor(Math.random() * max);
  for (const len of [8, 16, 64]) {
    const pw = generatePassword(len, rnd);
    assert.equal(pw.length, len);
    assert.match(pw, /[a-z]/); assert.match(pw, /[A-Z]/); assert.match(pw, /[0-9]/); assert.match(pw, /[!@#$%^&*\-_+=]/);
  }
  for (const bad of [7, 65, 12.5, 'x']) assert.equal(generatePassword(bad, rnd), null);
});

test('traceCommand builds per-platform commands', () => {
  assert.deepEqual(traceCommand('win32', 'example.com'), { cmd: 'tracert', args: ['-d', '-h', '20', '-w', '2000', 'example.com'] });
  assert.deepEqual(traceCommand('linux', ' example.com '), { cmd: 'traceroute', args: ['-n', '-m', '20', '-w', '2', 'example.com'] });
  assert.equal(traceCommand('darwin', '8.8.8.8').args.at(-1), '8.8.8.8');
});

test('traceCommand rejects unsafe or invalid hosts', () => {
  for (const bad of ['', '-h', '--help', 'a b', 'example.com; rm -rf /', '$(id)', 'a|b', null, 42]) {
    assert.equal(traceCommand('linux', bad), null, String(bad));
  }
  assert.ok(traceCommand('linux', '2001:db8::1', () => true));
});

test('latencyStats computes min, avg, max, jitter and loss', () => {
  assert.deepEqual(latencyStats([10, 20, null, 30]), { total: 4, received: 3, lost: 1, lossPct: 25, min: 10, avg: 20, max: 30, jitter: 10 });
  assert.equal(latencyStats([15]).jitter, 0);
});

test('latencyStats handles all failures and empty input', () => {
  const s = latencyStats([null, null]);
  assert.equal(s.lossPct, 100);
  assert.equal(s.avg, null);
  assert.match(formatLatencyStats('x:443', s), /No successful connections/);
  assert.equal(latencyStats([]).lossPct, 0);
});

test('formatLatencyStats prints a summary', () => {
  assert.equal(formatLatencyStats('example.com:443', latencyStats([10, 20, 30])),
    'Latency to example.com:443: 3/3 connected, 0% loss\nmin 10 ms   avg 20 ms   max 30 ms   jitter 10 ms');
});

const H = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

test('normalizeSha256 cleans and validates', () => {
  assert.equal(normalizeSha256(H.toUpperCase()), H);
  assert.equal(normalizeSha256('  sha256: ' + H + ' \n'), H);
  assert.equal(normalizeSha256(H.slice(0, 32) + ' ' + H.slice(32)), H);
  for (const bad of ['', 'abc', H + '0', 'z'.repeat(64), null]) assert.equal(normalizeSha256(bad), null, String(bad));
});

test('formatChecksumResult reports match, mismatch and invalid expected value', () => {
  assert.match(formatChecksumResult('a.bin', 0, H, ''), /SHA-256: e3b0/);
  assert.doesNotMatch(formatChecksumResult('a.bin', 0, H, ''), /Compare/);
  assert.match(formatChecksumResult('a.bin', 0, H, H.toUpperCase()), /MATCH\. The file matches/);
  assert.match(formatChecksumResult('a.bin', 0, H, 'f'.repeat(64)), /MISMATCH/);
  assert.match(formatChecksumResult('a.bin', 0, H, 'nope'), /not a valid SHA-256/);
});

test('portLookup by number, name and invalid input', () => {
  assert.equal(portLookup('3389'), 'Port 3389: RDP (Remote Desktop)');
  assert.match(portLookup('54321'), /not in the built-in list/);
  assert.equal(portLookup('0'), 'Port must be a number from 1 to 65535.');
  assert.equal(portLookup('70000'), 'Port must be a number from 1 to 65535.');
  assert.match(portLookup('MAIL'), /25 {2}SMTP/);
  assert.match(portLookup('MAIL'), /993 {2}IMAPS/);
  assert.match(portLookup('zzz'), /No common port matches/);
  assert.match(portLookup(''), /Enter a port number/);
});

test('convertTimestamp handles seconds, milliseconds and date strings', () => {
  const a = convertTimestamp('1765528200');
  assert.equal(a.utc, '2025-12-12T08:30:00.000Z');
  assert.equal(a.seconds, 1765528200);
  assert.equal(convertTimestamp('1765528200000').utc, a.utc);
  assert.equal(convertTimestamp('2025-12-12T08:30:00Z').milliseconds, 1765528200000);
  assert.equal(convertTimestamp('0').utc, '1970-01-01T00:00:00.000Z');
});

test('convertTimestamp rejects bad input', () => {
  for (const bad of ['', 'not a date', '99999999999999999999', null]) assert.equal(convertTimestamp(bad), null, String(bad));
  assert.match(formatTimestamp(null), /Enter a Unix timestamp/);
  assert.match(formatTimestamp(convertTimestamp('0')), /Unix seconds:  0/);
});

test('formatEmailAuth reports a healthy domain', () => {
  const out = formatEmailAuth('example.com', { values: ['10 mx.example.com'] },
    { values: ['google-site-verification=abc', 'v=spf1 include:_spf.example.com -all'] },
    { values: ['v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100'] });
  assert.match(out, /MX:    OK: 10 mx\.example\.com/);
  assert.match(out, /SPF:   OK: v=spf1 include:_spf\.example\.com -all\n {4}Policy: strict \(-all\)/);
  assert.match(out, /DMARC: OK: policy reject; pct=100, reports to mailto:d@example\.com/);
});

test('formatEmailAuth flags missing and risky records', () => {
  const out = formatEmailAuth('x.test', { error: 'ENODATA' }, { values: ['v=spf1 +all'] }, { values: ['v=DMARC1; p=none'] });
  assert.match(out, /MX:    MISSING/);
  assert.match(out, /allows everyone/);
  assert.match(out, /monitoring only/);
  assert.match(out, /no rua= report address/);
  const out2 = formatEmailAuth('x.test', { values: ['5 a.x.test'] }, { values: ['v=spf1 -all', 'v=spf1 ~all'] }, { error: 'ENOTFOUND' });
  assert.match(out2, /2 SPF records found/);
  assert.match(out2, /DMARC: MISSING/);
});

test('formatEmailAuth shows lookup errors and invalid DMARC', () => {
  const out = formatEmailAuth('x.test', { error: 'ETIMEOUT' }, { error: 'ESERVFAIL' }, { values: ['v=DMARC1; rua=mailto:a@x.test'] });
  assert.match(out, /MX:    ERROR: ETIMEOUT/);
  assert.match(out, /SPF:   ERROR: SPF lookup failed \(ESERVFAIL\)/);
  assert.match(out, /no valid p= policy/);
});

const BOOK = `# my devices
Front desk PC | pc-front.lan | AA:BB:CC:00:11:22 | Reception, Win 11
Printer 2F | 10.0.2.15
Spare laptop | | aa-bb-cc-33-44-55 | In the cupboard | drawer 2`;

test('parseDevices reads lines, skips comments, keeps pipes in notes', () => {
  const { devices, errors } = parseDevices(BOOK);
  assert.equal(errors.length, 0);
  assert.equal(devices.length, 3);
  assert.deepEqual(devices[1], { name: 'Printer 2F', host: '10.0.2.15', mac: '', notes: '' });
  assert.equal(devices[2].notes, 'In the cupboard | drawer 2');
});

test('parseDevices reports bad lines with line numbers', () => {
  const { devices, errors } = parseDevices('ok | a.lan\n | b.lan\nx | bad host! \ny | z.lan | nope');
  assert.equal(devices.length, 1);
  assert.deepEqual(errors, ['Line 2: missing device name.', 'Line 3: "bad host!" is not a valid host.', 'Line 4: "nope" is not a valid MAC address.']);
});

test('findDevices matches name, host, notes and MAC fragments', () => {
  const { devices } = parseDevices(BOOK);
  assert.deepEqual(findDevices(devices, 'FRONT').map(d => d.name), ['Front desk PC']);
  assert.deepEqual(findDevices(devices, '10.0.2').map(d => d.name), ['Printer 2F']);
  assert.deepEqual(findDevices(devices, 'cupboard').map(d => d.name), ['Spare laptop']);
  assert.deepEqual(findDevices(devices, 'aabbcc3344').map(d => d.name), ['Spare laptop']);
  assert.deepEqual(findDevices(devices, ''), []);
});

test('formatDevices lists devices and problems', () => {
  const out = formatDevices(parseDevices('A | a.lan | AA:BB:CC:00:11:22 | note').devices, ['Line 9: oops']);
  assert.equal(out, '1 device\nA  host a.lan  MAC AA:BB:CC:00:11:22\n    note\n\nProblems:\nLine 9: oops');
});

test('sanitizeSettings keeps only dark or light theme', () => {
  assert.equal(sanitizeSettings({ theme: 'light' }).theme, 'light');
  assert.equal(sanitizeSettings({ theme: 'purple' }).theme, 'dark');
  assert.equal(sanitizeSettings({}).theme, 'dark');
});

test('buildDiagnosticReport lays out titled sections', () => {
  const out = buildDiagnosticReport([{ title: 'System', text: 'OS: X\n' }, { title: 'DNS', text: '' }], new Date('2026-12-12T08:30:00Z'));
  assert.equal(out, 'IT Helpdesk diagnostic report\nGenerated: 2026-12-12T08:30:00.000Z\n\n== System ==\nOS: X\n\n== DNS ==\n(no output)');
});

test('formatInterfaces skips loopback and adapters without addresses', () => {
  const out = formatInterfaces({
    lo: [{ family: 'IPv4', address: '127.0.0.1', internal: true, mac: '00:00:00:00:00:00' }],
    eth0: [{ family: 'IPv4', address: '10.0.0.5', cidr: '10.0.0.5/24', internal: false, mac: 'aa:bb:cc:00:11:22' },
           { family: 'IPv6', address: 'fe80::1', cidr: 'fe80::1/64', internal: false, mac: 'aa:bb:cc:00:11:22' }],
    down0: []
  });
  assert.equal(out, 'eth0  MAC aa:bb:cc:00:11:22\n  IPv4  10.0.0.5  (10.0.0.5/24)\n  IPv6  fe80::1  (fe80::1/64)');
  assert.equal(formatInterfaces({}), 'No active network adapters found.');
});

test('passwordStrength rates weak and strong passwords', () => {
  assert.equal(passwordStrength('password1').rating, 'Weak');
  assert.match(passwordStrength('password1').issues.join(), /very common word/);
  assert.match(passwordStrength('aaaaaaaaaaaa').issues.join(), /one character repeated/);
  assert.match(passwordStrength('abcd1234Xy').issues.join(), /sequence/);
  const strong = passwordStrength('k7#Rm2!vQz9&Lp4x');
  assert.equal(strong.rating, 'Strong');
  assert.deepEqual(strong.issues, []);
  assert.equal(passwordStrength(''), null);
});

test('formatPasswordStrength never echoes the password', () => {
  const pw = 'Sup3r-Secret-Word!';
  const out = formatPasswordStrength(passwordStrength(pw));
  assert.ok(!out.includes('Secret'));
  assert.match(out, /^Rating: /);
  assert.match(formatPasswordStrength(null), /not saved/);
});

test('convertText round-trips Base64, URL and hex', () => {
  for (const [enc, dec, text] of [['b64enc', 'b64dec', 'héllo wörld ✓'], ['urlenc', 'urldec', 'a b&c=d/é'], ['hexenc', 'hexdec', 'Hi there']]) {
    const e = convertText(enc, text);
    assert.equal(e.ok, true);
    assert.equal(convertText(dec, e.text).text, text);
  }
  assert.equal(convertText('b64enc', 'hello').text, 'aGVsbG8=');
  assert.equal(convertText('b64dec', 'aGVsbG8').text, 'hello');
  assert.equal(convertText('hexdec', '0x48:69').text, 'Hi');
});

test('convertText reports invalid input', () => {
  assert.equal(convertText('b64dec', 'not base64!').ok, false);
  assert.equal(convertText('hexdec', 'abc').ok, false);
  assert.equal(convertText('urldec', '%E0%A4%A').ok, false);
  assert.equal(convertText('nope', 'x').ok, false);
});

const b64u = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const JWT = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: '42', iat: 1765528200, exp: 1765531800 })}.sig`;

test('decodeJwt and formatJwt show claims, dates and expiry', () => {
  const info = decodeJwt('Bearer ' + JWT);
  assert.equal(info.payload.sub, '42');
  const before = formatJwt(info, Date.parse('2025-12-12T08:45:00Z'));
  assert.match(before, /Issued at: 2025-12-12T08:30:00\.000Z/);
  assert.match(before, /Expires: 2025-12-12T09:30:00\.000Z/);
  assert.match(before, /Status: not expired yet/);
  assert.match(before, /NOT verified/);
  assert.match(formatJwt(info, Date.parse('2026-01-01T00:00:00Z')), /Status: EXPIRED/);
});

test('decodeJwt rejects things that are not JWTs', () => {
  for (const bad of ['', 'a.b', 'a.b.c', 'x y.z.w', null]) assert.equal(decodeJwt(bad), null, String(bad));
  assert.match(formatJwt(null), /does not look like a JWT/);
});

test('normalizeUrl adds https and rejects other schemes', () => {
  assert.equal(normalizeUrl('example.com'), 'https://example.com/');
  assert.equal(normalizeUrl(' http://example.com/a?b=1 '), 'http://example.com/a?b=1');
  for (const bad of ['', 'ftp://example.com', 'file:///etc/passwd', 'javascript:alert(1)', 'http://', null]) assert.equal(normalizeUrl(bad), null, String(bad));
});

test('resolveLocation handles relative and absolute redirects', () => {
  assert.equal(resolveLocation('https://a.test/x/y', '/login'), 'https://a.test/login');
  assert.equal(resolveLocation('https://a.test/x/y', 'z'), 'https://a.test/x/z');
  assert.equal(resolveLocation('https://a.test/', 'http://b.test/p'), 'http://b.test/p');
  assert.equal(resolveLocation('https://a.test/', 'ftp://b.test/'), null);
});

test('formatRedirectChain describes hops and the final destination', () => {
  const out = formatRedirectChain([
    { url: 'http://a.test/', status: 301, location: 'https://a.test/' },
    { url: 'https://a.test/', status: 200, server: 'nginx', contentType: 'text/html' }]);
  assert.match(out, /1\. http:\/\/a\.test\/\n {3}Status 301 {2}\(-> https:\/\/a\.test\/\)/);
  assert.match(out, /Final destination: https:\/\/a\.test\/ \(status 200\) after 1 redirect\./);
  assert.match(formatRedirectChain([{ url: 'https://x.test/', error: 'ENOTFOUND' }]), /Stopped: the last request failed/);
  assert.match(formatRedirectChain([{ url: 'u', status: 302, location: 'u' }], 'Stopped: redirect loop detected.'), /redirect loop/);
});

test('formatResolverCompare flags agreement and disagreement', () => {
  const r = (name, v) => ({ name, server: name + '-ip', values: v });
  assert.match(formatResolverCompare('a.test', [r('G', ['1.1.1.1', '2.2.2.2']), r('C', ['2.2.2.2', '1.1.1.1'])]), /All resolvers agree\./);
  assert.match(formatResolverCompare('a.test', [r('G', ['1.1.1.1']), r('C', ['9.9.9.9'])]), /DISAGREE/);
  assert.match(formatResolverCompare('a.test', [r('G', ['1.1.1.1']), { name: 'C', server: 'x', error: 'ETIMEOUT' }]), /some failed/);
  assert.match(formatResolverCompare('a.test', [{ name: 'G', server: 'x', error: 'ETIMEOUT' }]), /All resolvers failed/);
});

test('parseZoneInput converts wall-clock time in a zone to UTC', () => {
  assert.equal(new Date(parseZoneInput('2026-12-12 09:00 America/New_York').ms).toISOString(), '2026-12-12T14:00:00.000Z');
  assert.equal(new Date(parseZoneInput('2026-07-01 09:00 America/New_York').ms).toISOString(), '2026-07-01T13:00:00.000Z');
  assert.equal(new Date(parseZoneInput('2026-12-12 18:30 Asia/Kolkata').ms).toISOString(), '2026-12-12T13:00:00.000Z');
  assert.equal(new Date(parseZoneInput('2026-12-12T09:00', 'Europe/Berlin').ms).toISOString(), '2026-12-12T08:00:00.000Z');
});

test('parseZoneInput rejects bad input', () => {
  for (const bad of ['', 'tomorrow', '2026-13-01 09:00', '2026-12-12 25:00', '2026-02-31 09:00', '2026-12-12 09:00 Mars/Base', null]) {
    assert.equal(parseZoneInput(bad), null, String(bad));
  }
});

test('formatZoneTimes lists zones and marks the input zone', () => {
  const out = formatZoneTimes(parseZoneInput('2026-12-12 09:00 America/New_York'), ['UTC', 'Europe/London', 'Asia/Tokyo']);
  const lines = out.split('\n');
  assert.match(lines[0], /^America\/New_York +2026-12-12 09:00 .*<- input$/);
  assert.match(out, /UTC +2026-12-12 14:00/);
  assert.match(out, /Asia\/Tokyo +2026-12-12 23:00/);
  assert.match(formatZoneTimes(null), /Enter a time like/);
});

test('classifyIp recognises IPv4 ranges', () => {
  const kind = ip => classifyIp(ip).kind;
  assert.match(kind('10.1.2.3'), /^Private/);
  assert.match(kind('172.16.0.1'), /^Private/);
  assert.match(kind('172.32.0.1'), /^Public/);
  assert.match(kind('192.168.1.1'), /^Private/);
  assert.match(kind('127.0.0.1'), /^Loopback/);
  assert.match(kind('169.254.3.7'), /APIPA/);
  assert.match(classifyIp('169.254.3.7').note, /DHCP/);
  assert.match(kind('100.64.0.1'), /Carrier-grade/);
  assert.match(kind('224.0.0.251'), /^Multicast/);
  assert.match(kind('255.255.255.255'), /broadcast/);
  assert.match(kind('8.8.8.8'), /^Public/);
});

test('classifyIp recognises IPv6 ranges and rejects junk', () => {
  const kind = ip => classifyIp(ip).kind;
  assert.match(kind('::1'), /^Loopback/);
  assert.match(kind('::'), /^Unspecified/);
  assert.match(kind('fe80::1ff:fe23:4567:890a'), /^Link-local/);
  assert.match(kind('fd12:3456:789a::1'), /^Unique local/);
  assert.match(kind('ff02::1'), /^Multicast/);
  assert.match(kind('2001:db8::1'), /^Documentation/);
  assert.match(kind('2606:4700:4700::1111'), /^Global unicast/);
  assert.match(kind('::ffff:192.168.1.5'), /IPv4-mapped address, Private/);
  for (const bad of ['', '1.2.3', '256.1.1.1', 'hello', null]) assert.equal(classifyIp(bad), null, String(bad));
  assert.match(formatIpClass(null), /valid IPv4 or IPv6/);
});

test('parseTransfer and formatTransfer estimate times', () => {
  assert.equal(formatTransfer(parseTransfer('1 GB at 8 Mbps')).split('\n')[1], 'Ideal: 16 min 40 s');
  assert.match(formatTransfer(parseTransfer('100 MB @ 100 MB/s')), /Ideal: 1 s/);
  assert.match(formatTransfer(parseTransfer('2 TB at 1 Gbps')), /Ideal: 4 h 26 min/);
  assert.match(formatTransfer(parseTransfer('10 gb at 50 mbps')), /Realistic/);
  for (const bad of ['', '10 GB', '0 GB at 5 Mbps', 'abc at 5 Mbps', '5 XB at 5 Mbps']) assert.equal(parseTransfer(bad), null, bad);
  assert.match(formatTransfer(null), /Enter a size and speed/);
});

test('buildTicketNote formats fields and numbers steps', () => {
  const out = buildTicketNote({ user: ' Ana ', device: 'PC-17', issue: 'No network', steps: '1. Checked cable\n- Renewed IP\n\n* Rebooted',
    outcome: 'Fixed', followUp: 'Check in 2 days', attachment: 'Network: OK' }, new Date('2026-12-12T08:30:00Z'));
  assert.equal(out, ['Ticket note, 2026-12-12 08:30 UTC', 'User: Ana', 'Device: PC-17', 'Issue: No network', 'Steps taken:',
    '  1. Checked cable', '  2. Renewed IP', '  3. Rebooted', 'Outcome: Fixed', 'Follow-up: Check in 2 days', '', 'Tool output:', 'Network: OK'].join('\n'));
});

test('buildTicketNote leaves out empty fields and returns null when all are empty', () => {
  const out = buildTicketNote({ issue: 'Printer jam' }, new Date('2026-12-12T08:30:00Z'));
  assert.equal(out, 'Ticket note, 2026-12-12 08:30 UTC\nIssue: Printer jam');
  assert.equal(buildTicketNote({ user: '  ', steps: '\n\n' }), null);
  assert.equal(buildTicketNote(null), null);
});

const SNIPS = `ignored text before the first heading
## Password reset
Hi, I have reset your password.
Please change it at next sign-in.

## VPN help
Please reinstall the VPN client.
##   Empty one
## Printer offline
Turn the printer off and on again.`;

test('parseSnippets reads blocks, keeps line breaks, skips empty ones', () => {
  const s = parseSnippets(SNIPS);
  assert.deepEqual(s.map(x => x.name), ['Password reset', 'VPN help', 'Printer offline']);
  assert.equal(s[0].body, 'Hi, I have reset your password.\nPlease change it at next sign-in.');
  assert.deepEqual(parseSnippets(''), []);
});

test('findSnippets and formatSnippetResult return text, lists or hints', () => {
  const s = parseSnippets(SNIPS);
  assert.deepEqual(findSnippets(s, 'VPN').map(x => x.name), ['VPN help']);
  assert.deepEqual(findSnippets(s, 'please').map(x => x.name), ['Password reset', 'VPN help']);
  assert.deepEqual(findSnippets(s, 'turn off').map(x => x.name), ['Printer offline']);
  assert.equal(formatSnippetResult(findSnippets(s, 'vpn'), 'vpn'), 'Please reinstall the VPN client.');
  assert.match(formatSnippetResult(findSnippets(s, 'please'), 'please'), /2 replies match[\s\S]*Password reset[\s\S]*VPN help/);
  assert.equal(formatSnippetResult([], 'zzz'), 'No saved reply matches "zzz".');
  assert.match(formatSnippetResult([], ''), /No saved replies yet/);
});

const RDAP = {
  ldhName: 'EXAMPLE.COM',
  status: ['client transfer prohibited'],
  events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }, { eventAction: 'expiration', eventDate: '2027-01-11T00:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-08-14T07:01:00Z' }],
  nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }, { ldhName: 'B.IANA-SERVERS.NET' }],
  entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Registrar, Inc.']]] }]
};

test('formatRdapDomain summarises registration details', () => {
  const out = formatRdapDomain(RDAP, Date.parse('2026-12-13T00:00:00Z'));
  assert.equal(out, ['Domain: example.com', 'Registrar: Example Registrar, Inc.', 'Registered: 1995-08-14', 'Expires: 2027-01-11 (WARNING: 29 days left)',
    'Last changed: 2026-08-14', 'Name servers: a.iana-servers.net, b.iana-servers.net', 'Status: client transfer prohibited'].join('\n'));
});

test('formatRdapDomain flags far-off, past and missing expiry and bad data', () => {
  assert.match(formatRdapDomain(RDAP, Date.parse('2026-01-01T00:00:00Z')), /Expires: 2027-01-11 \(375 days left\)/);
  assert.match(formatRdapDomain(RDAP, Date.parse('2027-01-15T00:00:00Z')), /EXPIRED 4 days ago/);
  assert.match(formatRdapDomain({ ldhName: 'x.test' }), /Expires: unknown/);
  assert.match(formatRdapDomain({ ldhName: 'x.test' }), /Registrar: unknown/);
  assert.match(formatRdapDomain(null), /No registration details/);
  assert.match(formatRdapDomain({}), /No registration details/);
});

test('formatTimings breaks a request into phases and names the slowest', () => {
  const out = formatTimings({ url: 'https://a.test/', address: '1.2.3.4', lookup: 20, connect: 50, secureConnect: 110, firstByte: 900, end: 950, status: 200, bytes: 4096, truncated: false });
  assert.equal(out, ['https://a.test/  (1.2.3.4)', 'Status 200, 4096 bytes', '',
    'DNS lookup                 20 ms', 'TCP connect                30 ms', 'TLS handshake              60 ms',
    'Waiting for first byte    790 ms', 'Download                   50 ms', 'Total                     950 ms', '',
    'Slowest part: waiting for first byte (790 ms of 950 ms).'].join('\n'));
});

test('formatTimings skips missing phases and handles plain http, fast and truncated responses', () => {
  const out = formatTimings({ url: 'http://a.test/', lookup: 5, connect: 15, secureConnect: null, firstByte: 40, end: 45, status: 301, bytes: 0, truncated: false });
  assert.doesNotMatch(out, /TLS/);
  assert.doesNotMatch(out, /Slowest/);
  const big = formatTimings({ url: 'https://a.test/', lookup: 5, connect: 15, secureConnect: 30, firstByte: 60, end: 500, status: 200, bytes: 1000000, truncated: true });
  assert.match(big, /Download \(stopped at 1 MB\)/);
  assert.match(big, /1000000\+ bytes|1000000 bytes\+/);
  assert.match(formatTimings(null), /Enter a web address/);
});

test('parseHostsFile ignores comments and blank or invalid lines', () => {
  const e = parseHostsFile('# comment\n127.0.0.1 localhost # inline\n\n::1 localhost ip6-localhost\n10.0.0.5 intranet.corp wiki.corp\nnot-an-ip foo\n10.0.0.6\n');
  assert.deepEqual(e, [{ ip: '127.0.0.1', names: ['localhost'] }, { ip: '::1', names: ['localhost', 'ip6-localhost'] }, { ip: '10.0.0.5', names: ['intranet.corp', 'wiki.corp'] }]);
});

test('formatHostsFile reports standard files and custom overrides', () => {
  assert.equal(formatHostsFile(parseHostsFile('127.0.0.1 localhost\n::1 localhost'), '/etc/hosts'),
    '/etc/hosts: 2 active entries\nOnly standard localhost entries. Nothing here redirects other sites.');
  const out = formatHostsFile(parseHostsFile('127.0.0.1 localhost\n1.2.3.4 bank.example.com\n127.0.0.1 ads.example.net'), 'hosts');
  assert.match(out, /2 custom entries \(these override DNS/);
  assert.match(out, /1\.2\.3\.4 {2}bank\.example\.com/);
  assert.match(out, /127\.0\.0\.1 {2}ads\.example\.net/);
  assert.match(formatHostsFile(null, '/x'), /Could not read \/x/);
});

test('formatProxyInfo shows the resolved proxy, env vars and hides passwords', () => {
  assert.equal(formatProxyInfo({}, 'DIRECT'), 'Proxy used for https://example.com: none (direct connection)\nEnvironment variables: no proxy variables set.');
  const out = formatProxyInfo({ HTTPS_PROXY: 'http://bob:secret@proxy.corp:8080', no_proxy: 'localhost' }, 'PROXY proxy.corp:8080');
  assert.match(out, /Proxy used for https:\/\/example\.com: PROXY proxy\.corp:8080/);
  assert.match(out, /HTTPS_PROXY: http:\/\/bob:\*\*\*@proxy\.corp:8080/);
  assert.match(out, /NO_PROXY: localhost/);
  assert.ok(!out.includes('secret'));
  assert.match(formatProxyInfo({}, ''), /unknown/);
});

test('parseSla adds round-the-clock hours', () => {
  const r = parseSla('2026-12-11 16:30 UTC 4h');
  assert.equal(new Date(r.dueMs).toISOString(), '2026-12-11T20:30:00.000Z');
  assert.equal(r.business, false);
});

test('parseSla business hours skip evenings and weekends', () => {
  const iso = text => new Date(parseSla(text).dueMs).toISOString();
  assert.equal(iso('2026-12-11 16:30 UTC 8h business'), '2026-12-14T16:30:00.000Z');
  assert.equal(iso('2026-12-10 10:00 UTC 2h business'), '2026-12-10T12:00:00.000Z');
  assert.equal(iso('2026-12-12 10:00 UTC 1h business'), '2026-12-14T10:00:00.000Z');
  assert.equal(iso('2026-12-10 07:00 UTC 1h business'), '2026-12-10T10:00:00.000Z');
  assert.equal(iso('2026-12-10 18:00 UTC 1h business'), '2026-12-11T10:00:00.000Z');
  assert.equal(iso('2026-12-10 09:00 UTC 16h business'), '2026-12-11T17:00:00.000Z');
});

test('parseSla business hours respect the zone', () => {
  assert.equal(new Date(parseSla('2026-12-11 16:30 America/New_York 1h business').dueMs).toISOString(), '2026-12-14T14:30:00.000Z');
  assert.equal(new Date(parseSla('2026-12-11 16:30 1.5h', 'Asia/Kolkata').dueMs).toISOString(), '2026-12-11T12:30:00.000Z');
});

test('parseSla rejects bad input and formatSla reports status', () => {
  for (const bad of ['', '2026-12-11 16:30', '2026-12-11 16:30 0h', '2026-12-11 16:30 Mars/Base 2h', 'tomorrow 4h', '2026-12-11 16:30 5000h', null]) {
    assert.equal(parseSla(bad), null, String(bad));
  }
  assert.match(formatSla(null), /Enter the ticket start/);
  const r = parseSla('2026-12-11 16:30 UTC 4h');
  assert.match(formatSla(r, Date.parse('2026-12-11T17:00:00Z')), /Now:   3 h 30 min left/);
  assert.match(formatSla(r, Date.parse('2026-12-11T20:00:00Z')), /DUE SOON: 0 h 30 min left/);
  assert.match(formatSla(r, Date.parse('2026-12-11T21:00:00Z')), /BREACHED 0 h 30 min ago/);
  assert.match(formatSla(parseSla('2026-12-11 16:30 UTC 8h business')), /8 business hours \(Mon-Fri/);
});

test('formatSpeedTest converts bytes and time to Mbps with a rating', () => {
  const out = formatSpeedTest({ bytes: 25000000, ms: 4000, ttfbMs: 87.4, complete: true, host: 'speed.example' });
  assert.match(out, /^Download speed: 50 Mbps \(6\.3 MB\/s\)/);
  assert.match(out, /Downloaded 25 MB in 4 s\n/);
  assert.match(out, /Time to first byte: 87 ms/);
  assert.match(out, /\nGood\./);
  assert.match(out, /Measured against speed\.example/);
});

test('formatSpeedTest rates slow links, notes early stops and handles no data', () => {
  assert.match(formatSpeedTest({ bytes: 1000000, ms: 8000, complete: false }), /Download speed: 1 Mbps[\s\S]*stopped early[\s\S]*Very slow/);
  assert.match(formatSpeedTest({ bytes: 3000000, ms: 4000, complete: true }), /Download speed: 6 Mbps[\s\S]*Slow:/);
  assert.match(formatSpeedTest({ bytes: 100000000, ms: 1000, complete: true }), /Download speed: 800 Mbps[\s\S]*Very fast/);
  assert.match(formatSpeedTest({ bytes: 25000000, ms: 8000, complete: true }), /Download speed: 25 Mbps[\s\S]*Fair:/);
  for (const bad of [null, {}, { bytes: 0, ms: 100 }, { bytes: 5, ms: 0 }]) assert.match(formatSpeedTest(bad), /did not receive any data/);
});
