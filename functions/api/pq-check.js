// Post-quantum TLS key-agreement probe for tools/post-quantum-checker.html.
//
// GET /api/pq-check?host=example.com[&port=443]
//
// Browsers cannot see which TLS key-exchange group a third-party server picks, so this
// Pages Function opens raw TCP sockets (cloudflare:sockets) and sends hand-built TLS 1.3
// ClientHellos. Each probe offers exactly one key share; the server's first reply tells us
// whether it accepted that group (ServerHello), asked for another one (HelloRetryRequest),
// or refused (alert). We never complete a handshake: the socket is closed after the first
// server flight, so no application data is sent.
//
// Group code points: IANA TLS Supported Groups registry
// https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8
//
// Limitation: Workers cannot open TCP sockets to Cloudflare IP ranges
// (https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/#considerations).
// Hosts that resolve into those ranges are reported as "cloudflare" instead of probed;
// Cloudflare documents PQ hybrid key agreement on all TLS 1.3 edge traffic.

import { connect } from 'cloudflare:sockets';

const GROUPS = {
    X25519MLKEM768:        { id: 0x11ec, pq: true,  std: 'RFC 10024', label: 'X25519MLKEM768' },
    SecP256r1MLKEM768:     { id: 0x11eb, pq: true,  std: 'RFC 10024', label: 'SecP256r1MLKEM768' },
    SecP384r1MLKEM1024:    { id: 0x11ed, pq: true,  std: 'RFC 10024', label: 'SecP384r1MLKEM1024' },
    MLKEM768:              { id: 0x0201, pq: true,  std: 'draft-ietf-tls-mlkem', label: 'MLKEM768 (pure)' },
    MLKEM1024:             { id: 0x0202, pq: true,  std: 'draft-ietf-tls-mlkem', label: 'MLKEM1024 (pure)' },
    X25519Kyber768Draft00: { id: 0x6399, pq: true,  std: 'obsolete pre-standard Kyber', label: 'X25519Kyber768Draft00' },
    x25519:                { id: 0x001d, pq: false, std: 'RFC 8446', label: 'x25519' },
    secp256r1:             { id: 0x0017, pq: false, std: 'RFC 8446', label: 'secp256r1' },
    secp384r1:             { id: 0x0018, pq: false, std: 'RFC 8446', label: 'secp384r1' },
};
const GROUP_BY_ID = Object.fromEntries(Object.values(GROUPS).map(g => [g.id, g.label]));
const PQ_PROBES = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024', 'X25519Kyber768Draft00'];

// https://www.cloudflare.com/ips-v4 and /ips-v6 (fetched 2026-12-06).
const CF_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
const CF_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'];

const PROBE_TIMEOUT_MS = 6000;
// Direct-TLS ports only (HTTPS, alt-HTTPS, FortiGate/SSL-VPN, SMTPS submission, IMAPS, POP3S, LDAPS, DoT, SIP-TLS).
// A fixed list keeps the endpoint from being used as a general port scanner.
const ALLOWED_PORTS = [443, 8443, 4443, 10443, 9443, 465, 993, 995, 636, 853, 5061];
// SSH ports: read the server's SSH banner and KEXINIT (RFC 4253 §4.2, §7.1) instead of TLS.
const SSH_PORTS = [22, 2222];
const SSH_PQ_RE = /mlkem|sntrup|kyber|frodo|ntru/i;
const CACHE_TTL_S = 600;
const HRR_RANDOM = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

// ---------- helpers ----------
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const u16 = n => [(n >> 8) & 0xff, n & 0xff];
const u24 = n => [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
function cat(...parts) {
    const len = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(len);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
}
const vec16 = b => cat(new Uint8Array(u16(b.length)), b);
const vec8 = b => cat(new Uint8Array([b.length]), b);
const ext = (type, body) => cat(new Uint8Array(u16(type)), vec16(body));

// ML-KEM encapsulation key (FIPS 203): k*256 coefficients < q packed 12 bits each, then 32-byte rho.
// Servers run the FIPS 203 modulus check, so random bytes would be rejected; random coefficients < q pass.
function mlkemEk(k) {
    const n = k * 256;
    const coeffs = new Uint16Array(n);
    let i = 0;
    while (i < n) {
        for (const v of crypto.getRandomValues(new Uint16Array(n))) {
            const c = v & 0x0fff;
            if (c < 3329) { coeffs[i++] = c; if (i === n) break; }
        }
    }
    const out = new Uint8Array(n * 3 / 2 + 32);
    for (let j = 0; j < n; j += 2) {
        const a = coeffs[j], b = coeffs[j + 1], o = j * 3 / 2;
        out[o] = a & 0xff; out[o + 1] = (a >> 8) | ((b & 0x0f) << 4); out[o + 2] = b >> 4;
    }
    out.set(rand(32), n * 3 / 2);
    return out;
}

async function ecPoint(curve) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: curve }, true, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
}

async function keyShareFor(name) {
    switch (name) {
        case 'X25519MLKEM768': return cat(mlkemEk(3), rand(32));                     // ML-KEM first, then X25519
        case 'SecP256r1MLKEM768': return cat(await ecPoint('P-256'), mlkemEk(3));     // ECDH first
        case 'SecP384r1MLKEM1024': return cat(await ecPoint('P-384'), mlkemEk(4));
        case 'MLKEM768': return mlkemEk(3);
        case 'MLKEM1024': return mlkemEk(4);
        case 'X25519Kyber768Draft00': return cat(rand(32), mlkemEk(3));               // X25519 first, Kyber768 pk
        case 'x25519': return rand(32);
        case 'secp256r1': return ecPoint('P-256');
        default: throw new Error('no key share for ' + name);
    }
}

// Build a ClientHello that offers TLS 1.3 and 1.2, lists `groups` in supported_groups and sends key
// shares for `shares` only. TLS 1.2 suites are included so a 1.2-only server answers with a
// ServerHello instead of an alert, which lets us report "no TLS 1.3".
async function clientHello(host, groups, shares) {
    const isIp = /^[0-9.]+$/.test(host) || host.includes(':');
    const exts = [];
    if (!isIp) {
        const name = new TextEncoder().encode(host);
        exts.push(ext(0x0000, vec16(cat(new Uint8Array([0]), vec16(name)))));
    }
    exts.push(ext(0x000a, vec16(new Uint8Array(groups.flatMap(g => u16(GROUPS[g].id))))));
    exts.push(ext(0x000b, vec8(new Uint8Array([0]))));
    exts.push(ext(0x000d, vec16(new Uint8Array([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0201].flatMap(u16)))));
    const alpn = ['h2', 'http/1.1'].map(p => vec8(new TextEncoder().encode(p)));
    exts.push(ext(0x0010, vec16(cat(...alpn))));
    exts.push(ext(0x0017, new Uint8Array(0)));                       // extended_master_secret
    exts.push(ext(0x002b, vec8(new Uint8Array([0x03, 0x04, 0x03, 0x03])))); // supported_versions
    exts.push(ext(0x002d, vec8(new Uint8Array([0x01]))));               // psk_dhe_ke
    const ks = [];
    for (const s of shares) ks.push(cat(new Uint8Array(u16(GROUPS[s].id)), vec16(await keyShareFor(s))));
    exts.push(ext(0x0033, vec16(cat(...ks))));
    exts.push(ext(0xff01, vec8(new Uint8Array(0))));                   // renegotiation_info

    const suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8].flatMap(u16);
    const body = cat(
        new Uint8Array([0x03, 0x03]), rand(32), vec8(rand(32)),
        vec16(new Uint8Array(suites)), new Uint8Array([1, 0]), vec16(cat(...exts)));
    const hs = cat(new Uint8Array([0x01, ...u24(body.length)]), body);
    return cat(new Uint8Array([0x16, 0x03, 0x01, ...u16(hs.length)]), hs);
}

const ALERTS = { 40: 'handshake_failure', 47: 'illegal_parameter', 50: 'decode_error', 70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error', 112: 'unrecognized_name' };

// Parse the first server flight: a TLS alert or the ServerHello / HelloRetryRequest.
function parseServer(buf) {
    if (buf.length < 5) return null;
    const type = buf[0], len = (buf[3] << 8) | buf[4];
    if (type === 0x15 && buf.length >= 7) return { kind: 'alert', alert: ALERTS[buf[6]] || 'alert_' + buf[6] };
    if (type !== 0x16) return { kind: 'garbage' };
    if (buf.length < 5 + 4) return null;
    if (buf[5] !== 0x02) return { kind: 'garbage' };
    const hlen = (buf[6] << 16) | (buf[7] << 8) | buf[8];
    if (hlen + 4 > len) {
        // ServerHello split across records is legal but rare; fall through and parse what we have.
    }
    if (buf.length < 9 + hlen) return null;
    const sh = buf.subarray(9, 9 + hlen);
    let p = 0;
    const legacy = (sh[p] << 8) | sh[p + 1]; p += 2;
    const random = hex(sh.subarray(p, p + 32)); p += 32;
    const sidLen = sh[p]; p += 1 + sidLen;
    const suite = (sh[p] << 8) | sh[p + 1]; p += 2;
    p += 1; // compression
    let version = legacy, group = null;
    if (p + 2 <= sh.length) {
        const extEnd = p + 2 + ((sh[p] << 8) | sh[p + 1]); p += 2;
        while (p + 4 <= extEnd) {
            const t = (sh[p] << 8) | sh[p + 1], l = (sh[p + 2] << 8) | sh[p + 3];
            const d = sh.subarray(p + 4, p + 4 + l);
            if (t === 0x002b && l >= 2) version = (d[0] << 8) | d[1];
            if (t === 0x0033 && l >= 2) group = (d[0] << 8) | d[1];
            p += 4 + l;
        }
    }
    return { kind: random === HRR_RANDOM ? 'hrr' : 'serverhello', version, suite, group };
}

async function probe(host, port, groups, shares) {
    const hello = await clientHello(host, groups, shares);
    let socket;
    const t0 = Date.now();
    const timer = new Promise(resolve => setTimeout(() => resolve({ kind: 'timeout' }), PROBE_TIMEOUT_MS));
    const work = (async () => {
        socket = connect({ hostname: host, port });
        const w = socket.writable.getWriter();
        await w.write(hello);
        const r = socket.readable.getReader();
        let buf = new Uint8Array(0);
        while (buf.length < 16384) {
            const { value, done } = await r.read();
            if (done) return parseServer(buf) || { kind: 'closed' };
            buf = cat(buf, value);
            const res = parseServer(buf);
            if (res) return res;
        }
        return { kind: 'garbage' };
    })().catch(e => ({ kind: 'error', error: String(e && e.message || e) }));
    const res = await Promise.race([work, timer]);
    try { socket && socket.close(); } catch (_) { /* ignore */ }
    res.ms = Date.now() - t0;
    return res;
}

function describe(res, offered) {
    const out = { result: res.kind, ms: res.ms };
    if (res.error) out.error = res.error;
    if (res.alert) out.alert = res.alert;
    if (res.version) out.tls = res.version === 0x0304 ? 'TLS 1.3' : res.version === 0x0303 ? 'TLS 1.2' : '0x' + res.version.toString(16);
    if (res.group != null) out.group = GROUP_BY_ID[res.group] || '0x' + res.group.toString(16).padStart(4, '0');
    out.accepted = res.kind === 'serverhello' && res.version === 0x0304 && res.group === GROUPS[offered].id;
    return out;
}

// ---------- DNS + Cloudflare range check ----------
async function resolve(host) {
    const q = async type => {
        const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
        const j = await r.json();
        return { status: j.Status, ips: (j.Answer || []).filter(a => a.type === (type === 'A' ? 1 : 28)).map(a => a.data) };
    };
    const [a, aaaa] = await Promise.all([q('A'), q('AAAA')]);
    return { status: a.status, v4: a.ips, v6: aaaa.ips };
}
function v4InCidr(ip, cidr) {
    const [net, bits] = cidr.split('/');
    const toInt = s => s.split('.').reduce((a, o) => (a * 256) + Number(o), 0);
    const size = 2 ** (32 - Number(bits));
    return Math.floor(toInt(ip) / size) === Math.floor(toInt(net) / size);
}
function v6ToBig(ip) {
    let [head, tail] = ip.split('::');
    const h = head ? head.split(':') : [];
    const t = tail !== undefined && tail ? tail.split(':') : [];
    const fill = ip.includes('::') ? Array(8 - h.length - t.length).fill('0') : [];
    return [...h, ...fill, ...t].reduce((a, x) => (a << 16n) + BigInt(parseInt(x || '0', 16)), 0n);
}
function v6InCidr(ip, cidr) {
    const [net, bits] = cidr.split('/');
    const shift = BigInt(128 - Number(bits));
    return (v6ToBig(ip) >> shift) === (v6ToBig(net) >> shift);
}
const isCloudflare = ip => ip.includes(':') ? CF_V6.some(c => v6InCidr(ip, c)) : CF_V4.some(c => v4InCidr(ip, c));

// ---------- SSH ----------
// The server sends its identification string and then SSH_MSG_KEXINIT in the clear, listing every
// key-exchange method it accepts. We send our identification, read until KEXINIT, and close; no key
// exchange or authentication is attempted.
function parseKexinit(payload) {
    const lists = [];
    let p = 17; // msg type (1) + cookie (16)
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    for (let i = 0; i < 10; i++) {
        const len = dv.getUint32(p); p += 4;
        lists.push(new TextDecoder().decode(payload.subarray(p, p + len)).split(',').filter(Boolean)); p += len;
    }
    return { kex: lists[0], hostKey: lists[1], ciphers: lists[2], macs: lists[4], compression: lists[6] };
}

async function sshCheck(host, port, ips, checkedAt) {
    let socket;
    const t0 = Date.now();
    const timer = new Promise(resolve => setTimeout(() => resolve({ error: 'timeout' }), 8000));
    const work = (async () => {
        // IPv6 literals need brackets in the socket address.
        socket = connect({ hostname: isIPv6(host) ? `[${host}]` : host, port });
        const w = socket.writable.getWriter();
        await w.write(new TextEncoder().encode('SSH-2.0-OPSBOX_PQCheck\r\n'));
        const r = socket.readable.getReader();
        let buf = new Uint8Array(0), banner = null, off = 0;
        while (buf.length < 65536) {
            const { value, done } = await r.read();
            if (done) return { error: banner ? 'closed before KEXINIT' : 'closed without an SSH banner', banner };
            buf = cat(buf, value);
            while (!banner) {                       // lines before "SSH-" are allowed (RFC 4253 §4.2)
                const nl = buf.indexOf(10, off);
                if (nl < 0) break;
                const line = new TextDecoder().decode(buf.subarray(off, nl)).replace(/\r$/, '');
                off = nl + 1;
                if (line.startsWith('SSH-')) banner = line;
                if (off > 8192) return { error: 'no SSH banner' };
            }
            if (!banner) continue;
            if (buf.length - off < 6) continue;
            const dv = new DataView(buf.buffer, buf.byteOffset + off);
            const plen = dv.getUint32(0);
            if (plen > 35000) return { error: 'invalid SSH packet', banner };
            if (buf.length - off < 4 + plen) continue;
            const padLen = buf[off + 4];
            const payload = buf.slice(off + 5, off + 4 + plen - padLen);
            if (payload[0] !== 20) return { error: 'first packet is not KEXINIT', banner };
            return { banner, ...parseKexinit(payload) };
        }
        return { error: 'response too large' };
    })().catch(e => ({ error: String(e && e.message || e) }));
    const res = await Promise.race([work, timer]);
    try { socket && socket.close(); } catch (_) { /* ignore */ }
    const ms = Date.now() - t0;
    const base = { host, port, ips, checkedAt, protocol: 'ssh', method: 'probe', ms };
    if (res.error && !res.kex) {
        const hp = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
        return { ...base, banner: res.banner || null, verdict: 'unreachable', summary: `Could not read the SSH key-exchange offer from ${hp} (${res.error}).` };
    }
    const pqKex = res.kex.filter(k => SSH_PQ_RE.test(k));
    const mlkem = pqKex.filter(k => /mlkem/i.test(k));
    // sntrup4591761 was replaced by sntrup761 in OpenSSH 8.5 and was never a default; current clients do not offer it.
    const current = pqKex.filter(k => !/sntrup4591761/i.test(k));
    let verdict, summary;
    if (pqKex.length && !current.length) {
        verdict = 'legacy-kyber';
        summary = `Only an obsolete post-quantum method is offered (${pqKex.join(', ')}). OpenSSH 8.5 replaced it with sntrup761x25519 and current clients no longer offer it, so connections are classical in practice. Upgrade to OpenSSH 9.9 or later for mlkem768x25519-sha256.`;
    } else if (mlkem.length) {
        verdict = 'pq';
        summary = `Post-quantum ready. The SSH server offers ${pqKex.join(', ')}. In SSH the client's preference decides (RFC 4253 §7.1), so OpenSSH 10.0+ clients, which put mlkem768x25519-sha256 first, get a post-quantum key exchange.`;
    } else if (current.length) {
        verdict = 'pq';
        summary = `Post-quantum key exchange available (${current.join(', ')}), but not ML-KEM. OpenSSH clients since 9.0 use sntrup761x25519 by default, so they get a PQ connection; the newer standard is mlkem768x25519-sha256 (OpenSSH 9.9+).`;
    } else {
        verdict = 'classical';
        summary = `Not post-quantum. The SSH server offers only classical key exchange (${res.kex.filter(k => !/^ext-info|^kex-strict/.test(k)).slice(0, 3).join(', ')}${res.kex.length > 3 ? ', …' : ''}). Upgrading to OpenSSH 9.9 or later adds mlkem768x25519-sha256.`;
    }
    return { ...base, verdict, summary, banner: res.banner, pqKex, kex: res.kex, hostKey: res.hostKey, ciphers: res.ciphers, macs: res.macs };
}

// ---------- handler ----------
const json = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', 'cache-control': `public, max-age=${CACHE_TTL_S}`, ...extra },
});

function cleanHost(input) {
    let h = String(input || '').trim().toLowerCase();
    h = h.replace(/^[a-z]+:\/\//, '').replace(/^[^@/]*@/, '').replace(/[/?#].*$/, '');
    let port = null;
    const b = h.match(/^\[([0-9a-f:.]+)\](?::(\d{1,5}))?$/);     // [IPv6] or [IPv6]:port
    if (b) return { host: b[1], port: b[2] ? Number(b[2]) : null };
    const m = h.match(/^(.*):(\d{1,5})$/);
    if (m && !m[1].includes(':')) { h = m[1]; port = Number(m[2]); }
    h = h.replace(/\.$/, '');
    return { host: h, port };
}

// ---------- IP literals (SSH only) ----------
const isIPv4 = s => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s);
function isIPv6(s) {
    if (!/^[0-9a-f:]+$/.test(s) || !s.includes(':') || (s.match(/::/g) || []).length > 1) return false;
    const groups = s.split(':');
    if (s.includes('::')) return groups.length <= 8 && groups.every(g => g.length <= 4);
    return groups.length === 8 && groups.every(g => g.length >= 1 && g.length <= 4);
}
// Non-public ranges (RFC 6890 special-purpose registries). Cloudflare also refuses these, but we
// reject them up front with a clear message.
const V4_PRIVATE = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'];
const V6_PRIVATE = ['::/8', '64:ff9b::/96', '100::/64', '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8'];
const isPublicIp = ip => isIPv4(ip) ? !V4_PRIVATE.some(c => v4InCidr(ip, c)) : !V6_PRIVATE.some(c => v6InCidr(ip, c));

export async function onRequestGet({ request, waitUntil }) {
    const url = new URL(request.url);
    const parsed = cleanHost(url.searchParams.get('host'));
    const host = parsed.host;
    const port = Number(parsed.port || url.searchParams.get('port') || 443);
    const ipLiteral = isIPv4(host) || isIPv6(host);
    if (ipLiteral) {
        if (!SSH_PORTS.includes(port)) {
            return json({ error: 'IP addresses can be checked on SSH ports (22, 2222) only. For TLS, enter the hostname: servers choose the certificate and settings by name (SNI).' }, 400, { 'cache-control': 'no-store' });
        }
        if (!isPublicIp(host)) {
            return json({ error: `${host} is a private, reserved or documentation address. Only public IP addresses can be checked from the internet.` }, 400, { 'cache-control': 'no-store' });
        }
    } else if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/.test(host)) {
        return json({ error: 'Enter a public hostname such as example.com, or a public IP address for SSH (port 22).' }, 400, { 'cache-control': 'no-store' });
    }
    if (!ALLOWED_PORTS.includes(port) && !SSH_PORTS.includes(port)) {
        return json({ error: `Port ${port} is not allowed. Use one of the TLS ports (${ALLOWED_PORTS.join(', ')}) or an SSH port (${SSH_PORTS.join(', ')}).` }, 400, { 'cache-control': 'no-store' });
    }

    const cacheKey = new Request(`https://ops-box.net/api/pq-check?host=${host}&port=${port}`);
    const cache = caches.default;
    const hit = await cache.match(cacheKey);
    if (hit) return hit;

    const dns = ipLiteral ? { v4: isIPv4(host) ? [host] : [], v6: isIPv6(host) ? [host] : [] } : await resolve(host).catch(() => null);
    if (!dns || (!dns.v4.length && !dns.v6.length)) {
        return json({ host, port, error: dns && dns.status === 3 ? 'Domain does not exist (NXDOMAIN).' : 'No A/AAAA record found.' }, 200, { 'cache-control': 'no-store' });
    }
    const ips = [...dns.v4, ...dns.v6];
    const checkedAt = new Date().toISOString();

    if (SSH_PORTS.includes(port)) {
        if (ips.some(isCloudflare)) {
            return json({ host, port, ips, checkedAt, protocol: 'ssh', verdict: 'unreachable', summary: `${host} ${ipLiteral ? 'is' : 'resolves to'} a Cloudflare address. Cloudflare does not let this checker open connections to its own IP ranges, so SSH on port ${port} could not be tested. If SSH is proxied through Cloudflare (Spectrum), test the origin server's hostname instead.` }, 200, { 'cache-control': 'no-store' });
        }
        const out = await sshCheck(host, port, ips, checkedAt);
        if (out.verdict === 'unreachable') return json(out, 200, { 'cache-control': 'no-store' });
        const resp = json(out);
        waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    }

    if (ips.some(isCloudflare)) {
        const resp = json({
            host, port, ips, checkedAt, method: 'cloudflare',
            verdict: 'cloudflare',
            summary: 'Served by Cloudflare. Cloudflare enables hybrid post-quantum key agreement (X25519MLKEM768) on all TLS 1.3 connections to its edge, so PQ-capable browsers get a post-quantum connection. This host was not probed directly: Cloudflare does not allow Workers to open sockets to its own IP ranges.',
            source: 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/',
        });
        waitUntil(cache.put(cacheKey, resp.clone()));
        return resp;
    }

    // Workers allow 6 simultaneous outbound connections; run in two batches.
    const browser = probe(host, port, ['X25519MLKEM768', 'x25519', 'secp256r1', 'secp384r1'], ['X25519MLKEM768', 'x25519']);
    const first = await Promise.all([browser, ...PQ_PROBES.slice(0, 3).map(g => probe(host, port, [g], [g]))]);
    const answered = r => r.kind === 'serverhello' || r.kind === 'hrr' || r.kind === 'alert';
    // Nothing answered: skip the remaining probes instead of waiting for more timeouts.
    const skip = { kind: 'skipped', ms: 0 };
    const any = first.some(answered);
    const second = any ? await Promise.all(PQ_PROBES.slice(3).map(g => probe(host, port, [g], [g]))) : PQ_PROBES.slice(3).map(() => ({ ...skip }));
    const classic = any ? await probe(host, port, ['x25519', 'secp256r1', 'secp384r1'], ['x25519']) : { ...first[0] };

    const groups = {};
    PQ_PROBES.forEach((g, i) => { groups[g] = describe([...first.slice(1), ...second][i], g); });
    const browserRes = describe(first[0], 'X25519MLKEM768');
    const classicRes = describe(classic, 'x25519');
    if (first[0].group != null) browserRes.group = GROUP_BY_ID[first[0].group] || browserRes.group;

    const reachable = [first[0], classic, ...first.slice(1), ...second].some(r => r.kind === 'serverhello' || r.kind === 'hrr' || r.kind === 'alert');
    const tls13 = [classic, first[0], ...first.slice(1), ...second].some(r => (r.kind === 'serverhello' || r.kind === 'hrr') && r.version === 0x0304);
    const standardPq = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024'].filter(g => groups[g].accepted);
    const browserPq = first[0].kind === 'serverhello' && first[0].group === GROUPS.X25519MLKEM768.id;

    let verdict, summary;
    if (!reachable) {
        verdict = 'unreachable';
        const e = classic.error || classic.kind;
        summary = `Could not complete a TLS exchange with ${host}:${port} (${e}).`;
    } else if (!tls13) {
        verdict = 'no-tls13';
        summary = 'The server does not offer TLS 1.3. Post-quantum key agreement in TLS requires TLS 1.3, so connections are not post-quantum.';
    } else if (browserPq) {
        verdict = 'pq';
        summary = 'Post-quantum ready. The server negotiates the hybrid X25519MLKEM768 key agreement that current Chrome, Edge, Firefox and Safari offer.';
    } else if (standardPq.length) {
        verdict = 'pq-partial';
        summary = `The server supports ${standardPq.join(', ')}, but chose ${browserRes.group || 'a classical group'} when offered X25519MLKEM768 together with x25519, so typical browser connections are not post-quantum.`;
    } else if (groups.X25519Kyber768Draft00.accepted) {
        verdict = 'legacy-kyber';
        summary = 'The server only accepts the obsolete pre-standard X25519Kyber768Draft00 group, which current browsers no longer send. Upgrade to X25519MLKEM768.';
    } else {
        verdict = 'classical';
        summary = `Not post-quantum. The server supports TLS 1.3 but only classical key agreement (selected ${classicRes.group || browserRes.group || 'a classical group'}).`;
    }

    const resp = json({
        host, port, ips, checkedAt, method: 'probe', verdict, summary,
        browserProbe: browserRes, classicProbe: classicRes, groups,
        cipherSuite: first[0].suite ? '0x' + first[0].suite.toString(16).padStart(4, '0') : null,
    });
    if (verdict !== 'unreachable') waitUntil(cache.put(cacheKey, resp.clone()));
    else resp.headers.set('cache-control', 'no-store');
    return resp;
}

export function onRequestOptions() {
    return new Response(null, { headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, OPTIONS' } });
}
