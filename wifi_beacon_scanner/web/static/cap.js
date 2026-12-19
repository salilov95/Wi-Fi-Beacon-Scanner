'use strict';
// Offline metadata only. Never retain frame bodies, EAP identities or certificates.
const WbsCapture = (() => {
  const limit = 32 * 1024 * 1024;
  const mac = (a, i) => Array.from(a.subarray(i, i + 6), x => x.toString(16).padStart(2, '0')).join(':');
  const le = (a, i) => a[i] + 256 * a[i + 1];
  const be = (a, i) => 256 * a[i] + a[i + 1];

  function packet(link, a) {
    if (link === 127) {
      const n = le(a, 2);
      if (a[0] !== 0 || !(n >= 8 && n <= a.length)) return;
      a = a.subarray(n);
      link = 105;
    }
    let src, dst, ap, body;
    if (link === 1 && a.length >= 14) {
      src = mac(a, 6);
      dst = mac(a, 0);
      let offset = 12;
      if (be(a, offset) === 0x8100) offset += 4;
      // Wired-side IPv4 echo probes. Keep only a temporary pairing key.
      if (be(a, offset) === 0x0800) {
        const ip = offset + 2, h = (a[ip] & 15) * 4, icmp = ip + h;
        if ((a[ip] >> 4) !== 4 || h < 20 || a[ip+9] !== 1 || (be(a, ip+6) & 0x3fff) ||
            icmp+8 > a.length || be(a,ip+2) < h+8 || ![0,8].includes(a[icmp]) || a[icmp+1]) return;
        const request = a[icmp] === 8;
        const x = a.slice(ip+12,ip+16).join('.'), y = a.slice(ip+16,ip+20).join('.');
        return {echo:true, request, flow:request ? x+' → '+y : y+' → '+x,
          id:be(a,icmp+4), sequence:be(a,icmp+6)};
      }
      if (be(a, offset) !== 0x888e) return;
      body = a.subarray(offset + 2);
    } else if (link === 105 && a.length >= 24 && !(a[1] & 0x40)) {
      dst = mac(a, 4);
      src = mac(a, 10);
      const ds = a[1] & 3;
      ap = ds === 1 ? dst : ds === 2 ? src : mac(a, 16);
      if ((a[0] & 15) === 0) {
        const b = a.subarray(24 + ((a[1] & 128) ? 4 : 0));
        const event = (name, detail = '') => ({ap, src, dst, name, detail});
        if (a[0] === 0xd0 && b.length >= 3) {
          const token = '#' + b[2];
          if (b[0] === 5 && b[1] === 4) return event('11k · Neighbor Request', token);
          if (b[0] === 5 && b[1] === 5) {
            const neighbors = [];
            for (let i = 3; i + 2 <= b.length; i += b[i + 1] + 2) {
              if (i + 2 + b[i + 1] > b.length) break;
              if (b[i] === 52 && b[i + 1] >= 13 && neighbors.length < 24)
                neighbors.push(mac(b, i + 2) + ' class ' + b[i + 12] + ' ch ' + b[i + 13]);
            }
            return event('11k · Neighbor Response', [token, ...neighbors].join(' · '));
          }
          if (b[0] === 10 && b[1] === 7 && b.length >= 7)
            return event('11v · BTM Request', token + ' mode ' + b[3]);
          if (b[0] === 10 && b[1] === 8 && b.length >= 5)
            return event('11v · BTM Response', token + ' status ' + b[3] +
              (b[3] === 0 && b.length >= 11 ? ' → ' + mac(b, 5) : ''));
          if (b[0] === 6 && [1, 2].includes(b[1]) && b.length >= (b[1] === 1 ? 14 : 16))
            return event('11r · FT Action ' + (b[1] === 1 ? 'Request' : 'Response'),
              mac(b, 8) + (b[1] === 2 ? ' status ' + le(b, 14) : ''));
        }
        if (a[0] === 0xb0 && b.length >= 6 && le(b, 0) === 2)
          return event('11r · FT Authentication', 'seq ' + le(b, 2) + ' status ' + le(b, 4));
        if ([0x20, 0x30, 0x80, 0x50].includes(a[0])) {
          const resp = a[0] === 0x30, beacon = a[0] >= 0x50;
          let md, ft = false, channel, op;
          for (let i = resp ? 6 : 12; i + 2 <= b.length; i += 2 + b[i + 1]) {
            const size = b[i + 1];
            if (i + size + 2 > b.length) break;
            if (b[i] === 54 && size === 3) md = le(b, i + 2);
            if (b[i] === 55 && size >= 82) ft = true;
            if (b[i] === 59 && size >= 1) op = b[i + 2];
            if (b[i] === 61 && size >= 1) channel = b[i + 2];
          }
          if (beacon) {
            if (op != null) return event(a[0] === 0x80 ? 'Beacon' : 'Probe Response',
              'class ' + op + ' ch ' + (channel ?? '—'));
          } else if (b.length >= (resp ? 6 : 12)) {
            return event('Reassociation ' + (resp ? 'Response' : 'Request'),
              (resp ? 'status ' + le(b, 2) : 'from ' + mac(b, 4)) +
              (md != null ? ' MDID 0x' + md.toString(16) : '') + (ft ? ' FTIE' : ''));
          }
        }
        return;
      }
      if (![8, 136].includes(a[0]) || ds === 3) return;
      const pos = 24 + (a[0] === 136 ? 2 + (a[1] & 128 ? 4 : 0) : 0);
      if (![170,170,3,0,0,0,136,142].every((v, i) => a[pos + i] === v)) return;
      body = a.subarray(pos + 8);
    } else return;
    if (body.length < 8 || body[1] !== 0 || be(body, 2) > body.length - 4 ||
        be(body, 6) !== be(body, 2) || be(body, 6) < 4) return;
    const code = body[4];
    const name = ['','Request','Response','Success','Failure'][code];
    if (!name || (code <= 2 && be(body, 6) < 5)) return;
    return {ap, src, dst, name: 'EAP ' + name, detail: '#' + body[5] +
      (code <= 2 ? (body[8] === 13 ? ' EAP-TLS (13)' : ' type ' + body[8]) : '')};
  }

  // Require opposite directions on the same link, matching token and a bounded time window.
  function correlate(rows) {
    const pending = new Map();
    for (const e of rows) {
      const match = /^(11k · Neighbor|11v · BTM|EAP) (Request|Response)$/.exec(e.name);
      if (!match || (match[1] === 'EAP' && !e.detail.endsWith('EAP-TLS (13)'))) continue;
      const request = match[2] === 'Request';
      const key = [match[1], e.ap, request ? e.src : e.dst, request ? e.dst : e.src,
        e.detail.split(' ')[0]].join('/');
      if (request) pending.set(key,e);
      else {
        const first = pending.get(key);
        if (!first || e.time < first.time || e.time-first.time > 10) continue;
        e.pair = '#' + first.frame + ' → #' + e.frame + ' · ' + Math.round(1000*(e.time-first.time)) + ' ms';
        pending.delete(key);
      }
    }
  }

  function parse(buffer) {
    const n = buffer.byteLength;
    if (n < 12 || n > limit) throw Error('size');
    const view = new DataView(buffer);
    let little = true, count = 0, skipped = 0, truncated = false;
    const word = i => view.getUint32(i, little);
    const half = i => view.getUint16(i, little);
    const rows = [], seen = new Set(), flows = new Map();
    function read(link, offset, size, end, time) {
      if (offset + size > end || ++count > 300000) throw Error('length');
      if (![1,105,127].includes(link)) { skipped++; return; }
      if (rows.length >= 5000) { truncated = true; return; }
      const e = packet(link, new Uint8Array(buffer, offset, size));
      if (!e) return;
      if (e.echo) {
        const key = e.flow + ' · ID ' + e.id;
        if (!flows.has(key)) {
          if (!e.request || flows.size >= 128) return;
          flows.set(key,{pending:new Map(), sent:0, replies:0, gap:null, last:null});
        }
        const f = flows.get(key);
        if (e.request) {
          f.sent++;
          f.pending.set(e.sequence,time);
        } else if (f.pending.has(e.sequence) && time >= f.pending.get(e.sequence)) {
          f.replies++;
          f.pending.delete(e.sequence);
          if (f.last != null && time >= f.last)
            f.gap = Math.max(f.gap || 0, Math.round(1000*(time-f.last)));
          f.last = time;
        }
        return;
      }
      if (e.name === 'Beacon' || e.name === 'Probe Response') {
        const key = e.ap + e.name + e.detail;
        if (seen.has(key)) return;
        seen.add(key);
      }
      rows.push({...e, frame: count, time});
    }
    if (word(0) === 0x0a0d0d0a) {
      let links = [];
      for (let i = 0; i < n;) {
        const section = word(i) === 0x0a0d0d0a;
        if (section) {
          little = view.getUint32(i + 8, true) === 0x1a2b3c4d;
          if (word(i + 8) !== 0x1a2b3c4d) throw Error('order');
          links = [];
        }
        const type = word(i), len = word(i + 4), end = i + len - 4;
        if (len < (section ? 28 : 12) || len % 4 || i + len > n || word(end) !== len) throw Error('block');
        if (type === 1) {
          if (len < 20 || links.length >= 4096) throw Error('interface');
          let unit = 1e6, offset = 0;
          for (let j = i + 16; j + 4 <= end && half(j);) {
            const size = half(j + 2);
            if (j + 4 + size > end) throw Error('option');
            if (half(j) === 9 && size === 1) {
              const x = view.getUint8(j + 4);
              unit = x & 128 ? 2 ** (x & 127) : 10 ** x;
            }
            if (half(j) === 14 && size === 8) offset = Number(view.getBigInt64(j + 4, little));
            j += 4 + Math.ceil(size / 4) * 4;
          }
          links.push({link: half(i + 8), unit, offset});
        } else if (type === 6) {
          const dev = links[word(i + 8)];
          if (len < 32 || !dev) throw Error('EPB');
          read(dev.link, i + 28, word(i + 20), end,
            (word(i + 12) * 4294967296 + word(i + 16)) / dev.unit + dev.offset);
        } else if (type === 2 || type === 3) { skipped++; count++; }
        i += len;
      }
    } else {
      little = [0xa1b2c3d4,0xa1b23c4d].includes(word(0));
      if (n < 24 || ![0xa1b2c3d4,0xa1b23c4d].includes(word(0))) throw Error('magic');
      const scale = word(0) === 0xa1b23c4d ? 1e9 : 1e6;
      for (let i = 24; i < n;) {
        const size = word(i + 8);
        read(word(20) & 65535, i + 16, size, n, word(i) + word(i + 4) / scale);
        i += 16 + size;
      }
    }
    correlate(rows);
    const probes = Array.from(flows, ([flow,f])=>({flow,sent:f.sent,replies:f.replies,gap:f.gap}));
    return {count, skipped, truncated, rows, probes};
  }
  return {parse, limit};
})();
if (typeof module !== 'undefined') module.exports = WbsCapture;
