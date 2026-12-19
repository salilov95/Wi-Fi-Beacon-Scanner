'use strict';
// Reconstruct 802.1X attempts from structured WLAN-AutoConfig fields only.
// Do not use the localized event text, identities or client certificate data.
const WbsEap = (() => {
  const ms = (start, end) => Number.isFinite(start) && Number.isFinite(end) && end >= start
    ? Math.round((end - start) * 1000) : null;
  const stamp = t => {
    const d = new Date(Math.floor(t * 1000));
    const pad = x => String(x).padStart(2, '0');
    return [d.getFullYear(),pad(d.getMonth()+1),pad(d.getDate())].join('-') + ' ' +
      [d.getHours(),d.getMinutes(),d.getSeconds()].map(pad).join(':') + '.' +
      String(d.getMilliseconds()).padStart(3, '0');
  };

  function collect(log, ssid) {
    let restartEvents = 0;
    const attempts = [], links = new Map(), pending = new Map(), complete = new Map();
    const events = (log?.events || []).filter(e => Number.isFinite(e.t) && e.t > 0).reverse().sort((a,b)=>a.t-b.t);
    const successes = events.filter(e=>e.id===12012);
    for (const e of events) {
      const d = e.data || {}, id = e.id;
      const net = e.ssid || d.SSID;
      if (!ssid || net !== ssid) continue;
      const cid = String(d.ConnectionId || '').toLowerCase();
      const adapter = String(d.DeviceGuid || d.InterfaceGuid || '').toLowerCase();
      const key = JSON.stringify([adapter,cid]);
      if (id === 8000 || id === 8002 || id === 8003) {
        const last = complete.get(key);
        if (id === 8003 && last?.connected != null) {
          last.disconnect = e.t;
          last.reason = Number.isInteger(Number(d.ReasonCode)) ? Number(d.ReasonCode) : '—';
        }
        pending.delete(key);
        complete.delete(key);
        links.delete(key);
        if (id === 8000) links.set(key,e.t);
      } else if (id === 12011) {
        complete.delete(key);
        const row = {start:e.t, cid, restarts:[], status:'open', link:links.get(key)};
        links.delete(key);
        const method = Number(d.EapType ?? d.EAPType);
        row.method = Number(d.VendorID || 0) === 0 ? method : null;
        if (row.method === 13) attempts.push(row);
        pending.set(key,row);
      } else if (id === 12014 || id === 12012 || id === 12013) {
        const row = pending.get(key);
        const method = Number(d.EapType ?? d.EAPType ?? row?.method);
        if (id === 12014 && method === 13 && Number(d.VendorID || 0) === 0) restartEvents++;
        if (!row || e.t - row.start > 300) continue;
        if (method !== 13 || Number(d.VendorID || 0) !== 0) { pending.delete(key); continue; }
        if (id === 12014) {
          row.restarts.push(e.t);
          continue;
        }
        pending.delete(key);
        row.end = e.t;
        row.duration = ms(row.start, row.end);
        row.status = id === 12012 ? 'ok' : 'fail';
        if (id === 12012) {
          complete.set(key,row);
          // RasTls 100 contains no network identifiers. Only flag unique temporal proximity.
          const near = (log.tls_times || []).filter(t => Number.isFinite(t) && Math.abs(e.t-t)<=1);
          if (near.length === 1 && successes.filter(x=>Math.abs(x.t-near[0])<=1).length===1) row.ras = near[0];
        }
      } else if (id === 8001) {
        const row = complete.get(key);
        if (!row || row.connected != null || e.t-row.end > 30) continue;
        row.connected = e.t;
        row.total = ms(row.link,e.t);
        row.phy = d.PHYType;
        row.cipher = d.CipherAlgorithm;
      }
    }
    const times = attempts.filter(x=>x.status==='ok').map(x=>x.duration).sort((a,b)=>a-b);
    const failed = attempts.filter(x=>x.status==='fail').length;
    const paired = attempts.reduce((n,x)=>n+x.restarts.length,0);
    return {rows:attempts.reverse(), ok:times.length, failed, open:attempts.length-times.length-failed,
      restarts:restartEvents, unpaired:restartEvents-paired,
      mean:times.length ? Math.round(times.reduce((a,b)=>a+b,0)/times.length) : null,
      p95:times[Math.ceil(times.length*.95)-1] ?? null};
  }

  function view(log, ssid, {L, table, cards, msg}) {
    const title = '<h3>EAP-TLS · WLAN-AutoConfig</h3>';
    if (!log || log.loading) return title + msg(L('Журнал загружается.','Loading event log.'));
    if (log.error) return title + msg(L('Журнал недоступен.','Event log unavailable.'));
    const a = collect(log, ssid);
    const heading = title + msg(L('Окно журнала, ч · ','Log window, h · ') + (log.hours || '—') +
      L('   /   обновлено ','   /   updated ') + (log.at ? stamp(log.at/1000) : '—'));
    const unmatched = a.unpaired ? msg(L('Перезапуски 12014 без однозначной связи со стартом (включены в общий счётчик) · ',
      'Restarts without a matching start (included in the total) · ')+a.unpaired) : '';
    if (!a.rows.length) return heading + unmatched + msg(L('В журнале нет начала EAP 13 для выбранного SSID.',
      'No EAP 13 start for this SSID in the log.'));
    const labels = {ok:L('Успех','Success'),fail:L('Отказ','Failure'),open:L('Нет итога','Incomplete')};
    const last = a.rows[0];
    const timeline = [[8000,L('Начало подключения','Connection started'),last.link],
      [12011,'802.1X · EAP 13',last.start],
      ...last.restarts.map(t=>[12014,L('Перезапуск 802.1X','802.1X restart'),t]),
      ['RasTls 100',L('EAP 13 · совпадение по времени','EAP 13 · time match'),last.ras],
      [last.status==='ok'?12012:12013,labels[last.status],last.end],
      [8001,[last.phy,last.cipher].filter(Boolean).join(' · ') || 'WLAN',last.connected],
      [8003,'WLAN · ReasonCode '+(last.reason ?? '—') + ' · ' + ms(last.connected,last.disconnect) + ' ms',last.disconnect]];
    return heading + cards([[L('Успех','Succeeded'),a.ok],[L('Отказ','Failed'),a.failed],
      [L('Без итога','Incomplete'),a.open],[L('Перезапуски','Restarts'),a.restarts],
      [L('Среднее · мс','Mean · ms'),a.mean],['P95 · ms (n='+a.ok+')',a.p95]]) +
      unmatched + msg(L('Длительность 802.1X от 12011 до 12012 или 12013, включая перезапуски. Среднее и P95 только для успешных попыток.',
        '802.1X duration from 12011 to 12012 or 12013 includes restarts. Mean and P95 cover successful attempts only.')) +
      table([L('Начало','Start'),'ConnectionId','802.1X','12014','EAP · ms','8000 → 8001 · ms','RasTls 100 ±1 s'],
        a.rows.map(r=>[stamp(r.start),r.cid||'—',labels[r.status],r.restarts.length,r.duration,r.total,r.ras?stamp(r.ras):null])) +
      '<h4>'+L('Последняя попытка','Latest attempt')+'</h4>' +
      table(['ID',L('Событие','Event'),L('Локальное время','Local time'),'Δ 12011 · ms'],
        timeline.filter(x=>Number.isFinite(x[2])).sort((x,y)=>x[2]-y[2])
          .map(([id,name,t])=>[id,name,stamp(t),Math.round((t-last.start)*1000)])) +
      msg(L('RasTls 100 не содержит SSID. Указано только однозначное совпадение по времени. События не определяют время PIN, версию TLS и использование конкретного сертификата.',
        'RasTls 100 lacks SSID. Only unique time matches are shown. PIN time, TLS version and certificate use cannot be inferred.'));
  }
  return {collect,view,stamp};
})();
if (typeof module !== 'undefined') module.exports = WbsEap;
