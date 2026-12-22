'use strict';
// A self-contained, script-free report. Dynamic text is escaped by the same
// renderer as the live view. No DOM scraping, raw XML or event messages.
const WbsDoc = (() => {
  const css = `
    *{box-sizing:border-box}
    body{margin:0 auto;padding:32px;max-width:1380px;color:#142e45;background:#fff;
      font:15px/1.45 "Segoe UI",sans-serif;overflow-wrap:anywhere}
    header{border-top:5px solid #08786d;padding:18px 0;border-bottom:1px solid #b8cbd7}
    header div{color:#08786d;letter-spacing:1.6px;font-weight:650;font-size:.86em}
    h1{font-size:2em;margin:4px 0} h2{font-size:1.35em;margin:20px 0 8px} h2 span{color:#08786d;margin-right:12px}
    h3,h4{margin:15px 0 6px}
    p{margin:7px 0} .mut,footer,small{color:#425c70}
    .labwarn{color:#803d05;background:#fff4db;border-left:3px solid #bf6d12;padding:8px 12px}
    .labcards{display:flex;flex-wrap:wrap;gap:7px;margin:12px 0}
    .labcards div{flex:1;padding:9px 12px;border:1px solid #c2d7dd;background:#f0f8fa;color:#345566}
    .labcards b{display:block;color:#07695e;font-size:1.23em}
    table{width:100%;border-collapse:collapse;font-size:.93em;margin:9px 0;font-variant-numeric:tabular-nums}
    th,td{border-bottom:1px solid #d7e3ea;text-align:left;vertical-align:top;padding:6px 8px}
    th{background:#173853;color:white} tbody tr:nth-child(even){background:#f3f7fa}
    .part0 td:last-child{width:44%;font-family:Consolas,monospace}
    .part1 table{font-size:.84em} .part1 td:first-child{white-space:nowrap}
    footer{margin-top:24px;border-top:1px solid #b8cbd7;padding-top:10px;font-size:.9em}
    @page{size:A4 landscape;margin:9mm}
    @media print{
      body{padding:0;font-size:9.5pt;line-height:1.26;print-color-adjust:exact;-webkit-print-color-adjust:exact}
      header{padding:8px 0} h1{font-size:18pt} h2{margin-top:13px;font-size:13pt}
      th,td{padding:3px 5px}p{margin:4px 0} h3,h4{margin:9px 0 5px} footer{margin-top:11px} h2,h3,h4,thead{break-after:avoid}
      tr,.labcards,.labwarn,header{break-inside:avoid}
      .labcards{margin:7px 0}.labcards div{padding:5px 9px}
      .part3{break-inside:avoid}.part0,.part1,.part2,.part4{break-inside:avoid}
      .help{display:none}
    }`;
  function html(S, esc, render, L) {
    const b = S.data.bss.find(x=>x.bssid===S.sel);
    if (!b) return '';
    const title = L('Протокол испытаний','AP test report');
    const parts = [0,1,2,3,4].map(i=>render(S,esc,WbsEap.stamp,i)).join('');
    return '<!doctype html><html lang="'+L('ru','en')+'"><meta charset="utf-8">'+
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'+
      '<meta name="viewport" content="width=device-width, initial-scale=1"><title>'+title+' · '+esc(b.ssid)+'</title>'+
      '<style>'+css+'</style><body><header><div>WI-FI BEACON SCANNER  /  '+title.toUpperCase()+'</div>'+
      '<h1>'+esc(b.ssid)+'</h1>'+L('Выбрано в снимке · ','Snapshot selection · ')+'<b>'+esc(b.bssid)+'</b> · '+esc(b.channel)+' ch · '+esc(b.width)+' MHz · '+
      esc(b.rssi)+' dBm · '+esc(b.security)+'<br><small>'+L('Снимок','Snapshot')+' '+esc(S.data.taken_at || '—')+
      ' · '+esc(S.data.backend || '—')+' · '+L('Выгружено','Exported')+' '+esc(WbsEap.stamp(Date.now()/1000))+'</small></header>'+
      '<p class="help">Ctrl+P → '+L('Сохранить как PDF','Save as PDF')+'</p>'+
      '<p class="mut">'+L('Снимок, журнал и захват могут относиться к разному времени. События клиента сгруппированы по SSID.',
        'Snapshot, event log and capture may cover different times. Client events are grouped by SSID.')+'</p>'+
      parts+'<footer>'+L('Содержит сетевые идентификаторы. Проверьте перед передачей. Время событий локальное.',
        'Contains network identifiers. Review before sharing. Event times are local.')+' · '+
        esc(Intl.DateTimeFormat().resolvedOptions().timeZone)+'</footer></body></html>';
  }
  function beacon(data, b, snap, rows, explain, esc, lang) {
    const L = (ru,en) => lang === 'en' ? en : ru;
    const raw = snap?.bss?.[0];
    const hex = raw?.ie_hex?.toUpperCase();
    const mismatch = L('Снимок изменился или BSSID неоднозначен. Выбери точку заново.', 'Snapshot changed or ambiguous BSSID. Select the AP again.');
    if (snap?.bss?.length !== 1 || raw.bssid !== b.bssid || snap.taken_at !== data.taken_at ||
        raw.rssi !== b.rssi || typeof hex !== 'string' || !/^(?:[0-9A-F]{2})*$/.test(hex) || hex.length !== b.ie_len*2) throw Error(mismatch);
    const spaced = s => (s.match(/../g)||[]).join(' ');
    const offset = n => '0x'+n.toString(16).toUpperCase().padStart(4,'0');
    const table = pairs => '<table><tbody>'+pairs.map(([k,v])=>
      `<tr><td>${esc(k)}</td><td>${esc(v?.text ?? v)}</td></tr>`).join('')+'</tbody></table>';
    let at = 0;
    const elements = (b.ie_tree || []).map((node,i)=>{
      const ie = explain(node);
      const start = at;
      at += ie.len + 2;
      const bytes = hex.slice(start*2,at*2);
      if (parseInt(bytes.slice(0,2),16)!==ie.id || parseInt(bytes.slice(2,4),16)!==ie.len ||
          bytes.slice(4)!==ie.hex.replace(/\s/g,'').toUpperCase()) throw Error(mismatch);
      return `<article id="ie-${i+1}"><h3><span>${offset(start)}</span> ${esc(ie.name)} <small>IE ${ie.id} · ${ie.len} B</small></h3>`+
        (ie.summary ? `<p>${esc(ie.summary)}</p>` : '')+
        (ie.fields.length ? table(ie.fields) : '')+
        `<pre>${spaced(bytes)}</pre></article>`;
    });
    const tail = hex.slice(at*2);
    const title = L('Отчёт Beacon','Beacon report');
    const source = data.loaded_file ? L('Снимок из файла','Saved snapshot') : data.backend;
    const received = data.measurement?.received?.[data.bss.indexOf(b)];
    const meta = [[L('Источник','Source'),source],[L('Адаптер','Adapter'),snap.interface],
      [L('Время снимка','Snapshot time'),snap.taken_at],['SSID · HEX',spaced(raw.ssid_hex.toUpperCase()) || '—'],
      [L('Частота','Frequency'),raw.freq_khz+' kHz'],[L('Тип PHY','PHY type'),raw.phy_type],['Capability · HEX',offset(raw.capability)]];
    if (Number.isFinite(received)) meta.push([L('Время приёма','Received'),new Date(received*1000).toISOString()]);
    if (data.measurement) {
      const modes = {confirmed:L('Подтверждён Windows','Confirmed by Windows'),
        timeout:L('Тайм-аут','Timed out'), unavailable:L('Без уведомления Windows','No Windows notification')};
      meta.push([L('Статус скана','Scan status'), modes[data.measurement.mode] || '—']);
    }
    const style = `
      body{max-width:980px}a{color:#07695e}nav{display:flex;gap:22px;flex-wrap:wrap;margin:15px 0}
      td:first-child{width:34%;color:#38556c}h3{background:#e8f2f5;padding:7px 10px}
      h3 span{color:#07695e;font:600 .85em Consolas,monospace;margin-right:10px}
      h3 small{white-space:nowrap;margin-left:10px}pre{padding:10px;background:#102e44;color:#d4fcf1;
        font:13px/1.5 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}
      @page{size:A4 portrait;margin:13mm}
      @media print{nav{display:none}pre{background:#edf3f7;color:#102e44;font-size:8pt}
        article{break-inside:avoid}#raw{break-before:page}
        td{padding:2px 5px}h3{margin:8px 0 4px;padding:4px 6px}
        pre{margin:5px 0;padding:6px}table{margin:5px 0}}
      @media screen and (max-width:640px){body{padding:12px}.labcards div{min-width:40%}}`;
    return `<!doctype html><html lang="${L('ru','en')}"><meta charset="utf-8">
      <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>${title} · ${esc(b.bssid)}</title><style>${css+style}</style><body>
      <header><div>WI-FI BEACON SCANNER / ${title}</div><h1>${esc(b.ssid)}</h1>
      <b>${esc(b.bssid)}</b> · ${esc(b.vendor || '—')} · ${esc(b.security)}</header>
      <div class="labcards">${[[L('Канал','Channel'),b.channel+' · '+b.band+' GHz'],[L('Ширина','Width'),b.width+' MHz'],['RSSI',b.rssi+' dBm'],['IE',elements.length+' · '+b.ie_len+' B']].map(([k,v])=>`<div>${k}<b>${esc(v)}</b></div>`).join('')}</div>
      <nav><a href="#summary">${L('Параметры','Parameters')}</a><a href="#decode">${L('Расшифровка','Decoded IEs')}</a><a href="#raw">HEX / JSON</a><small>Ctrl+P → PDF</small></nav>
      ${data.error?'<p class="labwarn">'+L('Последний скан не удался. Показан предыдущий снимок.','Last scan failed. Showing the previous snapshot.')+'</p>':''}
      <p class="mut">${L('Данные BSS и IE из Beacon или Probe Response по данным Windows. Полный кадр, MAC-заголовок и FCS недоступны.','Windows BSS data and IEs from Beacon or Probe Response. The full frame, MAC header and FCS are unavailable.')}</p>
      ${tail?'<p class="labwarn">'+L('Неполный IE с позиции ','Incomplete IE at ')+offset(at)+'</p>':''}
      ${table(meta)}<h2 id="summary">01 · ${L('Параметры BSS','BSS parameters')}</h2>${table(rows)}
      <h2 id="decode">02 · Information Elements</h2>
      <p class="mut">${L('Смещение от начала блока IE. HEX каждого элемента включает ID, длину и данные.','Offsets start at the first IE. Each HEX block includes ID, length and payload.')}</p>
      ${elements.join('') || '<p>'+L('Нет полных IE','No complete IEs')+'</p>'}
      ${tail?'<h3>'+offset(at)+' · '+L('Неполные данные','Truncated data')+'</h3><pre>'+spaced(tail)+'</pre>':''}
      <h2 id="raw">03 · ${L('Исходные данные','Raw data')}</h2><h3>IE · HEX · ${b.ie_len} B</h3>
      <pre id="ie-hex">${spaced(hex)}</pre><h3>JSON · ${L('Снимок одного BSS','Single BSS snapshot')}</h3>
      <p>${L('Скопируй блок в файл .json в UTF-8 и открой его в сканере для повторного анализа.','Save this block as a UTF-8 .json file to reopen it in the scanner.')}</p>
      <pre id="snapshot">${esc(JSON.stringify(snap,null,2))}</pre><footer>Wi-Fi Beacon Scanner · ${esc(b.bssid)} · ${esc(snap.taken_at)}</footer></body></html>`;
  }
  function save(content, prefix = 'wifi-ap-tests') {
    if (!content) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content],{type:'text/html;charset=utf-8'}));
    a.download = prefix+'-'+new Date().toISOString().replace(/[:.]/g,'-')+'.html';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href),10000);
  }
  return {html,save,beacon};
})();
if (typeof module !== 'undefined') module.exports = WbsDoc;
