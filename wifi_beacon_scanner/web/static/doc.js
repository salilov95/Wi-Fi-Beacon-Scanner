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
  function save(content) {
    if (!content) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content],{type:'text/html;charset=utf-8'}));
    a.download = 'wifi-ap-tests-'+new Date().toISOString().replace(/[:.]/g,'-')+'.html';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href),10000);
  }
  return {html,save};
})();
