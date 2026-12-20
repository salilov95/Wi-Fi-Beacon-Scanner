'use strict';
// Consume the public row contract. Shared by Tauri and the reference web server.
const WbsLab = (() => {
  const L = (ru, en) => typeof LANG !== 'undefined' && LANG === 'en' ? en : ru;
  const bytes = ie => {
    const s = ie.hex.replace(/\s/g, '');
    return /^(?:[\da-f]{2})+$/i.test(s) && s.length === ie.len * 2 ?
      s.match(/../g).map(x => parseInt(x, 16)) : [];
  };
  const bits = a => a.flatMap((x, i) => Array.from({length: 8}, (_, k) => i * 8 + k)
    .filter(n => x & (1 << (n % 8))));
  const rm = ['Link measurement','Neighbor Report','Parallel','Repeated','Beacon passive',
    'Beacon active','Beacon table','Beacon reporting conditions','Frame','Channel load','Noise histogram',
    'Statistics','LCI','LCI azimuth','Transmit stream/category','Triggered transmit stream/category'];
  const names = {59: 'Supported Operating Classes', 195: 'Transmit Power Envelope'};
  function explain(ie) {
    const a = bytes(ie);
    const fields = ie.fields.slice();
    let name = names[ie.id] || ie.name;
    if (ie.id === 59 && a.length) {
      fields.push(['Current operating class', a[0]], ['List (raw)', a.slice(1).join(' ') || '—']);
    }
    if (ie.id === 195 && a.length > 1 && (a[0] >> 3 & 7) === 0 && (a[0] & 7) < 4) {
      for (let j = 0; j <= (a[0] & 7) && j + 1 < a.length; j++)
        fields.push(['Local EIRP · ' + (20 << j) + ' MHz', ((a[j + 1] << 24) >> 24) / 2 + ' dBm']);
    }
    if (ie.id === 70 && a.length === 5) {
      fields.push(['RM · bits 0–39 (LSB first)', a.map(x => x.toString(2).padStart(8,'0').split('').reverse().join('')).join(' ')]);
      fields.push(['RM · 1', bits(a).map(i => i + (rm[i] ? ' ' + rm[i] : '')).join(', ') || '—']);
    }
    if (ie.id === 127) fields.push(['Extended · 1', bits(a).join(', ') || '—']);
    // Extension ID, six HE MAC bytes, eleven PHY bytes, then MCS maps.
    if (ie.id === 255 && a[0] === 35 && a.length >= 22) {
      const mac = a.slice(1,7), phy = a.slice(7,18);
      const flags = (label, data, defs) => {
        for (const [title, i, mask] of defs) {
          fields.push([label+' · '+title, (data[i]&mask ? '1' : '0') +
            '  (B'+i+' & 0x'+mask.toString(16).padStart(2,'0')+')']);
        }
      };
      flags('HE MAC',mac,[['TWT requester',0,2],['TWT responder',0,4],['BSR',2,8],
        ['Broadcast TWT',2,16],['OFDMA random access',3,4],['BQR',4,4]]);
      flags('HE PHY',phy,[['LDPC',1,32],['LTF / GI 0.8 µs',1,64],
        ['STBC TX ≤80 MHz',2,4],['STBC RX ≤80 MHz',2,8],['UL MU-MIMO full',2,64],
        ['UL MU-MIMO partial',2,128],['SU beamformer',3,128],['SU beamformee',4,1],
        ['MU beamformer',4,2],['PPE thresholds present',6,128],['SU/MU 4×LTF GI 0.8 µs',7,4]]);
      const dcm = ['—','BPSK','QPSK','16-QAM'];
      fields.push(['HE PHY · DCM TX / RX',dcm[phy[3]&3]+' / '+dcm[(phy[3]>>3)&3]]);
    }
    const mu = ie.id === 255 && a[0] === 38 && a.length === 14;
    const wmm = ie.id === 221 && a.length === 24 && a.slice(0,6).join() === '0,80,242,2,1,1';
    if (mu || wmm) {
      if (mu) name = 'MU-EDCA Parameter Set';
      for (let i = mu ? 2 : 8; i < a.length; i += mu ? 3 : 4) {
        const ac = ['BE','BK','VI','VO'][(a[i] >> 5) & 3];
        const tail = mu ? 'Timer ' + a[i+2] + ' × 8 TU' : 'TXOP ' + (a[i+2]+256*a[i+3]) + ' × 32 µs';
        fields.push([ac, 'AIFSN ' + (a[i]&15) + ' · ACM ' + ((a[i]>>4)&1) +
          ' · ECW ' + (a[i+1]&15) + '/' + (a[i+1]>>4) + ' · ' + tail]);
      }
    }
    const summary = mu ? 'BE / BK / VI / VO' : ie.id === 59 && a.length ? 'Class '+a[0] : ie.summary;
    return {...ie, name, fields, summary};
  }

  // Advertised RSN capabilities. An absent or truncated field is unknown.
  function rsnFlags(a) {
    if (a.length < 8 || a[0] !== 1 || a[1] !== 0) return null;
    let pos = 6;
    for (let i=0; i<2; i++) {
      if (pos+2 > a.length) return null;
      const count = a[pos] + 256*a[pos+1];
      if (!count) return null;
      pos += 2 + count*4;
    }
    if (pos+2 > a.length) return null;
    return {capable:!!(a[pos]&128), required:!!(a[pos]&64)};
  }

  function audit(b) {
    const get = id => bytes((b.ie_tree || []).find(x => x.id === id) || {hex:''});
    const md = get(54), r = get(70), v = get(127), op = get(59)[0], ht = get(61);
    const domain = md.length === 3 ? '0x' + (md[0] + md[1]*256).toString(16).padStart(4,'0') : '';
    const akm = [...(b.akm || [])].sort().join(', ');
    const ft = (b.akm || []).some(x => x.startsWith('FT-'));
    const issues = [];
    const rsn = rsnFlags(get(48));
    if (md.length && !domain) issues.push(L('Неполный MDIE', 'Invalid MDIE length'));
    else if ((domain && !ft && rsn) || (!domain && ft)) issues.push('MDIE ↔ FT AKM');
    if (rsn) {
      const modern = (b.akm || []).some(x => ['SAE','FT-SAE','SAE-EXT-KEY','FT-SAE-EXT-KEY','OWE'].includes(x));
      if (rsn.required && !rsn.capable) issues.push('MFPR = 1 · MFPC = 0');
      else if (modern && !rsn.capable) issues.push('SAE / OWE · MFPC = 0');
      if (String(b.band) === '6' && !rsn.required) issues.push('6 GHz · MFPR = 0');
    }
    if (ht.length === 22 && ht[0] !== b.channel) issues.push('HT ' + ht[0] + ' ↔ ch ' + b.channel);
    // Only check global 5 GHz 20 MHz classes with unambiguous channel sets.
    const ranges = {115:[36,48],118:[52,64],121:[100,144],124:[149,161],125:[149,177]};
    if (String(b.band) === '5' && ranges[op]) {
      const [min,max] = ranges[op];
      if (b.channel < min || b.channel > max || (b.channel - min) % 4 || b.width !== 20)
        issues.push('Global class ' + op + ' ↔ ch ' + b.channel + ' / ' + b.width + ' MHz');
    }
    return {b, domain, akm, op, issues, ft: !md.length && !akm ? null : !!domain && ft, ds: domain ? !!(md[2]&1) : null,
      nr: r.length === 5 ? !!(r[0]&2) : null, btm: v.length >= 3 ? !!(v[2]&8) : null,
      country: get(7).join(' '), security:b.security, pmf:rsn ? b.pmf : null, beacon:b.beacon, ciphers:b.ciphers};
  }
  function metrics(ss, sequence = ss, events = []) {
    const ok = ss.filter(s => s.result === 'ok');
    const times = ok.map(s => s.total_ms).filter(x => Number.isFinite(x) && x >= 0).sort((a,b) => a-b);
    const returns = ss.filter((s,i) => {
      const p = ss[i-1];
      if (!p || p.result !== 'ok' || s.result !== 'ok' || sequence[sequence.indexOf(s)-1] !== p) return false;
      const from = s.bssid_from?.toLowerCase(), to = s.bssid?.toLowerCase();
      return from && to && from !== to && to === p.bssid_from?.toLowerCase() && from === p.bssid?.toLowerCase() &&
        s.t_start >= p.t_start && s.t_start - p.t_start <= 30 && !events.some(e =>
          ['disconnected','ssid_change'].includes(e.kind) && e.t >= p.t_start && e.t <= s.t_start);
    }).length;
    return {ok:ok.length, returns, n:times.length, p95:times[Math.ceil(times.length*.95)-1],
      max:times.at(-1), mean:times.length ? Math.round(times.reduce((a,b) => a+b,0)/times.length) : null};
  }
  function profile(xml) {
    if (/<!DOCTYPE/i.test(xml)) throw Error('doctype');
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    const one = (el, tag) => el?.getElementsByTagNameNS('*',tag)[0];
    const value = (el, tag) => one(el,tag)?.textContent.trim();
    const host = one(doc,'EapHostConfig'), method = one(host,'EapMethod');
    const type = value(method,'Type'), ssid = value(one(doc,'SSID'),'name');
    if (doc.documentElement.localName !== 'WLANProfile' || !ssid || !type) throw Error('profile');
    const tls = type === '13' ? one(host,'Config') : null;
    return {ssid, type, auth:value(doc,'authMode'), validation:value(tls,'PerformServerValidation'),
      names:value(tls,'ServerNames'), match:value(tls,'AcceptServerName'),
      roots:tls ? Array.from(tls.getElementsByTagNameNS('*','TrustedRootCA')).filter(x=>x.textContent.trim()).length : null,
      prompt:value(tls,'DisableUserPromptForServerValidation'),
      source:one(tls,'SmartCard') ? 'SmartCard' : one(tls,'CertificateStore') ? 'CertificateStore' : null};
  }

  // Missing values are policy-dependent. Only an explicit false disables validation.
  function trustNotes(p) {
    if (p.type !== '13') return [];
    const disabled = x => /^(false|0)$/i.test(x);
    if (disabled(p.validation)) return [L(
      'Проверка сертификата сервера отключена. Клиент не проверяет подлинность сервера EAP. Сверь доверенный УЦ и допустимые имена с администратором.',
      'Server certificate validation is disabled. The client cannot verify the EAP server. Confirm the trusted CA and expected server names with the administrator.')];
    const notes = [];
    if (!/^(true|1)$/i.test(p.validation))
      notes.push(L('Проверка сервера не указана явно. Сверь действующую политику Windows.',
        'Server validation is unspecified. Check the effective Windows policy.'));
    if (!p.names || disabled(p.match))
      notes.push(L('Проверь ограничения на имена серверов EAP.', 'Review the allowed EAP server names.'));
    if (!p.roots) notes.push(L('В профиле не указан корневой УЦ. Проверь область доверия Windows.',
      'No root CA specified in the profile. Check the Windows trust policy.'));
    return notes;
  }

  let page = 0, cap, prof, error = '', serial = 0, offset = 0, all = false;
  function render(S, esc, clock, section) {
    const report = section !== undefined;
    const active = report ? section : page;
    const b = S.data.bss.find(x => x.bssid === S.sel);
    const table = (head, rows) => '<div class="labscroll"><table><thead><tr>' +
      head.map(h => '<th>'+esc(h)+'</th>').join('') + '</tr></thead><tbody>' +
      rows.map(row => '<tr>'+row.map(x => '<td>'+esc(x ?? '—')+'</td>').join('')+'</tr>').join('') +
      '</tbody></table></div>';
    const msg = x => '<p class="mut">'+esc(x)+'</p>';
    const btn = (id, label, active) => report ? '' : '<button type="button" class="small '+(active?'on':'')+
      '" data-lab="'+id+'"'+(typeof id==='number' ? ' aria-pressed="'+!!active+'"' : '')+'>'+esc(label)+'</button>';
    const yes = x => x == null ? '—' : x ? L('Да','Yes') : L('Нет','No');
    const titles = [L('Возможности AP','AP capabilities'),L('Аудит сети','Network audit'),
      L('Роуминг','Roaming'),'Enterprise',L('Протоколы','Protocols')];
    const top = '<div class="lab" data-section="'+active+'"><div class="lab-controls"><div class="toolbar lab-head"><b>'+esc(b?.ssid || '—')+'</b><span class="mono mut">'+
      esc(b?.bssid)+'</span><span class="grow"></span>'+(b ? btn('report',L('Отчёт · HTML','Report · HTML')) : '')+btn('copy',L('Копировать результат','Copy result'))+
      '</div><div class="toolbar"><span class="seg lab-nav">'+titles.map((x,i)=>btn(i,x,i===page)).join('')+'</span></div></div>';
    const key = x => {
      const raw = (x.ie_tree || []).find(ie=>ie.id===0)?.hex;
      return raw ? 'hex:'+raw : 'text:'+x.ssid;
    };
    const group = !b ? [] : b.hidden ? [b] : S.data.bss.filter(x => !x.hidden && key(x)===key(b));
    const separate = S.data.loaded_file || S.data.secondary_adapter;
    const sequence = separate ? [] : (S.data.sessions?.sessions || []);
    const sessions = !b || b.hidden ? [] : sequence.filter(s=>s.ssid===b.ssid);
    const empty = separate && (active === 2 || active === 3)
      ? msg(L('Журнал ноутбука относится к другому источнику данных.', 'The laptop journal belongs to a different source.'))
      : msg(L('Нет наблюдений для этой сети.','No observations for this network.'));
    const evidence = L('Заявлено в Beacon / Probe Response. Прочерк означает, что данных нет.',
      'Advertised in Beacon / Probe Response. A dash means no evidence.');
    const cards = values => '<div class="labcards">'+values.map(([k,v])=>'<div>'+esc(k)+'<b>'+esc(v??'—')+'</b></div>').join('')+'</div>';
    let body = '';
    if (!b && active !== 4) body = msg(L('Выбери BSSID в таблице.','Select a BSSID in the table.'));
    else if (active === 0) {
      const x = audit(b);
      body = msg(evidence) + (x.issues.length ? msg(x.issues.join(' · ')) : '') + cards([['11k · Neighbor Report',yes(x.nr)],['11r · MDIE + FT AKM',yes(x.ft)],
        ['11v · BTM',yes(x.btm)],['11w · PMF',x.pmf || '—']]) +
        table([L('Признак','Capability'),'IE',L('Значение','Value'),'HEX'],[
          ['Neighbor Report','70 · B0 & 02',yes(x.nr),70],['Mobility Domain','54 · LE',x.domain||'—',54],
          ['FT over DS','54 · B2 & 01',yes(x.ds),54],['AKM','48',x.akm||'—',48],
          ['BSS Transition','127 · B2 & 08',yes(x.btm),127],['Operating Class','59',x.op,59],
          ['Country','7',b.country,7]].map(([k,i,v,id])=>[k,i,v,(b.ie_tree||[]).find(t=>t.id===id)?.hex])) +
        (report ? '' : msg(L('Расширенные поля RM, EIRP и EDCA доступны на вкладке Beacon.','See Beacon for RM, EIRP and EDCA fields.')));
    } else if (active === 1) {
      const rows = group.map(audit);
      const diffs = ['domain','akm','ds','nr','btm','pmf','country','beacon','security','ciphers']
        .filter(k=>new Set(rows.map(x=>JSON.stringify(x[k]))).size>1);
      const warnings = rows.filter(x=>x.issues.length);
      const check = warnings.map(x=>'<p class="labwarn"><b>'+esc(x.b.bssid)+'</b> · '+
        esc(x.issues.join(' · '))+'</p>').join('');
      body = msg(evidence) + check + table(['BSSID','GHz','ch','MHz','Class','11k','MDID','11r','DS','11v','PMF','AKM','IE 7 · B','TU',L('Проверить','Review')],
        rows.map(x=>[x.b.bssid,x.b.band,x.b.channel,x.b.width,x.op,yes(x.nr),x.domain||'—',yes(x.ft),yes(x.ds),
          yes(x.btm),x.pmf,x.akm,x.country?x.country.split(' ').length:null,x.beacon,x.issues.join(' · ')])) +
        msg(rows.length<2 ? L('Для сравнения нужен второй BSSID.','A second BSSID is needed.') :
          L('Различия по SSID (проверь границы домена и диапазоны) — ','SSID differences (review domain and bands) — ')+(diffs.join(', ')||'—')) +
        msg(L('Класс проверяется по глобальной таблице 5 ГГц для 20 МГц. Сверь исходные кадры до вывода об ошибке.',
          'Class check uses global 5 GHz 20 MHz classes. Verify the original frames before reporting a fault.'));
    } else if (active === 2) {
      const ss = sessions.filter(s=>s.kind==='roam' && !(s.bssid && s.bssid_from &&
        s.bssid.toLowerCase()===s.bssid_from.toLowerCase())), m = metrics(ss, sequence, S.data.conn?.events || []);
      body = msg(L('Время сессии Windows по SSID. Для проверки FT нужны кадры, для перерыва связи — тестовый трафик.',
        'Windows session times by SSID. Verify FT with frames and service interruption with traffic.')) +
        cards([[L('Успех / всего','OK / total'),m.ok+' / '+ss.length],['P95 · ms (n='+m.n+')',m.p95],
          ['Max · ms',m.max],[L('Среднее · мс','Mean · ms'),m.mean],['A → B → A ≤ 30 s',m.returns]]) +
        (ss.length ? table([L('Время','Time'),'From','To','Assoc ms','Auth ms','Total ms','Result'],
          ss.slice(report ? 0 : -100).reverse().map(s=>[clock(s.t_start),s.bssid_from,s.bssid,s.assoc_ms,s.auth_ms,s.total_ms,s.result])) : empty);
      if (report && !ss.length) body = empty;
      if (cap || !report) body += btn('pcap',L('Загрузить ICMP из PCAP','Load ICMP from PCAP')) +
        msg(L('Весь файл · Ethernet IPv4. Ответы сопоставлены по IP, ID и номеру. Интервал между ответами включает период отправки. Пропуски захвата влияют на результат.',
          'Entire file · Ethernet IPv4. Replies matched by IP, ID and sequence. Reply gaps include the probe period. Capture loss affects results.'));
      if (cap) body += cap.probes.length ? table(['ICMP', 'Echo', 'Reply', L('Без ответа','Unanswered'), L('Макс. интервал, мс','Max gap, ms')],
        cap.probes.map((f,i)=>[report?'#'+(i+1):f.flow,f.sent,f.replies,f.sent-f.replies,f.gap])) : empty;
      if (cap?.truncated) body += msg(L('Неполная выборка.','Partial capture.'));
    } else if (active === 3) {
      body = btn('xml',L('Профиль WLAN · XML','WLAN profile · XML')) + btn('clear',L('Очистить импорт','Clear imports'));
      if (prof && prof.ssid===b.ssid && !b.hidden) body +=
        trustNotes(prof).map(note=>'<p class="labwarn">'+esc(note)+'</p>').join('') + table(['SSID','EAP','Auth','Source','PerformServerValidation',
        'AcceptServerName','ServerNames','TrustedRootCA ×','DisableUserPrompt'],[[prof.ssid,prof.type,prof.auth,prof.source,
        prof.validation,prof.match,report?yes(!!prof.names):prof.names,prof.roots,prof.prompt]]);
      else if (prof) body += msg(L('SSID профиля отличается или скрыт.','Different or hidden profile SSID.'));
      else if (report) body += msg(L('Профиль WLAN не загружен.','No WLAN profile loaded.'));
      body += msg(L('EAP 13 — EAP-TLS. Профиль показывает настройки. Сверь издателя и номер сертификата полной сессии в RADIUS Live Logs.',
        'EAP 13 is EAP-TLS. The profile shows settings. Match issuer and serial in the full session in RADIUS Live Logs.')) +
        (separate ? empty : WbsEap.view(S.winlog,b.hidden ? '' : b.ssid,{L,table,cards,msg})) +
        (sessions.length ? '<h4>'+L('Сессии приложения','Application sessions')+'</h4>'+table([L('Время','Time'),'BSSID','EAP','ONEX','Result','WLAN ID ±5 s'],
          sessions.slice(report ? 0 : -50).reverse().map(s=>[clock(s.t_start),s.bssid,s.eap_name||s.eap_type,s.onex_status_ru,s.result,
          (S.winlog?.events||[]).filter(e=>(e.ssid||e.data?.SSID)===b.ssid && e.t>=s.t_start-5 &&
            e.t<=(s.t_end||s.t_start)+5).map(e=>e.id).join(', ')||'—'])) : report || separate ? '' : empty);
    } else {
      body = btn('pcap',L('Открыть PCAP / PCAPNG','Open PCAP / PCAPNG')) +
        btn('clear',L('Очистить импорт','Clear imports')) +
        msg(L('До 32 МиБ. Незашифрованные кадры, без расшифровки. Повторные Beacon и Probe Response с тем же классом и каналом объединены.',
          'Up to 32 MiB. Clear frames only. Repeated Beacon and Probe Response entries with the same class and channel are grouped.'));
      if (cap) {
        if (report) body += msg(L('Показаны только кадры с BSSID выбранной сети. Счётчик кадров и ICMP относятся ко всему файлу.',
          'Only frames matching network BSSIDs are shown. Frame count and ICMP cover the whole file.'));
        const ids = new Set(group.map(x=>x.bssid.toLowerCase()));
        const rows = cap.rows.filter(e=>(!report && all) || !b || ids.has(e.ap) || ids.has(e.src) || ids.has(e.dst));
        const pairs = name => rows.filter(e=>e.pair && e.name.startsWith(name)).length;
        body += cards([['11k · Req ↔ Resp',pairs('11k')],['11v · Req ↔ Resp',pairs('11v')],
          ['EAP-TLS · Req ↔ Resp',pairs('EAP')],[L('Кадры','Frames'),cap.count],[L('События в выборке','Filtered events'),rows.length],
          [L('Формат пропущен','Unsupported frames'),cap.skipped]]) +
          (cap.truncated?msg(L('Лимит 5000 событий.','5000 event limit.')):'') +
          btn('scope',all||!b?L('Весь файл','Entire file'):L('BSSID сети','Network BSSIDs'),true);
        if (!report && offset >= rows.length) offset = 0;
        if (offset) body += btn('prev','←');
        if (rows.length > offset+100) body += btn('next','→');
        body += rows.length ? table(['#','Time','Source','Destination','Frame','Details',L('Обмен','Exchange')],
          rows.slice(report?0:offset,report?rows.length:offset+100).map(e=>[e.frame,clock(e.time),e.src,e.dst,e.name,e.detail,e.pair])) : empty;
      }
    }
    if (report) {
      if (!cap && active===4) body = msg(L('Захват не загружен.','No capture loaded.'));
      return '<section class="part'+active+'"><h2><span>0'+(active+1)+'</span>'+titles[active]+'</h2>'+body+'</section>';
    }
    return top + (error ? '<p class="bad">'+esc(error)+'</p>' : '') + body + '</div>';
  }

  function action(id, refresh) {
    error = '';
    if (id === 'clear') { cap = prof = undefined; offset = 0; all = false; serial++; }
    else if (id === 'scope') { all = !all; offset = 0; }
    else if (id === 'next') offset += 100;
    else if (id === 'prev') offset = Math.max(0,offset-100);
    else if (id === 'xml' || id === 'pcap') {
      const input = document.createElement('input');
      input.type = 'file';
      input.accept = id==='xml' ? '.xml' : '.pcap,.pcapng,.cap';
      input.onchange = async () => {
        const f = input.files[0];
        if (!f) return;
        const ticket = ++serial;
        try {
          page = id==='xml' ? 3 : page;
          if (id==='xml') {
            prof = undefined;
            if (f.size > 1048576) throw Error('size');
            const a = new Uint8Array(await f.arrayBuffer());
            if (ticket !== serial) return;
            prof = profile(new TextDecoder(a[0]===255 || a[1]===0 ? 'utf-16le':'utf-8').decode(a));
          } else {
            cap = undefined; offset = 0; all = false;
            if (f.size > WbsCapture.limit) throw Error('size');
            const a = await f.arrayBuffer();
            if (ticket !== serial) return;
            cap = WbsCapture.parse(a);
          }
          error = '';
        } catch { if (ticket===serial) error = L('Проверь формат и размер файла.','Check file format and size.'); }
        refresh();
      };
      input.click();
      return;
    } else page = Number(id);
    refresh();
  }
  return {render, action, explain, audit, metrics, profile, trustNotes, report:(S,esc)=>WbsDoc.html(S,esc,render,L)};
})();
if (typeof module !== 'undefined') module.exports = WbsLab;
