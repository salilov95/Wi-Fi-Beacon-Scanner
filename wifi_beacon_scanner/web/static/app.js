(() => {
'use strict';

// ---------- утилиты ----------
const $ = (id) => document.getElementById(id);
const ESC = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
// SSID и вендоры приходят из эфира и не под нашим контролем: весь динамический текст - только через esc().
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ESC[c]);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

function hueOf(str) {
  // FNV-1a + финализатор murmur3: похожие SSID получают далёкие оттенки
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 0x01000193);
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return (h >>> 0) % 360;
}

// ---------- настройки вида (живут в браузере, приложение работает и без них) ----------
const THEMES = [
  {id: 'auto', name: T('Как в системе'), c: ['#eaf0f6', '#0f1e30', '#206980']},
  {id: 'light', name: T('Светлая'), c: ['#eaf0f6', '#ffffff', '#206980']},
  {id: 'dark', name: T('Тёмная'), dark: 1, c: ['#081321', '#0f1e30', '#80d7d4']},
  {id: 'nord', name: 'Nord', dark: 1, c: ['#2e3440', '#3b4252', '#88c0d0']},
  {id: 'solar', name: 'Solarized', dark: 1, c: ['#002b36', '#073642', '#3fcfc3']},
  {id: 'paper', name: T('Тёплая бумага'), c: ['#efe8da', '#faf6ec', '#2d6a52']},
  {id: 'contrast', name: T('Контрастная'), dark: 1, c: ['#000000', '#161616', '#ffd60a']},
];
const P = {theme: 'auto', density: 'normal', cols: null, panelH: null, tab: 'channels', group: false, sigMode: 'lines', sigColor: 'level', heatAll: false,
  auto: true, interval: 5, v: 0};
try { Object.assign(P, JSON.parse(localStorage.getItem('wd_prefs') || '{}')); } catch (e) { /* без сохранения */ }
// Порт у приложения каждый раз новый, а localStorage привязан к адресу, поэтому настройки ещё и
// отправляются программе: она хранит их в файле и возвращает при следующем запуске.
let prefTimer = null;
function savePrefs() {
  try { localStorage.setItem('wd_prefs', JSON.stringify(P)); } catch (e) { /* без сохранения */ }
  clearTimeout(prefTimer);
  prefTimer = setTimeout(() => { api('/api/prefs', P).catch(() => {}); }, 400);
}

let DARK = false;
const mq = window.matchMedia('(prefers-color-scheme: dark)');
function applyTheme() {
  const id = P.theme === 'auto' ? (mq.matches ? 'dark' : 'light') : P.theme;
  const t = THEMES.find((x) => x.id === id) || THEMES[1];
  DARK = !!t.dark;
  document.documentElement.dataset.theme = t.id;
  document.documentElement.dataset.density = P.density;
}
applyTheme();

const ssidColor = (s) => `hsl(${hueOf(s)} ${DARK ? '70% 64%' : '62% 42%'})`;
const seriesColor = (i) => `hsl(${(i * 47 + 210) % 360} ${DARK ? '72% 66%' : '65% 44%'})`;

// Сигнал везде в одной шкале: от красного (плохо) к зелёному (хорошо). Те же точки, что на карте обхода и в отчётах.
const SIG_STOPS = [[-85, 0], [-75, 25], [-67, 55], [-60, 95], [-50, 130]];
function sigHue(r) {
  if (r <= SIG_STOPS[0][0]) return SIG_STOPS[0][1];
  for (let k = 1; k < SIG_STOPS.length; k++) {
    const [a, ha] = SIG_STOPS[k - 1], [b, hb] = SIG_STOPS[k];
    if (r <= b) return Math.round(ha + (hb - ha) * (r - a) / (b - a));
  }
  return SIG_STOPS[SIG_STOPS.length - 1][1];
}
// текст темнее заливки: жёлто-зелёный на белом иначе не читается
const sigText = (r) => `hsl(${sigHue(r)} ${DARK ? '75% 62%' : '80% 30%'})`;
const sigFill = (r, a) => `hsl(${sigHue(r)} ${DARK ? '68% 50%' : '72% 44%'}${a == null ? '' : ' / ' + a})`;
const sigSpan = (r, suffix) => r == null ? '—' : `<b class="sig" style="color:${sigText(r)}">${r}${suffix || ''}</b>`;
// зоны качества для фона графиков: [верх, низ, подпись]
const SIG_ZONES = [[-30, -50, T('отлично')], [-50, -60, T('хорошо')], [-60, -67, T('рабочий')], [-67, -75, T('слабый')], [-75, -85, T('плохо')], [-85, -100, T('на грани')]];

// Фон по уровню и вертикальный градиент для линий: цвет линии в точке = цвет её уровня
function sigBackdrop(id, y, x0, x1) {
  const top = y(-30), bot = y(-100);
  const stops = [-30, -50, -55, -60, -64, -67, -71, -75, -80, -85, -100]
    .map((r) => `<stop offset="${((y(r) - top) / (bot - top)).toFixed(4)}" stop-color="${sigFill(r)}"/>`).join('');
  let g = `<defs><linearGradient id="${id}" gradientUnits="userSpaceOnUse" x1="0" y1="${top}" x2="0" y2="${bot}">${stops}</linearGradient></defs>`;
  for (const [a, b, label] of SIG_ZONES) {
    g += `<rect x="${x0}" y="${y(a).toFixed(1)}" width="${(x1 - x0).toFixed(1)}" height="${(y(b) - y(a)).toFixed(1)}" style="fill:${sigFill((a + b) / 2, DARK ? 0.10 : 0.08)}"><title>${a}…${b} ${T('дБм')}: ${label}</title></rect>`;
  }
  return g;
}
// цвета BSS для полосы под графиком подключения: без красного и зелёного, чтобы не спорить со шкалой сигнала
const LANE_HUES = [215, 275, 190, 300, 240, 200, 260, 285];
const laneColor = (i) => `hsl(${LANE_HUES[i % LANE_HUES.length]} ${DARK ? '60% 66%' : '55% 46%'})`;
const DASHES = ['', '7 4', '2 3', '10 3 2 3', '4 4', '1 2', '12 4', '6 2 2 2 2 2', '3 6', '8 8'];

function sigScaleLegend() {
  const stops = [-90, -85, -75, -67, -60, -50, -40].map((r) => `${sigFill(r)} ${((r + 90) / 50 * 100).toFixed(0)}%`).join(', ');
  return `<span class="sgscale"><span class="mut">${T('слабее')}</span><span class="sgbar" style="background:linear-gradient(90deg, ${stops})"></span>` +
    `<span class="mut">${T('сильнее')}</span><span class="sgticks">−90 · −85 · −75 · −67 · −60 · −50 · −40 ${T('дБм')}</span></span>`;
}

let TOKEN = new URLSearchParams(location.search).get('t');
try {
  if (TOKEN) sessionStorage.setItem('wd_t', TOKEN); else TOKEN = sessionStorage.getItem('wd_t');
} catch (e) { /* хранилище недоступно */ }
if (location.search) history.replaceState(null, '', location.pathname);

async function api(path, body, raw) {
  const o = {method: body === undefined ? 'GET' : 'POST', headers: {'X-Token': TOKEN || ''}};
  if (body !== undefined) { o.body = JSON.stringify(body); o.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, o);
  if (raw) return r;
  let data = null;
  try { data = await r.json(); } catch (e) { /* не JSON */ }
  return {status: r.status, ok: r.ok, data};
}

// ---------- состояние ----------
const OPEN_IE = [45, 48, 61, 191, 192, 255];   // какие IE раскрыты по умолчанию
const TABS = ['channels', 'overview', 'util', 'signal', 'conn', 'survey', 'findings', 'beacon', 'sessions', 'winlog', 'compare', 'lab'];
const S = {
  data: null, sort: {k: 'rssi', dir: -1}, q: '', onlyFocus: false, minRssi: -200, sec: '', std: [], stdMode: 'all',
  bands: {'2.4': true, '5': true, '6': true}, collapsed: new Set(),
  sel: null, hl: new Set(), hlIdx: -1, tab: TABS.includes(P.tab) ? P.tab : 'channels', cb: '2.4',
  sig: '', lastScan: Date.now(), ieOpen: null, ieFor: null,
};

// Дополнения 802.11 из beacon (amend.py): код, подпись, полное название. Первые девять - буквы стандарта.
const STD = [
  ['d', 'd', T('802.11d - код страны')], ['e', 'e', '802.11e - QoS (WMM/EDCA)'], ['h', 'h', '802.11h - DFS/TPC'],
  ['i', 'i', '802.11i - RSN (WPA2/WPA3)'], ['k', 'k', '802.11k - Radio Measurement'], ['r', 'r', '802.11r - Fast Transition'],
  ['u', 'u', '802.11u - Interworking'], ['v', 'v', '802.11v - BSS Transition'], ['w', 'w', '802.11w - PMF'],
  ['mc', 'mc', '802.11mc - FTM (RTT)'], ['ai', 'ai', '802.11ai - FILS'], ['s', 's', '802.11s - mesh'],
  ['twt', 'TWT', 'TWT (802.11ax)'], ['mbssid', 'MBSSID', 'Multiple BSSID'], ['hs', 'HS2.0', 'Hotspot 2.0 / Passpoint'],
];
const STD_CODES = STD.map((x) => x[0]);
const STD_MAIN = STD.slice(0, 9);
function stdTitle(b) {
  const st = b.std || {};
  return STD.filter(([c]) => st[c]).map(([c, , t]) => `${t}: ${st[c]}`).join('\n') || T('дополнения не объявлены');
}
function stdMatch(b) {
  if (!S.std.length) return true;
  const st = b.std || {};
  return S.stdMode === 'none' ? S.std.every((c) => !st[c]) : S.std.every((c) => st[c]);
}

const COLS = [
  {k: 'ssid', t: 'SSID', on: 1, fixed: 1}, {k: 'bssid', t: 'BSSID', on: 1}, {k: 'vendor', t: T('Вендор'), on: 1},
  {k: 'band', t: T('ГГц'), num: 1, on: 1}, {k: 'channel', t: T('Канал'), num: 1, on: 1}, {k: 'width', t: T('Ширина'), num: 1, on: 1},
  {k: 'rssi', t: T('RSSI, дБм'), num: 1, on: 1}, {k: 'trend', t: T('Тренд'), on: 1}, {k: 'rssi_avg', t: T('RSSI мин / ср / макс'), num: 1},
  {k: 'seen_pct', t: T('Виден, %'), num: 1},
  {k: 'security', t: T('Безопасность'), on: 1}, {k: 'akm', t: 'AKM'}, {k: 'ciphers', t: T('Шифры')}, {k: 'pmf', t: 'PMF'},
  {k: 'gen_n', t: 'Wi-Fi', on: 1}, {k: 'streams', t: T('Потоки'), num: 1},
  {k: 'mcs', t: T('Макс. MCS'), on: 1}, {k: 'rate', t: T('Макс. PHY, Мбит/с'), num: 1, on: 1}, {k: 'bss_color', t: 'BSS Color', num: 1},
  {k: 'std', t: '802.11', on: 1},
  {k: 'util', t: T('Загрузка'), num: 1, on: 1}, {k: 'stations', t: T('Станций'), num: 1, on: 1},
  {k: 'country', t: T('Страна'), on: 1}, {k: 'beacon', t: 'Beacon, TU', num: 1}, {k: 'dtim', t: 'DTIM', num: 1},
  {k: 'quality', t: T('Качество, %'), num: 1},
];
function normalizePrefs() {
  if (!Array.isArray(P.cols)) P.cols = COLS.filter((c) => c.on).map((c) => c.k);
  if (!(P.v >= 2)) { if (!P.cols.includes('trend')) P.cols.push('trend'); P.v = 2; }   // колонка появилась в этой версии
  if (P.v < 3) { for (const k of ['mcs', 'rate']) if (!P.cols.includes(k)) P.cols.push(k); P.v = 3; }
  if (!P.colW || typeof P.colW !== 'object' || Array.isArray(P.colW)) P.colW = {};
  if (P.v < 4) { P.cols = P.cols.map((k) => k === 'krv' ? 'std' : k); if (!P.cols.includes('std')) P.cols.push('std'); P.v = 4; }

}
normalizePrefs();
const shownCols = () => COLS.filter((c) => c.fixed || P.cols.includes(c.k));

function sortVal(b, k) {
  if (k === 'std') return Object.keys(b.std || {}).length;
  if (k === 'band') return parseFloat(b.band);
  if (k === 'trend') { const h = S.data.history[b.bssid] || []; return h.length > 1 ? h[h.length - 1][1] - h[0][1] : 0; }
  if (k === 'mcs') return b.mcs == null ? -1 : b.gen_n * 1000 + b.mcs * 10 + b.nss;
  const v = b[k];
  if (Array.isArray(v)) return v.join(',').toLowerCase();
  if (v == null) return -1e9;
  return typeof v === 'string' ? v.toLowerCase() : v;
}

function secClass(b) {
  const s = b.security;
  if (s === 'Open') return 'open';
  if (s === 'WEP' || s.includes('WPA1') || b.ciphers.includes('TKIP')) return 'legacy';
  if (s.includes('WPA3') || s.includes('OWE')) return 'wpa3';
  if (s.includes('Enterprise')) return 'ent';
  return 'personal';
}
function secMatch(b, f) {
  if (!f) return true;
  const s = b.security;
  if (f === 'open') return s === 'Open';
  if (f === 'legacy') return secClass(b) === 'legacy';
  if (f === 'ent') return s.includes('Enterprise');
  if (f === 'wpa3') return s.includes('WPA3') || s.includes('OWE') || s.includes('2/3');
  return s.includes('Personal');
}

function focusSet() { return new Set(S.data ? S.data.focus : []); }

function visibleBss() {
  if (!S.data) return [];
  const fs = focusSet();
  const q = S.q.trim().toLowerCase();
  let list = S.data.bss.filter((b) => S.bands[b.band] && b.rssi >= S.minRssi && secMatch(b, S.sec) && stdMatch(b));
  if (S.onlyFocus && fs.size) list = list.filter((b) => fs.has(b.ssid));
  if (q) list = list.filter((b) => (b.ssid + ' ' + b.bssid + ' ' + b.vendor + ' ' + b.security).toLowerCase().includes(q));
  const {k, dir} = S.sort;
  return list.sort((a, b) => {
    const x = sortVal(a, k), y = sortVal(b, k);
    if (x < y) return -dir;
    if (x > y) return dir;
    return a.bssid < b.bssid ? -1 : 1;
  });
}

// ---------- таблица ----------

function cell(b, k) {
  switch (k) {
    case 'ssid': {
      const cur = !S.data.loaded_file && !S.data.secondary_adapter && S.data.conn?.current;
      const me = cur && cur.state === 'connected' && cur.bssid === b.bssid ? `<span class="tag me" title="${T('К этой BSS сейчас подключён ноутбук')}">${T('подключён')}</span>` : '';
      return `<td title="${esc(b.ssid)}"><span class="dot" style="background:${ssidColor(b.ssid)}"></span>${esc(b.ssid)}${b.hidden ? `<span class="tag">${T('скрыт')}</span>` : ''}${me}</td>`;
    }
    case 'bssid': return `<td class="mono">${esc(b.bssid)}${b.random_mac ? `<span class="tag" title="${T('Локально администрируемый MAC')}">L</span>` : ''}</td>`;
    case 'rssi': {
      const w = clamp((b.rssi + 100) / 70 * 100, 0, 100);
      return `<td class="num"><span class="rssi"><span class="v" style="color:${sigText(b.rssi)}">${b.rssi}</span>` +
        `<span class="meter" style="color:${sigFill(b.rssi)}"><i style="width:${w}%"></i></span></span></td>`;
    }
    case 'mcs': return `<td title="${esc(mcsTitle(b))}">${b.mcs == null ? (b.phy === 'legacy' ? '<span class="mut">legacy</span>' : '') : `${esc(b.phy)} ${b.mcs} <span class="mut">×${b.nss}</span>`}</td>`;
    case 'rate': return `<td class="num" title="${esc(mcsTitle(b))}">${b.rate == null ? '' : Math.round(b.rate)}</td>`;
    case 'bss_color': return `<td class="num">${b.bss_color == null ? '' : b.bss_color}</td>`;
    case 'trend': return spark(b);
    case 'rssi_avg': return `<td class="num">${b.rssi_min} / ${Math.round(b.rssi_avg)} / ${b.rssi_max}</td>`;
    case 'security': return `<td><span class="sec s-${secClass(b)}">${esc(b.security)}</span></td>`;
    case 'akm': case 'ciphers': return `<td>${esc(b[k].join(', '))}</td>`;
    case 'gen_n': return `<td>${esc(b.gen === 'legacy' ? 'legacy' : b.gen.replace('Wi-Fi ', ''))}</td>`;
    case 'std': {
      const st = b.std || {};
      const main = STD_MAIN.map(([c, l]) => st[c] ? `<b>${l}</b>` : `<span class="off">${l}</span>`).join('');
      const extra = STD.slice(9).filter(([c]) => st[c]).map(([, l]) => l).join(' ');
      return `<td class="krv" title="${esc(stdTitle(b))}">${main}${extra ? `<span class="x">${esc(extra)}</span>` : ''}</td>`;
    }
    case 'util': return `<td class="num">${b.util == null ? '' : b.util.toFixed(0) + '%'}</td>`;
    case 'streams': return `<td class="num">${b.streams || ''}</td>`;
    case 'band': case 'channel': case 'width': case 'seen_pct': case 'stations': case 'beacon': case 'dtim': case 'quality':
      return `<td class="num">${b[k] == null ? '' : esc(b[k])}</td>`;
    default: return `<td title="${esc(b[k])}">${esc(b[k])}</td>`;
  }
}

function mcsTitle(b) {
  if (b.mcs == null) return b.rate ? T('legacy, до {r} Мбит/с', {r: b.rate}) : '';
  return T('{phy}: MCS 0–{mcs}, потоков {nss}, {w} МГц → до {r} Мбит/с (потолок PHY по beacon, не текущая скорость)', {phy: b.phy, mcs: b.mcs, nss: b.nss, w: b.width, r: b.rate});
}

// Мини-график RSSI за последние сканы. Шкала не уже 6 дБ, чтобы шум ±1-2 дБ не выглядел как скачок.
function spark(b) {
  const pts = (S.data.history[b.bssid] || []).slice(-30);
  if (pts.length < 2) return '<td></td>';
  const W = 66, H = 18, vs = pts.map((p) => p[1]);
  let lo = Math.min(...vs), hi = Math.max(...vs);
  const mn = lo, mx = hi;
  if (hi - lo < 6) { const m = (hi + lo) / 2; lo = m - 3; hi = m + 3; }
  const x = (i) => 2 + i / (pts.length - 1) * (W - 5), y = (v) => 2 + (hi - v) / (hi - lo) * (H - 4);
  const d = vs.map((v, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(v).toFixed(1)).join(' ');
  return `<td><svg class="spark" width="${W}" height="${H}" role="img" aria-label="RSSI ${T('за {n} сканов: от {a} до {b} дБм', {n: pts.length, a: mn, b: mx})}">` +
    `<title>${T('за {n} сканов: от {a} до {b} дБм', {n: pts.length, a: mn, b: mx})}</title><path d="${d}"/>` +
    `<circle cx="${x(vs.length - 1).toFixed(1)}" cy="${y(vs[vs.length - 1]).toFixed(1)}" r="2.4" style="fill:${sigFill(vs[vs.length - 1])}"/></svg></td>`;
}

// Ширина столбцов: пока пользователь ничего не тянул - автоматическая. Как только потянул границу,
// ширины всех видимых столбцов фиксируются (table-layout: fixed) и запоминаются в настройках.
const COLW_MIN = 36, COLW_MAX = 900, COLW_NEW = 110;
function colWidths() { return P.colW && Object.keys(P.colW).length ? P.colW : null; }
function applyColWidths() {
  const W = colWidths(), cols = shownCols(), tbl = $('tbl');
  if (!W) { $('cols').innerHTML = ''; tbl.classList.remove('fixed'); tbl.style.width = ''; return; }
  const ws = cols.map((c) => W[c.k] || COLW_NEW);
  $('cols').innerHTML = ws.map((w) => `<col style="width:${w}px">`).join('');
  tbl.classList.add('fixed');
  tbl.style.width = ws.reduce((a, b) => a + b, 0) + 'px';
}
function freezeColWidths() {
  if (colWidths()) return;
  P.colW = {};
  // с запасом в 2 px: при дробной ширине текст обрезался бы многоточием
  for (const th of $('thead').querySelectorAll('th')) P.colW[th.dataset.k] = Math.ceil(th.getBoundingClientRect().width) + 2;
}
function fitColumn(k) {
  const idx = shownCols().findIndex((c) => c.k === k);
  if (idx < 0) return;
  freezeColWidths();
  let w = COLW_MIN;
  const th = $('thead').children[idx];
  w = Math.max(w, th.scrollWidth + 14);
  for (const tr of $('tbody').querySelectorAll('tr:not(.grp)')) {
    const td = tr.children[idx];
    if (td) w = Math.max(w, td.scrollWidth + 2);
  }
  P.colW[k] = Math.min(COLW_MAX, Math.ceil(w));
  savePrefs(); applyColWidths();
}

function renderHead() {
  $('thead').innerHTML = shownCols().map((c) => {
    const on = S.sort.k === c.k;
    const arr = on ? `<span class="arr">${S.sort.dir > 0 ? '▲' : '▼'}</span>` : '';
    return `<th data-k="${c.k}" tabindex="0" class="${on ? 'sorted' : ''}${c.num ? ' num' : ''}">${esc(c.t)}${arr}` +
      `<span class="colrz" data-rz="${c.k}" title="${T('Потяни - ширина столбца, двойной щелчок - по содержимому')}"></span></th>`;
  }).join('');
  applyColWidths();
}

function rowHtml(b, cols, fs) {
  const cls = [b.bssid === S.sel ? 'sel' : '', S.hl.has(b.bssid) ? 'hl' : '', fs.size && !fs.has(b.ssid) ? 'other' : ''].join(' ');
  return `<tr data-b="${esc(b.bssid)}" tabindex="0" class="${cls}">${cols.map((c) => cell(b, c.k)).join('')}</tr>`;
}

function renderTable() {
  const fs = focusSet(), cols = shownCols(), list = visibleBss();
  let html = '';
  if (P.group) {
    const groups = new Map();
    for (const b of list) { if (!groups.has(b.ssid)) groups.set(b.ssid, []); groups.get(b.ssid).push(b); }
    const order = [...groups.entries()].sort((x, y) => Math.max(...y[1].map((b) => b.rssi)) - Math.max(...x[1].map((b) => b.rssi)));
    for (const [ssid, items] of order) {
      const best = Math.max(...items.map((b) => b.rssi));
      const bands = [...new Set(items.map((b) => b.band))].sort().join(' / ');
      const closed = S.collapsed.has(ssid);
      html += `<tr class="grp" data-g="${esc(ssid)}" tabindex="0"><td colspan="${cols.length}">${closed ? '▸' : '▾'} ` +
        `<span class="dot" style="background:${ssidColor(ssid)}"></span>${esc(ssid)}` +
        `<span class="mut">${T('BSS: {n}, диапазоны: {b} ГГц, лучший сигнал {s} дБм', {n: items.length, b: esc(bands), s: best})}</span></td></tr>`;
      if (!closed) html += items.map((b) => rowHtml(b, cols, fs)).join('');
    }
  } else {
    html = list.map((b) => rowHtml(b, cols, fs)).join('');
  }
  $('tbody').innerHTML = html;
  const total = S.data ? S.data.bss.length : 0;
  $('count').textContent = total ? T('показано {a} из {b}', {a: list.length, b: total}) : '';
  const empty = $('empty');
  if (!S.data || !total) {
    empty.hidden = false;
    empty.textContent = !S.data ? T('Подключаюсь к программе…')
      : S.data.scanning ? T('Идёт сканирование…')
      : S.data.error ? T('Скан не удался, подробности - в плашке сверху.') + ($('auto').checked ? ' ' + T('Автоскан повторит попытку.') : '')
      : S.data.taken_at ? T('Windows вернула пустой список сетей.') + ' ' + ($('auto').checked ? T('Автоскан повторит скан через несколько секунд.') : T('Нажми «Сканировать».'))
      : T('Данных пока нет. Нажми «Сканировать».');
  } else if (!list.length) {
    empty.hidden = false;
    empty.textContent = T('Под фильтры ничего не попало. Ослабь фильтры: сигнал, защита, 802.11.');
  } else {
    empty.hidden = true;
  }
}

// ---------- сводка ----------
function renderStrip() {
  const el = $('strip');
  const d = S.data;
  if (!d || !d.bss.length) { el.innerHTML = `<span class="mut">${T('Сводка появится после первого скана.')}</span>`; return; }
  const cnt = (band) => d.bss.filter((b) => b.band === band).length;
  const ssids = new Set(d.bss.filter((b) => !b.hidden).map((b) => b.ssid)).size;
  const best = d.bss.reduce((a, b) => (b.rssi > a.rssi ? b : a));
  const loaded = d.bss.filter((b) => b.util != null).sort((a, b) => b.util - a.util)[0];
  const c = {critical: 0, warning: 0, info: 0};
  for (const f of d.findings) c[f.severity]++;
  const it = (label, val, extra) => `<span class="it"><span class="mut">${label}</span><b>${val}</b>${extra ? `<span class="mut" title="${extra}">${extra}</span>` : ''}</span>`;
  const bandStat = (band) => {
    const n = cnt(band);
    return `<span class="it band-stat" data-band="${band}" style="--share:${100 * n / d.bss.length}%"><span class="mut">${band} ${T('ГГц')}</span><b>${n}</b></span>`;
  };
  el.innerHTML =
    it('BSS', d.bss.length) + it('SSID', ssids) +
    bandStat('2.4') + bandStat('5') + (cnt('6') ? bandStat('6') : '') +
    it(T('Лучший сигнал'), `<span style="color:${sigText(best.rssi)}">${best.rssi}</span>`, T('дБм') + ', ' + esc(best.ssid)) +
    (loaded ? it(T('Макс. загрузка'), loaded.util.toFixed(0) + '%', T('канал {c}', {c: loaded.channel}) + ', ' + esc(loaded.ssid)) : '') +
    `<button type="button" class="it" data-goto="findings" title="${T('Открыть проблемы')}"><span class="mut">${T('Проблемы')}</span>` +
    `<b class="bad">${c.critical}</b><b class="mid">${c.warning}</b><b>${c.info}</b></button>`;
}

// ---------- графики ----------
function chartSize(reserve) {
  const pb = $('panelBody');
  return [clamp(pb.clientWidth - 28, 480, 2400), clamp(pb.clientHeight - reserve, 150, 620)];
}
function svgOpen(W, H) { return `<svg class="chart" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img">`; }

function adviceHtml(band) {
  const rows = (S.data.advice || {})[band];
  if (!rows || !rows.length) return '';
  const items = rows.map((r) =>
    `<span class="arow${r.best ? ' best' : ''}"><b>${T('канал {c}', {c: r.channel})}</b>: ${r.count ? `${r.dbm} ${T('дБм')}, ${r.radios != null && r.radios !== r.count ? T('радио {r} (BSS {n})', {r: r.radios, n: r.count}) : `BSS ${r.count}`}, ${T('загрузка {u}%', {u: r.util.toFixed(0)})}` : T('соседей не слышно')}` +
    `${r.best ? ` <span class="good">${T('лучший')}</span>` : ''}${r.busy ? ` <span class="bad">${T('занят')}</span>` : ''}${r.dfs ? ' <span class="tag">DFS</span>' : ''}</span>`).join('');
  return `<div class="advice"><div class="sub">${T('Свободность каналов, {b} ГГц', {b: band})}</div>${items}` +
    `<div class="note">${T('Ниже дБм, значит свободнее (сумма сигналов соседей на канале). Каналы с загрузкой от 50% идут последними. Учитывается вся полоса соседа: точка 80 МГц занимает четыре канала. Несколько SSID одного радио считаются одним передатчиком. Оценка верна для места, где стоит ноутбук.')}</div></div>`;
}

function renderChannels() {
  const all = S.data.bss;
  const bands = ['2.4', '5', '6'].filter((b) => all.some((x) => x.band === b));
  if (!bands.includes(S.cb)) S.cb = bands[0];
  const seg = `<div class="toolbar"><span class="seg">${bands.map((b) =>
    `<button type="button" data-cb="${b}" class="${b === S.cb ? 'on' : ''}">${b} ${T('ГГц')}</button>`).join('')}</span>` +
    `<span class="mut">${T('Высота показывает уровень сигнала, ширина — занимаемую полосу. Нажми на полосу, чтобы выбрать BSS.')}</span></div>`;
  const [W, H] = chartSize(170);
  const L = 44, R = 14, TP = 14, B = 28;
  const dom = S.cb === '2.4' ? [-2, 16] : S.cb === '5' ? [32, 170] : [0, 234];
  const x = (c) => L + (c - dom[0]) / (dom[1] - dom[0]) * (W - L - R);
  const y = (r) => TP + (-30 - clamp(r, -100, -30)) / 70 * (H - TP - B);
  const yb = y(-100);
  let g = svgOpen(W, H);
  for (let r = -30; r >= -100; r -= 10) {
    g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(r)}" y2="${y(r)}"/><text x="${L - 6}" y="${y(r) + 4}" text-anchor="end">${r}</text>`;
  }
  g += `<line class="axis" x1="${L}" x2="${W - R}" y1="${yb}" y2="${yb}"/>`;
  if (S.cb === '5') {
    g += `<rect class="zone" x="${x(50)}" y="${TP}" width="${x(146) - x(50)}" height="${yb - TP}"/>` +
      `<text x="${x(98)}" y="${TP + 12}" text-anchor="middle">${T('DFS, каналы 52–144')}</text>`;
  }
  let ticks = [];
  if (S.cb === '2.4') for (let c = 1; c <= 14; c++) ticks.push(c);
  else if (S.cb === '5') ticks = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
  else for (let c = 1; c <= 233; c += 16) ticks.push(c);
  const main24 = (c) => S.cb === '2.4' && (c === 1 || c === 6 || c === 11);
  g += ticks.map((c) => `<text x="${x(c)}" y="${H - 10}" text-anchor="middle"${main24(c) ? ' class="lbl" font-weight="700"' : ''}>${c}</text>`).join('');
  g += `<text x="${W - R}" y="${H - 1}" text-anchor="end">${T('канал')}</text>`;

  const fs = focusSet();
  const list = all.filter((b) => b.band === S.cb).sort((a, b) => a.rssi - b.rssi);
  const shapes = [];
  const grads = new Map();
  const gid = (col) => { if (!grads.has(col)) grads.set(col, 'sg' + grads.size); return grads.get(col); };
  for (const b of list) {
    const hw = b.width / 10 + (S.cb === '2.4' ? 0.2 : 0);
    const x0 = x(b.center - hw), x1 = x(b.center + hw), yt = y(b.rssi);
    const sh = Math.min(x(b.center - hw + 0.5) - x0, (x1 - x0) / 4);
    const col = ssidColor(b.ssid);
    const selected = b.bssid === S.sel, lit = S.hl.has(b.bssid);
    const dim = fs.size && !fs.has(b.ssid);
    g += `<g class="shape" data-bssid="${esc(b.bssid)}" opacity="${dim && !selected ? 0.55 : 1}">` +
      `<title>${esc(b.ssid)} · ${esc(b.bssid)} · ${T('канал {c}', {c: b.channel})} · ${b.width} ${T('МГц')} · ${b.rssi} ${T('дБм')}</title>` +
      `<path d="M${x0},${yb} L${x0 + sh},${yt} L${x1 - sh},${yt} L${x1},${yb} Z" fill="url(#${gid(col)})" ` +
      `fill-opacity="${selected || lit ? 1 : 0.5}" stroke="${col}" stroke-width="${selected || lit ? 2.6 : 1.2}" stroke-linejoin="round"/></g>`;
    shapes.push({b, yt, selected, dim});
  }
  let labels = '';
  const placed = [];
  shapes.sort((p, q) => (q.selected - p.selected) || (q.b.rssi - p.b.rssi));
  for (const {b, yt, selected, dim} of shapes) {
    if (!(selected || b.rssi >= -75 || (fs.has(b.ssid) && !dim))) continue;
    const ty = yt < TP + 12 ? yt + 13 : yt - 4;
    const w = b.ssid.length * 6.3 + 6, cx = x(b.center);
    const r = {a: cx - w / 2, b: cx + w / 2, c: ty - 11, d: ty + 3};
    if (!selected && placed.some((q) => r.a < q.b && r.b > q.a && r.c < q.d && r.d > q.c)) continue;
    placed.push(r);
    labels += `<text class="lbl" x="${cx}" y="${ty}" text-anchor="middle">${esc(b.ssid)}</text>`;
  }
  const defs = '<defs>' + [...grads].map(([col, id]) =>
    `<linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${col}" stop-opacity=".62"/>` +
    `<stop offset="1" stop-color="${col}" stop-opacity=".05"/></linearGradient>`).join('') + '</defs>';
  return seg + g + defs + labels + '</svg>' + adviceHtml(S.cb);
}

function median(a) {
  if (!a.length) return 0;
  const s = a.slice().sort((p, q) => p - q);
  return s[Math.floor(s.length / 2)];
}

function renderSignal() {
  const modeSeg = `<span class="seg"><button type="button" data-sig="lines" class="${P.sigMode === 'heat' ? '' : 'on'}">${T('Линии')}</button>` +
    `<button type="button" data-sig="heat" class="${P.sigMode === 'heat' ? 'on' : ''}">${T('Тепловая карта')}</button></span>`;
  if (P.sigMode === 'heat') return renderHeat(modeSeg);
  const byLevel = P.sigColor !== 'bss';
  const colorSeg = `<span class="seg" title="${T('Как красить линии')}"><button type="button" data-sigcolor="level" class="${byLevel ? 'on' : ''}">${T('Цвет по уровню')}</button>` +
    `<button type="button" data-sigcolor="bss" class="${byLevel ? '' : 'on'}">${T('Цвет по BSS')}</button></span>`;
  const sel = S.data.bss.find((b) => b.bssid === S.sel);
  if (!sel) return `<div class="toolbar">${modeSeg}</div><p class="mut">${T('Выбери строку в таблице: покажу уровень сигнала всех BSS этого SSID.')}</p>`;
  const group = [sel].concat(S.data.bss.filter((b) => b.ssid === sel.ssid && b.bssid !== sel.bssid)).slice(0, 10);
  const ser = group.map((b, i) => ({b, i, pts: S.data.history[b.bssid] || []}));
  const withPts = ser.filter((s) => s.pts.length >= 2);
  const head = `<div class="toolbar">${modeSeg}${colorSeg}<b>${esc(sel.ssid)}</b>` +
    `<span class="mut">${T('выбранная BSS: мин {a}, среднее {b}, макс {c} дБм; видна в {p}% сканов', {a: sigSpan(sel.rssi_min), b: sigSpan(Math.round(sel.rssi_avg)), c: sigSpan(sel.rssi_max), p: sel.seen_pct})}</span>` +
    `<span class="grow"></span><button type="button" class="small" data-hist="1">${T('Скачать историю (CSV)')}</button></div>`;
  if (!withPts.length) return head + `<p class="mut">${T('Нужно минимум два скана. Включи «Авто», и график начнёт заполняться.')}</p>`;
  const allT = [].concat(...ser.map((s) => s.pts.map((p) => p[0])));
  const tmin = Math.min(...allT), tmax = Math.max(...allT);
  const dts = [];
  for (const s of withPts) for (let i = 1; i < s.pts.length; i++) dts.push(s.pts[i][0] - s.pts[i - 1][0]);
  const gap = Math.max(3 * median(dts), 1);
  const [W, H] = chartSize(132);
  const L = 44, R = 14, TP = 12, B = 28;
  const span = Math.max(tmax - tmin, 1);
  const x = (t) => L + (t - tmin) / span * (W - L - R);
  const y = (r) => TP + (-30 - clamp(r, -100, -30)) / 70 * (H - TP - B);
  let g = svgOpen(W, H) + (byLevel ? sigBackdrop('sgS', y, L, W - R) : '');
  for (let r = -30; r >= -100; r -= 10) {
    g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(r)}" y2="${y(r)}"/><text x="${L - 6}" y="${y(r) + 4}" text-anchor="end">${r}</text>`;
  }
  for (let k = 0; k <= 4; k++) {
    const t = tmin + span * k / 4;
    g += `<text x="${x(t)}" y="${H - 8}" text-anchor="${k === 0 ? 'start' : k === 4 ? 'end' : 'middle'}">${k === 4 ? T('сейчас') : '−' + Math.round(tmax - t) + ' ' + T('с')}</text>`;
  }
  for (const s of ser.slice().reverse()) {
    if (!s.pts.length) continue;
    const isSel = s.b.bssid === S.sel;
    const col = byLevel ? 'url(#sgS)' : seriesColor(s.i);
    let d = '', prev = null;
    for (const [t, r] of s.pts) {
      d += (prev === null || t - prev > gap ? 'M' : 'L') + x(t).toFixed(1) + ',' + y(r).toFixed(1) + ' ';
      prev = t;
    }
    const dash = byLevel && DASHES[s.i % DASHES.length] ? ` stroke-dasharray="${DASHES[s.i % DASHES.length]}"` : '';
    g += `<path d="${d}" fill="none" stroke="${col}" stroke-width="${isSel ? 3 : 1.6}"${dash} opacity="${isSel ? 1 : 0.85}"/>`;
    if (s.pts.length <= 60) g += s.pts.map(([t, r]) => `<circle cx="${x(t).toFixed(1)}" cy="${y(r).toFixed(1)}" r="${isSel ? 3 : 2}" style="fill:${byLevel ? sigFill(r) : seriesColor(s.i)}"><title>${esc(s.b.bssid)}: ${r} ${T('дБм')}, ${T('{n} с назад', {n: Math.round(tmax - t)})}</title></circle>`).join('');
  }
  g += '</svg>';
  const mark = (s) => byLevel
    ? `<svg class="dash" width="26" height="8" aria-hidden="true"><line x1="1" x2="25" y1="4" y2="4"${DASHES[s.i % DASHES.length] ? ` stroke-dasharray="${DASHES[s.i % DASHES.length]}"` : ''} stroke-width="${s.b.bssid === S.sel ? 3 : 2}"/></svg>`
    : `<span class="dot" style="background:${seriesColor(s.i)}"></span>`;
  const legend = '<div class="legend">' + ser.map((s) =>
    `<span data-bssid="${esc(s.b.bssid)}">${mark(s)}` +
    `<span class="mono">${esc(s.b.bssid)}</span>&nbsp;${esc(s.b.band)} ${T('ГГц')}, ${T('канал {c}', {c: s.b.channel})},&nbsp;${sigSpan(s.b.rssi, ' ' + T('дБм'))}</span>`).join('') +
    (byLevel ? sigScaleLegend() : '') + '</div>';
  return head + g + legend;
}

// ---------- обзор: распределения одним экраном ----------
function countBy(list, fn) {
  const m = new Map();
  for (const b of list) { const k = fn(b); m.set(k, (m.get(k) || 0) + 1); }
  return [...m.entries()].map(([label, n]) => ({label, n})).sort((a, b) => b.n - a.n);
}

function hbars(title, rows) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  const body = rows.length ? rows.map((r) =>
    `<div class="hb" title="${esc(r.label)}: ${r.n}"><span class="hlab">${esc(r.label)}</span>` +
    `<span class="htrack"><i style="width:${(r.n / max * 100).toFixed(1)}%${r.color ? ';background:' + r.color : ''}"></i></span><span class="hval">${r.n}</span></div>`).join('')
    : `<div class="mut">${T('нет данных')}</div>`;
  return `<div class="ov"><div class="sub">${esc(title)}</div>${body}</div>`;
}

function vbars(title, band, chans, wide) {
  const fs = focusSet();
  const list = S.data.bss.filter((b) => b.band === band);
  if (!list.length) return '';
  const all = [...new Set(chans.concat(list.map((b) => b.channel)))].sort((a, b) => a - b);
  const data = all.map((c) => {
    const on = list.filter((b) => b.channel === c);
    const mine = fs.size ? on.filter((b) => fs.has(b.ssid)).length : on.length;
    const utils = on.filter((b) => b.util != null).map((b) => b.util);
    return {c, mine, other: on.length - mine, total: on.length, util: utils.length ? Math.max(...utils) : null};
  });
  const max = Math.max(1, ...data.map((d) => d.total));
  const cols = data.map((d) => {
    const tip = T('канал {c}', {c: d.c}) + `: BSS ${d.total}` + (fs.size ? T(', из них мои {n}', {n: d.mine}) : '') + (d.util == null ? '' : T(', макс. загрузка {u}%', {u: d.util.toFixed(0)}));
    return `<div class="vc" title="${esc(tip)}"><span class="vnum">${d.total || ''}</span><span class="vplot">` +
      `<span class="vstack" style="height:${(d.total / max * 100).toFixed(1)}%">` +
      `${d.other ? `<i class="o" style="flex:${d.other}"></i>` : ''}${d.mine ? `<i class="m" style="flex:${d.mine}"></i>` : ''}</span></span>` +
      `<span class="vlab">${d.c}</span></div>`;
  }).join('');
  const legend = fs.size ? `<div class="vleg"><span><i class="m"></i>${T('мои SSID')}</span><span><i class="o"></i>${T('остальные')}</span></div>` : '';
  return `<div class="ov${wide ? ' wide' : ''}"><div class="sub">${esc(title)}</div><div class="vb">${cols}</div>${legend}</div>`;
}

function bssOverTime() {
  const m = new Map();
  for (const pts of Object.values(S.data.history)) for (const p of pts) m.set(p[0], (m.get(p[0]) || 0) + 1);
  const ser = [...m.entries()].sort((a, b) => a[0] - b[0]).slice(-120);
  if (ser.length < 2) return `<div class="ov"><div class="sub">${T('Число BSS по сканам')}</div><div class="mut">${T('Нужно минимум два скана.')}</div></div>`;
  const vs = ser.map((p) => p[1]);
  const lo = Math.min(...vs), hi = Math.max(...vs);
  const W = 300, H = 64, a = 0, z = hi * 1.15 + 1;   // шкала от нуля: иначе разница в одну BSS выглядит как обвал
  const x = (i) => 2 + i / (ser.length - 1) * (W - 4), y = (v) => 3 + (z - v) / (z - a) * (H - 6);
  const d = ser.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(p[1]).toFixed(1)).join(' ');
  return `<div class="ov"><div class="sub">${T('Число BSS по сканам')}</div>` +
    `<svg class="mini" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${T('Число BSS по сканам')}">` +
    `<title>${T('за {n} сканов: от {a} до {b} BSS', {n: ser.length, a: lo, b: hi})}</title><path d="${d}"/></svg>` +
    `<div class="mut">${T('сейчас {v}, минимум {a}, максимум {b} за {n} сканов', {v: vs[vs.length - 1], a: lo, b: hi, n: ser.length})}</div></div>`;
}

function renderOverview() {
  const all = S.data.bss;
  const sig = [[T('от −50 (отличный)'), -50, 0, -45], [T('−50…−60 (хороший)'), -60, -50, -55], [T('−60…−67 (рабочий)'), -67, -60, -64],
    [T('−67…−75 (слабый)'), -75, -67, -71], [T('−75…−85 (плохой)'), -85, -75, -80], [T('ниже −85 (на грани)'), -200, -85, -90]]
    .map(([label, lo, hi, mid]) => ({label, color: sigFill(mid), n: all.filter((b) => b.rssi >= lo && (hi === 0 || b.rssi < hi)).length}));
  const gens = countBy(all, (b) => b.gen === 'legacy' ? 'legacy (a/b/g)' : b.gen).sort((a, b) => b.label.localeCompare(a.label));
  const widths = countBy(all, (b) => b.width + ' ' + T('МГц')).sort((a, b) => parseInt(a.label, 10) - parseInt(b.label, 10));
  let vend = countBy(all, (b) => b.vendor || (b.random_mac ? T('локальный MAC') : T('неизвестен')));
  if (vend.length > 6) vend = vend.slice(0, 5).concat({label: T('остальные'), n: vend.slice(5).reduce((s, r) => s + r.n, 0)});
  const ch5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
  return '<div class="ovgrid">' +
    vbars(T('BSS по каналам, {b} ГГц', {b: '2.4'}), '2.4', [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]) +
    vbars(T('BSS по каналам, {b} ГГц', {b: '5'}), '5', ch5, true) +
    vbars(T('BSS по каналам, {b} ГГц', {b: '6'}), '6', [], true) +
    hbars(T('Уровень сигнала, дБм'), sig) +
    hbars(T('Защита'), countBy(all, (b) => b.security).slice(0, 7)) +
    hbars(T('Поколение Wi-Fi'), gens) +
    hbars(T('Ширина канала'), widths) +
    hbars(T('Вендоры'), vend) +
    bssOverTime() +
    '</div>';
}

// ---------- тепловая карта сигнала ----------
function renderHeat(modeSeg) {
  const sel = S.data.bss.find((b) => b.bssid === S.sel);
  let rows = (P.heatAll || !sel) ? S.data.bss.slice() : S.data.bss.filter((b) => b.ssid === sel.ssid);
  rows.sort((a, b) => b.rssi - a.rssi);
  const total = rows.length;
  rows = rows.slice(0, 24);
  const head = `<div class="toolbar">${modeSeg}<label class="chk"><input type="checkbox" data-heatall="1"${P.heatAll ? ' checked' : ''}> ${T('все BSS')}</label>` +
    `<span class="mut">${P.heatAll || !sel ? T('самые сильные BSS') : T('BSS сети {s}', {s: esc(sel.ssid)})}${total > rows.length ? T(', показаны {a} из {b}', {a: rows.length, b: total}) : ''}</span>` +
    `<span class="grow"></span><button type="button" class="small" data-hist="1">${T('Скачать историю (CSV)')}</button></div>`;
  const times = [...new Set([].concat(...rows.map((b) => (S.data.history[b.bssid] || []).map((p) => p[0]))))].sort((a, b) => a - b).slice(-90);
  if (times.length < 2) return head + `<p class="mut">${T('Нужно минимум два скана. Включи «Авто», и карта начнёт заполняться.')}</p>`;
  const [W] = chartSize(0);
  const L = 250, R = 54, TP = 4, ch = 18;
  const cw = clamp((W - L - R) / times.length, 4, 30);
  const H = TP + rows.length * ch + 20;
  const tmax = times[times.length - 1];
  let g = svgOpen(W, H);
  rows.forEach((b, i) => {
    const yy = TP + i * ch, isSel = b.bssid === S.sel;
    const m = new Map((S.data.history[b.bssid] || []).map((p) => [p[0], p[1]]));
    const name = b.ssid.length > 18 ? b.ssid.slice(0, 17) + '…' : b.ssid;
    g += `<g class="shape" data-bssid="${esc(b.bssid)}"><title>${esc(b.ssid)} · ${esc(b.bssid)}</title>` +
      `<text x="${L - 8}" y="${yy + 13}" text-anchor="end"${isSel ? ' class="lbl" font-weight="700"' : ''}>${esc(name)} ${esc(b.bssid.slice(-5))}, ${esc(b.band)} ${T('ГГц')}</text></g>`;
    times.forEach((t, j) => {
      const r = m.get(t);
      if (r === undefined) return;
      g += `<rect class="hc" x="${(L + j * cw).toFixed(1)}" y="${yy}" width="${Math.max(cw - 1, 2).toFixed(1)}" height="${ch - 2}" style="fill:${sigFill(r)}">` +
        `<title>${esc(b.ssid)}: ${r} ${T('дБм')}, ${T('{n} с назад', {n: Math.round(tmax - t)})}</title></rect>`;
    });
    if (isSel) g += `<rect class="hsel" x="${L - 2}" y="${yy - 1}" width="${(times.length * cw + 3).toFixed(1)}" height="${ch}"/>`;
    g += `<text x="${(L + times.length * cw + 6).toFixed(1)}" y="${yy + 13}" style="fill:${sigText(b.rssi)};font-weight:${isSel ? 700 : 600}">${b.rssi}</text>`;
  });
  const yb = TP + rows.length * ch + 13;
  g += `<text x="${L}" y="${yb}">−${Math.round(tmax - times[0])} ${T('с')}</text><text x="${(L + times.length * cw).toFixed(1)}" y="${yb}" text-anchor="end">${T('сейчас')}</text></svg>`;
  const legend = `<div class="hleg"><span class="mut">${T('слабее')}</span>` +
    [-90, -85, -80, -75, -70, -67, -63, -60, -55, -50, -40].map((r) => `<span><i style="background:${sigFill(r)}"></i>${r}</span>`).join('') +
    `<span class="mut">${T('сильнее, дБм. Пустая клетка: в этом скане BSS не слышна.')}</span></div>`;
  return head + g + legend;
}

// ---------- утилизация каналов (QBSS Load) ----------
// Цвет от зелёного (свободно) к красному (перегружен). Цвет дублируется подписью уровня и числом.
function utilColor(u) {
  // к 75% оттенок доходит до чистого красного: всё, что выше, уже «перегружен», а не «чуть оранжевее»
  const hue = Math.round(130 * (1 - clamp(u / 75, 0, 1)));
  return `hsl(${hue} ${DARK ? '65% 52%' : '70% 38%'})`;
}

function utilSpark(series) {
  if (!series || series.length < 2) return '<span class="mut">—</span>';
  const W = 96, H = 22;
  const x = (i) => 1 + i / (series.length - 1) * (W - 4), y = (v) => 2 + (100 - v) / 100 * (H - 4);   // шкала всегда 0–100%
  const d = series.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(p[1]).toFixed(1)).join(' ');
  const last = series[series.length - 1][1];
  const vs = series.map((p) => p[1]);
  return `<svg class="spark" width="${W}" height="${H}" role="img" aria-label="${T('загрузка по сканам')}">` +
    `<title>${T('за {n} сканов: от {a} до {b}%', {n: series.length, a: Math.min(...vs).toFixed(0), b: Math.max(...vs).toFixed(0)})}</title>` +
    `<line x1="0" x2="${W}" y1="${y(50)}" y2="${y(50)}" class="ug"/><path d="${d}" style="stroke:${utilColor(last)}"/></svg>`;
}

function renderUtil() {
  const U = S.data.util || {channels: [], no_data: []};
  const fs = focusSet();
  const lead = `<p class="mut ulead">${T('Источник — QBSS Load (IE 11) в beacon: доля времени, когда сама AP считает канал занятым. На канал берётся максимум среди AP, которые сообщают эту цифру. Нажми на строку, чтобы выбрать самую загруженную AP канала.')}</p>`;
  const stops = [0, 15, 30, 50, 70, 75, 100].map((u) => `${utilColor(u)} ${u}%`).join(', ');
  const legend = `<div class="uleg"><span class="ugw"><span class="ugrad" style="background:linear-gradient(90deg, ${stops})"></span>` +
    '<span class="uticks"><span style="left:0">0%</span><span style="left:30%">30</span><span style="left:50%">50</span><span style="left:70%">70</span><span style="left:100%">100%</span></span></span>' +
    `<span class="mut">${T('до 30% свободен, 30–50% умеренная, 50–70% высокая, от 70% перегружен')}</span></div>`;
  if (!U.channels.length) {
    return lead + '<p>' + T('Ни одна AP в эфире не вещает QBSS Load, поэтому загрузку каналов по beacon узнать нельзя.') +
      (U.no_data.length ? ' ' + T('Каналов без данных: {n}.', {n: U.no_data.length}) : '') + '</p>';
  }
  let html = lead + legend;
  for (const band of ['2.4', '5', '6']) {
    const rows = U.channels.filter((c) => c.band === band);
    if (!rows.length) continue;
    html += `<div class="sub">${band} ${T('ГГц')}</div>`;
    html += rows.map((c) => {
      const col = utilColor(c.max);
      const mine = c.aps.some((a) => fs.has(a.ssid));
      const top = c.aps.slice(0, 3).map((a) => `${esc(a.ssid)} ${a.util.toFixed(0)}%`).join(', ') + (c.aps.length > 3 ? T(' и ещё {n}', {n: c.aps.length - 3}) : '');
      const tip = T('канал {c}: максимум {a}%, среднее {b}% по {n} AP', {c: c.channel, a: c.max.toFixed(0), b: c.avg.toFixed(0), n: c.reporting});
      return `<div class="urow" data-bssid="${esc(c.aps[0].bssid)}" title="${esc(tip)}" tabindex="0">` +
        `<span class="uch">${c.channel}</span>` +
        `<span class="utrack"><i style="width:${Math.max(c.max, 1).toFixed(1)}%;background:${col}"></i><b style="left:30%"></b><b style="left:50%"></b><b style="left:70%"></b></span>` +
        `<span class="uval">${c.max.toFixed(0)}%</span>` +
        `<span class="ulvl"><i style="background:${col}"></i>${esc(c.label)}${mine ? `<span class="tag">${T('мои')}</span>` : ''}</span>` +
        `<span class="uspark">${utilSpark(c.series)}</span>` +
        `<span class="uaps mut">${T('AP {a} из {b}, станций {s}: {top}', {a: c.reporting, b: c.bss, s: c.stations, top})}</span></div>`;
    }).join('');
  }
  if (U.no_data.length) {
    html += `<p class="mut">${T('Нет данных QBSS Load (AP не вещают загрузку):')} ` +
      U.no_data.map((c) => `${c.band} ${T('ГГц')} ${T('канал {c}', {c: c.channel})} (BSS ${c.bss})`).join(', ') + '.</p>';
  }
  return html;
}

function renderExportMenu() {
  const fs = focusSet();
  const total = S.data ? S.data.bss.length : 0;
  $('ecTable').textContent = `(${visibleBss().length})`;
  $('ecAll').textContent = `(${total})`;
  $('ecFocus').textContent = fs.size ? `(${S.data.bss.filter((b) => fs.has(b.ssid)).length})` : T('(не заданы)');
  const focusRadio = document.querySelector('input[name=expScope][value=focus]');
  focusRadio.disabled = !fs.size;
  $('ecFocusWrap').classList.toggle('mut', !fs.size);
  let sc = P.expScope || 'table';
  if (sc === 'focus' && !fs.size) sc = 'table';
  for (const r of document.querySelectorAll('input[name=expScope]')) r.checked = r.value === sc;
}

// ---------- журнал подключения ноутбука ----------
const STATE_RU = {connected: T('подключён'), disconnected: T('отключён'), disconnecting: T('отключается'), associating: T('ассоциация'),
  authenticating: T('аутентификация'), discovering: T('поиск сети'), not_ready: T('адаптер не готов'), ad_hoc: 'ad hoc', unknown: T('неизвестно')};
const KIND_RU = {connected: T('подключение'), disconnected: T('обрыв'), roam: T('роуминг'), ssid_change: T('смена сети'),
  pingpong: T('пинг-понг'), sticky: T('залипание'), attempt_fail: T('неудачное подключение'), disconnect_reason: T('отключение (Windows)')};

function fmtClock(t) { return new Date(t * 1000).toLocaleTimeString(LOC); }
function fmtDur(s) {
  if (s == null) return '';
  if (s < 90) return Math.round(s) + ' ' + T('с');
  if (s < 5400) return Math.round(s / 60) + ' ' + T('мин');
  return (s / 3600).toFixed(1) + ' ' + T('ч');
}
function bssLabel(bssid) {
  const b = S.data.bss.find((x) => x.bssid === bssid);
  return b ? `${b.band} ${T('ГГц')}, ${T('кан. {c}', {c: b.channel})}` : '';
}

function connChart(C, win) {
  const now = S.data.now;
  const t0 = now - win;
  const samples = (C.samples || []).filter((s) => s[0] >= t0);
  if (samples.length < 2) return `<p class="mut">${T('Замеров пока мало: журнал пишется раз в секунду.')}</p>`;
  const [W, H] = chartSize(260);
  const L = 44, R = 14, TP = 16, B = 24;
  const x = (t) => L + (t - t0) / win * (W - L - R);
  const y = (r) => TP + (-30 - clamp(r, -100, -30)) / 70 * (H - TP - B);
  const order = [];
  for (const s of samples) if (s[2] && !order.includes(s[2])) order.push(s[2]);
  const col = (b) => laneColor(order.indexOf(b));
  const laneY = H - B - 7;          // полоса снизу: к какой BSS был подключён ноутбук
  let g = svgOpen(W, H) + sigBackdrop('sgC', y, L, W - R);
  for (let r = -30; r >= -100; r -= 10) {
    g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(r)}" y2="${y(r)}"/><text x="${L - 6}" y="${y(r) + 4}" text-anchor="end">${r}</text>`;
  }
  for (const r of [-67, -75]) g += `<line class="ref" x1="${L}" x2="${W - R}" y1="${y(r)}" y2="${y(r)}"><title>${r} ${T('дБм')}</title></line>`;
  // периоды без связи - красные полосы
  let downFrom = null;
  const bands = [];
  for (const s of samples) {
    if (s[1] === null && downFrom === null) downFrom = s[0];
    if (s[1] !== null && downFrom !== null) { bands.push([downFrom, s[0]]); downFrom = null; }
  }
  if (downFrom !== null) bands.push([downFrom, samples[samples.length - 1][0]]);
  for (const [a, b] of bands) {
    g += `<rect class="down" x="${x(a).toFixed(1)}" y="${TP}" width="${Math.max(2, x(b) - x(a)).toFixed(1)}" height="${H - TP - B}">` +
      `<title>${T('без связи')} ${fmtDur(b - a)} (${fmtClock(a)}–${fmtClock(b)})</title></rect>`;
  }
  // линия RSSI окрашена по уровню; отдельный отрезок на каждую BSS, BSS видна по полосе снизу
  let d = '', cur = null, prev = null, segFrom = null;
  const lanes = [];
  const flush = (tEnd) => {
    if (d && cur) g += `<path d="${d}" fill="none" stroke="url(#sgC)" stroke-width="2.4" stroke-linejoin="round"><title>${esc(cur)}</title></path>`;
    if (cur && segFrom !== null) lanes.push([cur, segFrom, tEnd]);
    d = ''; segFrom = null;
  };
  for (const s of samples) {
    if (s[1] === null) { flush(prev); cur = null; prev = null; continue; }
    if (s[2] !== cur || (prev !== null && s[0] - prev > 5)) { flush(prev); cur = s[2]; d = 'M'; segFrom = s[0]; } else d += ' L';
    d += x(s[0]).toFixed(1) + ',' + y(s[1]).toFixed(1);
    prev = s[0];
  }
  flush(prev);
  for (const [b, a, z] of lanes) {
    g += `<rect x="${x(a).toFixed(1)}" y="${laneY}" width="${Math.max(2, x(z) - x(a)).toFixed(1)}" height="5" rx="1" style="fill:${col(b)}">` +
      `<title>${esc(b)} ${esc(bssLabel(b))}: ${fmtClock(a)}–${fmtClock(z)}</title></rect>`;
  }
  // события: роуминг - пунктир, проблемы - метки сверху
  let lastLbl = -1e9;
  for (const e of (C.events || []).filter((ev) => ev.t >= t0)) {
    const xx = x(e.t).toFixed(1);
    if (e.kind === 'roam') {
      g += `<line class="roam" x1="${xx}" x2="${xx}" y1="${TP}" y2="${H - B}"><title>${fmtClock(e.t)} ${T('роуминг')} ${esc(e.bssid_from)} → ${esc(e.bssid_to)}</title></line>`;
      if (xx - lastLbl > 70) { g += `<text x="${+xx + 3}" y="${TP + 10}">${T('роуминг')}</text>`; lastLbl = +xx; }
    } else if (e.severity !== 'info') {
      g += `<g class="evm ${e.severity}"><circle cx="${xx}" cy="${TP + 4}" r="4.5"/><title>${fmtClock(e.t)} ${esc(KIND_RU[e.kind] || e.kind)}: ${esc(e.text)}${e.reason ? '. ' + esc(e.reason) : ''}</title></g>`;
    }
  }
  for (let k = 0; k <= 4; k++) {
    const t = t0 + win * k / 4;
    g += `<text x="${x(t)}" y="${H - 6}" text-anchor="${k === 0 ? 'start' : k === 4 ? 'end' : 'middle'}">${k === 4 ? T('сейчас') : fmtClock(t)}</text>`;
  }
  g += '</svg>';
  const legend = `<div class="legend"><span class="mut">${T('полоса снизу - BSS:')}</span>` + order.map((b) => `<span data-bssid="${esc(b)}"><span class="lane" style="background:${col(b)}"></span>` +
    `<span class="mono">${esc(b)}</span>&nbsp;${esc(bssLabel(b))}</span>`).join('') +
    `<span><span class="swatch down"></span>${T('без связи')}</span><span><span class="swatch roam"></span>${T('роуминг')}</span>` + sigScaleLegend() + '</div>';
  return g + legend;
}

// MCS подключения Windows не отдаёт; подбираем MCS/потоки/ширину/GI, которые дают ровно такую скорость
function mcsGuess(dir, list) {
  if (!list) return `<span class="mut">${dir}: ${T('нет данных')}</span>`;
  if (!list.length) return `<span class="mut">${dir}: ${T('скорость не совпала ни с одним MCS')}</span>`;
  const c = list[0];
  const main = c.phy === 'legacy' ? `legacy ${c.rate} ${T('Мбит/с')}` : `${c.phy} MCS ${c.mcs} <span class="mut">(${esc(c.mod)})</span>, ${c.nss}×, ${c.width} ${T('МГц')}, GI ${c.gi}`;
  const alt = list.length > 1 ? `<span class="mut" title="${esc(list.slice(1).map((x) => x.text).join('\n'))}">${T(' или ещё {n} вар.', {n: list.length - 1})}</span>` : '';
  return `<span class="mut">${dir}:</span> ${main}${alt}`;
}

function renderConn() {
  const C = S.data.conn || {};
  const cur = C.current;
  const st = C.stats || {};
  const win = P.connWin || 900;
  const up = cur && cur.state === 'connected' && cur.bssid;
  const kv = (k, v, cls) => `<div${cls ? ` class="${cls}"` : ''}><span class="mut">${esc(k)}</span><b>${v}</b></div>`;
  let card;
  if (!cur) card = `<p class="mut">${T('Журнал ещё не получил ни одного замера.')} ${esc(C.status || '')}</p>`;
  else {
    card = '<div class="ccard">' +
      kv(T('Состояние'), `<span class="cst ${up ? 'good' : 'bad'}">●</span> ${esc(STATE_RU[cur.state] || cur.state)}`) +
      (up ? kv(T('Сеть'), esc(cur.ssid) + (cur.profile && cur.profile !== cur.ssid ? ` <span class="mut">(${T('профиль {p}', {p: esc(cur.profile)})})</span>` : '')) +
        kv('BSSID', `<span class="mono">${esc(cur.bssid)}</span>${cur.vendor ? ' <span class="mut">' + esc(cur.vendor) + '</span>' : ''}`) +
        kv(T('Канал'), cur.channel != null ? `${cur.channel}${bssLabel(cur.bssid) ? ' <span class="mut">(' + esc(bssLabel(cur.bssid)) + ')</span>' : ''}` : '—') +
        kv(T('Сигнал'), `${sigSpan(cur.rssi, ' ' + T('дБм'))}, ${T('качество {q}%', {q: cur.quality})}`) +
        kv(T('Скорость'), T('приём {rx} / передача {tx} Мбит/с', {rx: cur.rx_mbps, tx: cur.tx_mbps})) +
        kv(T('MCS по скорости (оценка)'), mcsGuess(T('приём'), cur.rx_mcs) + '<br>' + mcsGuess(T('передача'), cur.tx_mcs), 'wide') +
        kv(T('Защита'), `${esc(cur.auth)}, ${esc(cur.cipher)}${cur.onex ? ', 802.1X' : ''}`) : '') +
      '</div>';
  }
  const stat = (label, n, cls) => `<span class="it"><span class="mut">${label}</span><b class="${n ? cls : ''}">${n}</b></span>`;
  const stats = '<div class="cstats">' + stat(T('роумингов'), st.roams || 0, '') +
    stat(T('обрывов'), st.disconnects || 0, 'bad') + (st.down_s ? `<span class="it mut">${T('без связи')} ${fmtDur(st.down_s)}</span>` : '') +
    stat(T('пинг-понгов'), st.pingpong || 0, 'mid') + stat(T('залипаний'), st.sticky || 0, 'mid') +
    stat(T('неудачных подключений'), st.attempt_fail || 0, 'bad') +
    (st.since ? `<span class="it mut">${T('журнал с {t}', {t: fmtClock(st.since)})}</span>` : '') + '</div>';
  const tools = `<div class="toolbar"><span class="seg">${[[60, '1 ' + T('мин')], [300, '5 ' + T('мин')], [900, '15 ' + T('мин')], [1800, '30 ' + T('мин')]].map(([v, l]) =>
    `<button type="button" data-cwin="${v}" class="${win === v ? 'on' : ''}">${l}</button>`).join('')}</span>` +
    `<span class="seg">${[['all', T('все события')], ['bad', T('только проблемы')]].map(([v, l]) =>
      `<button type="button" data-cfilter="${v}" class="${(S.cfilter || 'all') === v ? 'on' : ''}">${l}</button>`).join('')}</span>` +
    `<span class="grow"></span><span class="mut small">${esc(C.status || '')}</span>` +
    `<button type="button" class="small" data-journal="csv">${T('Скачать журнал (CSV)')}</button>` +
    `<button type="button" class="small" data-journal="clear">${T('Очистить')}</button></div>`;
  let evs = (C.events || []).slice().reverse();
  if (S.cfilter === 'bad') evs = evs.filter((e) => e.severity !== 'info');
  const rows = evs.slice(0, 200).map((e) => {
    const rs = [e.rssi_from, e.rssi_to].filter((v) => v != null).map((v) => sigSpan(v)).join(' → ');
    const mv = e.bssid_from || e.bssid_to ? `<span class="mono">${esc(e.bssid_from)}${e.bssid_from && e.bssid_to ? ' → ' : ''}${esc(e.bssid_to)}</span>` : '';
    return `<tr class="ev ${e.severity}"><td class="num">${fmtClock(e.t)}</td><td><span class="evk ${e.severity}">${esc(KIND_RU[e.kind] || e.kind)}</span></td>` +
      `<td>${esc(e.text)}${e.reason ? `<div class="mut">${T('Причина:')} ${esc(e.reason)}${e.reason_code != null ? ' (0x' + e.reason_code.toString(16).toUpperCase() + ')' : ''}</div>` : ''}</td>` +
      `<td>${mv}</td><td class="num">${rs ? rs + ' ' + T('дБм') : ''}</td><td class="num">${e.duration_s != null ? fmtDur(e.duration_s) : ''}</td></tr>`;
  }).join('');
  const table = rows ? `<table class="mini evt"><thead><tr><th>${T('Время')}</th><th>${T('Событие')}</th><th>${T('Что произошло')}</th><th>BSSID</th><th>RSSI</th><th>${T('Длит.')}</th></tr></thead><tbody>${rows}</tbody></table>`
    : `<p class="mut">${T('Событий пока нет.')}</p>`;
  const dwell = (st.dwell || []).slice(0, 8);
  const maxd = Math.max(1, ...dwell.map((d) => d.s));
  const dw = dwell.length ? `<div class="sub">${T('Время на каждой BSS')}</div>` + dwell.map((d) =>
    `<div class="hb" data-bssid="${esc(d.bssid)}"><span class="hlab mono">${esc(d.bssid)} <span class="mut">${esc(bssLabel(d.bssid))}</span></span>` +
    `<span class="htrack"><i style="width:${(d.s / maxd * 100).toFixed(1)}%"></i></span><span class="hval">${fmtDur(d.s)}</span></div>`).join('') : '';
  const raw = (C.raw || []).length ? `<details class="raw"><summary class="mut">${T('Сырые уведомления Windows ({n}) — для отладки', {n: C.raw.length})}</summary>` +
    `<div class="mono small">${C.raw.slice().reverse().map((r) => `${fmtClock(r.t)} src=${r.source} code=${r.code} ${esc(r.name)}`).join('<br>')}</div></details>` : '';
  return card + stats + tools + connChart(C, win) + `<div class="cgrid"><div>${table}</div><div>${dw}${raw}</div></div>`;
}


// ---------- сессии подключения: машина состояний клиента ----------
const SES_KIND = {connect: T('подключение'), roam: T('роуминг')};
const SES_RES = {ok: T('успешно'), fail: T('ошибка'), aborted: T('прервано'), in_progress: T('идёт')};
const SES_STAGE = {start: T('начало подключения'), associating: T('ассоциация'), associated: T('ассоциирован'),
  authenticating: T('аутентификация (802.1X / 4-way)'), connected: T('подключён'), complete: T('подключение завершено'),
  roam_start: T('начало роуминга'), roam_end: T('роуминг завершён'), disassociating: T('разрыв ассоциации'),
  disconnected: T('отключён'), fail: T('не удалось подключиться'), ip: 'IPv4', dhcp: T('аренда DHCP (DORA завершён)'),
  onex: '802.1X', onex_restart: T('802.1X перезапущен')};
// пороги цвета, мс: [хорошо до, терпимо до]
const SES_LIMITS = {roam: [100, 300], connect: [2000, 5000], auth_roam: [50, 200], auth_connect: [1000, 3000], ip: [1000, 3000], assoc: [50, 150]};
function msCell(ms, lim) {
  if (ms == null) return '<td class="num mut">—</td>';
  const c = ms <= lim[0] ? 'good' : ms <= lim[1] ? 'mid' : 'bad';
  return `<td class="num"><b class="${c}">${fmtMs(ms)}</b></td>`;
}
function fmtMs(ms) { return ms == null ? '—' : ms >= 10000 ? (ms / 1000).toFixed(1) + ' ' + T('с') : ms + ' ' + T('мс'); }

function sesTimeline(s) {
  const t0 = s.t_start, t1 = Math.max(s.t_end || 0, s.t_ip || 0, s.t_connected || 0, ...s.stages.map((x) => x.t)) || t0;
  const span = Math.max(t1 - t0, 0.05);
  const W = 900, H = 44, L = 8, R = 8;
  const x = (t) => L + (t - t0) / span * (W - L - R);
  const seg = (a, b, cls, label) => (a == null || b == null) ? '' :
    `<rect class="tl ${cls}" x="${x(a).toFixed(1)}" y="16" width="${Math.max(2, x(b) - x(a)).toFixed(1)}" height="16" rx="3"><title>${label}: ${fmtMs(Math.round((b - a) * 1000))}</title></rect>`;
  let g = `<svg class="chart tlsvg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${T('стадии сессии')}">`;
  g += `<line class="grid" x1="${L}" x2="${W - R}" y1="24" y2="24"/>`;
  g += seg(s.t_assoc_start, s.t_assoc_done, 'assoc', T('ассоциация'));
  g += seg(s.t_auth_start, s.t_connected, 'auth', T('аутентификация'));
  if (s.t_connected == null && s.t_auth_start != null && s.t_end != null) g += seg(s.t_auth_start, s.t_end, 'authfail', T('аутентификация не завершилась'));
  g += seg(s.t_connected, s.t_ip, 'ip', T('до IPv4'));
  for (const st of s.stages) {
    const xx = x(st.t).toFixed(1);
    g += `<line class="tlm${['fail', 'disconnected'].includes(st.stage) ? ' bad' : ''}" x1="${xx}" x2="${xx}" y1="10" y2="38"><title>${esc(SES_STAGE[st.stage] || st.stage)} +${Math.round((st.t - t0) * 1000)} ${T('мс')}${st.detail ? ': ' + esc(st.detail) : ''}</title></line>`;
  }
  g += '</svg>';
  return g + `<div class="tlscale"><span>0</span><span>${fmtMs(Math.round(span * 1000))}</span></div>` + `<div class="legend"><span><span class="swatch tl assoc"></span>${T('ассоциация')}</span><span><span class="swatch tl auth"></span>${T('аутентификация (802.1X, 4-way handshake)')}</span><span><span class="swatch tl ip"></span>${T('до получения IPv4')}</span></div>`;
}

function sesDetails(s) {
  const kv = (k, v) => v ? `<dt>${esc(k)}</dt><dd>${v}</dd>` : '';
  const stages = s.stages.map((st) => `<tr><td class="num">+${Math.round((st.t - s.t_start) * 1000)} ${T('мс')}</td><td>${esc(SES_STAGE[st.stage] || st.stage)}</td><td>${esc(st.detail)}</td></tr>`).join('');
  return '<div class="sesd">' + sesTimeline(s) + `<div class="cgrid"><div><table class="mini evt"><thead><tr><th>${T('Время')}</th><th>${T('Стадия')}</th><th>${T('Подробности')}</th></tr></thead><tbody>` + stages + '</tbody></table></div>' +
    '<div><dl class="kv small">' +
    kv(T('Итог'), esc(SES_RES[s.result] || s.result) + (s.reason ? ': ' + esc(s.reason) : '')) +
    kv(T('Код причины'), s.reason_code ? '0x' + s.reason_code.toString(16).toUpperCase() : '') +
    kv('802.1X', esc(s.onex_status_ru) + (s.eap_name ? ', ' + esc(s.eap_name) : '') + (s.onex_identity_ru ? ', ' + T('учётка:') + ' ' + esc(s.onex_identity_ru) : '') + (s.onex_restarts ? ', ' + T('перезапусков: {n}', {n: s.onex_restarts}) : '')) +
    kv(T('Причина 802.1X'), s.onex_reason ? esc(s.onex_reason) + (s.onex_reason_code ? ` (0x${s.onex_reason_code.toString(16).toUpperCase()})` : '') : '') +
    kv(T('Ошибка EAP'), s.onex_error_code ? `0x${s.onex_error_code.toString(16).toUpperCase().padStart(8, '0')} ${esc(s.onex_error)}` : '') +
    kv('IPv4', s.ip ? esc(s.ip) + (s.dhcp_server ? ', ' + T('DHCP-сервер {s}', {s: esc(s.dhcp_server)}) : '') : '') +
    kv('IP / DHCP', esc(s.ip_note)) +
    kv(T('Аренда получена'), s.lease_obtained ? new Date(s.lease_obtained * 1000).toLocaleTimeString(LOC) : '') +
    '</dl></div></div>' + sesWinEvents(s) + '</div>';
}

function renderSessions() {
  const D = S.data.sessions || {sessions: [], summary: {}};
  const sm = D.summary || {};
  const st = (label, v, cls) => `<span class="it"><span class="mut">${label}</span><b class="${cls || ''}">${v}</b></span>`;
  const stats = '<div class="cstats">' +
    st(T('подключений'), `${sm.connects_ok || 0}<span class="mut"> ${T('из')} ${sm.connects || 0}</span>`) +
    st(T('неудачных'), sm.connects_fail || 0, sm.connects_fail ? 'bad' : '') +
    st(T('роумингов'), sm.roams || 0) +
    st(T('подключение, медиана'), fmtMs(sm.connect_ms_med)) + st(T('роуминг, медиана'), fmtMs(sm.roam_ms_med)) +
    st(T('аутентификация, медиана'), fmtMs(sm.auth_ms_med)) + st(T('до IPv4, медиана'), fmtMs(sm.ip_ms_med)) +
    st(T('802.1X успешно / отказ'), `${sm.onex_ok || 0} / <span class="${sm.onex_fail ? 'bad' : ''}">${sm.onex_fail || 0}</span>`) + '</div>';
  const f = S.sesFilter || 'all';
  const tools = `<div class="toolbar"><span class="seg">${[['all', T('все')], ['connect', T('подключения')], ['roam', T('роуминги')], ['bad', T('ошибки')]].map(([v, l]) =>
    `<button type="button" data-sesf="${v}" class="${f === v ? 'on' : ''}">${l}</button>`).join('')}</span><span class="grow"></span>` +
    `<button type="button" class="small" data-sesx="csv">${T('Скачать сессии (CSV)')}</button></div>`;
  let list = D.sessions.slice().reverse();
  if (f === 'connect' || f === 'roam') list = list.filter((s) => s.kind === f);
  if (f === 'bad') list = list.filter((s) => s.result === 'fail' || s.result === 'aborted');
  const rows = list.slice(0, 300).map((s) => {
    const lim = SES_LIMITS[s.kind] || SES_LIMITS.connect;
    const reconnect = s.kind === 'connect' && s.bssid_from && s.bssid_from.toLowerCase() === s.bssid.toLowerCase();
    const label = reconnect ? (LANG === 'en' ? 'reconnection' : 'переподключение') : SES_KIND[s.kind] || s.kind;
    const from = s.kind === 'roam' && s.bssid_from ? `<span class="mono">${esc(s.bssid_from.slice(-8))}</span> → ` : '';
    const onex = s.onex_status_ru ? `<span class="${s.onex_status === 3 ? 'good' : s.onex_status === 4 || s.onex_status === 2 ? 'bad' : ''}">${esc(s.onex_status_ru.split(' (')[0])}</span>${s.eap_name ? ' <span class="mut">' + esc(s.eap_name) + '</span>' : ''}` : '<span class="mut">—</span>';
    const res = `<span class="evk ${s.result === 'ok' ? '' : s.result === 'in_progress' ? 'warning' : 'critical'}">${esc(SES_RES[s.result] || s.result)}</span>`;
    return `<tr class="sesr${S.sesSel === s.id ? ' sel' : ''}" data-ses="${s.id}" tabindex="0"><td class="num">${fmtClock(s.t_start)}</td><td>${esc(label)}</td><td>${res}</td>` +
      `<td>${from}<span class="mono">${esc((s.bssid || '').slice(-8))}</span> <span class="mut">${esc(bssLabel(s.bssid))}</span></td>` +
      msCell(s.assoc_ms, SES_LIMITS.assoc) + msCell(s.auth_ms, s.kind === 'roam' ? SES_LIMITS.auth_roam : SES_LIMITS.auth_connect) +
      msCell(s.total_ms, lim) + msCell(s.ip_ms, SES_LIMITS.ip) + `<td>${onex}</td><td class="wrapcell">${esc(s.reason || s.ip_note || '')}</td></tr>`;
  }).join('');
  const table = rows ? `<table class="mini evt ses"><thead><tr><th>${T('Время')}</th><th>${T('Тип')}</th><th>${T('Итог')}</th><th>${T('Точка')}</th><th>${T('Ассоц.')}</th><th>${T('Аутент.')}</th><th>${T('Всего')}</th><th>${T('До IPv4')}</th><th>802.1X</th><th>${T('Причина / IP')}</th></tr></thead><tbody>` + rows + '</tbody></table>'
    : `<p class="mut">${T('Сессий пока нет: они появятся при следующем подключении или роуминге ноутбука.')}</p>`;
  const sel = D.sessions.find((s) => s.id === S.sesSel);
  const note = `<p class="mut small">${T('Стадии - по уведомлениям Windows (ACM, MSM, 802.1X). «Аутентификация» включает обмен EAP и 4-way handshake: отдельно 4-way Windows не сообщает. «До IPv4» - от подключения до новой аренды DHCP (DORA) или появления адреса; если адрес остался с прошлого подключения, ожидания нет. Время роуминга считается от начала ассоциации с новой точкой.')}</p>`;
  return stats + tools + table + (sel ? sesDetails(sel) : '') + note;
}

// ---------- журнал Windows: WLAN-AutoConfig/Operational ----------
// Загружается сам при запуске (за сутки) и обновляется раз в минуту, пока программа открыта.
// значения групп - как их называет программа (winlog.py), подпись - на языке интерфейса
const WL_GROUPS = [['all', T('все')], ['подключение', T('подключение')], ['ассоциация', T('ассоциация')], ['безопасность / 4-way', T('безопасность / 4-way')], ['802.1X', '802.1X'], ['прочее', T('прочее')]];
const WL_PERIODS = [[24, T('24 ч')], [72, T('3 дня')], [168, T('неделя')]];
const wlKey = (e) => e.t + ':' + e.id;
const wlBad = (e) => e.level === 1 || e.level === 2;
const wlCls = (e) => wlBad(e) ? 'critical' : e.level === 3 ? 'warning' : '';
function wlReason(e) {
  const d = e.data || {};
  return e.reason || d.FailureReason || d.ReasonCode || '';
}
function wlFiltered() {
  const W = S.winlog;
  let ev = W && W.events ? W.events : [];
  if (S.wlGroup && S.wlGroup !== 'all') ev = ev.filter((e) => e.group === S.wlGroup);
  if (S.wlLevel === 'bad') ev = ev.filter((e) => e.level && e.level <= 3);
  return ev;
}

function renderWinlog() {
  const W = S.winlog;
  const hours = S.wlHours || 24;
  const seg = (items, cur, attr) => `<span class="seg">${items.map(([v, l]) => `<button type="button" ${attr}="${v}" class="${String(cur) === String(v) ? 'on' : ''}">${esc(l)}</button>`).join('')}</span>`;
  const tools = '<div class="toolbar">' + seg(WL_PERIODS, hours, 'data-wlh') +
    `<span class="lbl">${T('стадия')}</span>` + seg(WL_GROUPS, S.wlGroup || 'all', 'data-wlg') +
    seg([['all', T('все уровни')], ['bad', T('ошибки и предупреждения')]], S.wlLevel || 'all', 'data-wlf') +
    `<span class="grow"></span><button type="button" class="small" data-wlx="reload">${T('Обновить')}</button>` +
    `<button type="button" class="small" data-wlx="csv">${T('Скачать (CSV)')}</button></div>`;
  const upd = W && W.at ? `<span class="mut small">${T('обновлено {t}, дальше - раз в минуту', {t: new Date(W.at).toLocaleTimeString(LOC)})}</span>` : '';
  if (!W || (W.loading && !W.events)) return tools + `<p class="mut">${T('Читаю журнал Windows…')}</p>`;
  if (W.error && !(W.events || []).length) return tools + `<p class="bad">${esc(W.error)}</p>`;
  const all = W.events || [];
  const cnt = (id) => all.filter((e) => e.id === id).length;
  const st = (label, v, cls) => `<span class="it"><span class="mut">${label}</span><b class="${cls || ''}">${v}</b></span>`;
  const stats = '<div class="cstats">' + st(T('событий'), all.length) + st(T('подключений (8001)'), cnt(8001)) +
    st(T('не удалось подключиться (8002)'), cnt(8002), cnt(8002) ? 'bad' : '') + st(T('отключений (8003)'), cnt(8003), cnt(8003) ? 'mid' : '') +
    st(T('ошибок 802.1X (12013)'), cnt(12013), cnt(12013) ? 'bad' : '') + st(T('ошибок и предупреждений'), all.filter((e) => e.level && e.level <= 3).length) + upd + '</div>';
  // частые причины обрывов и отказов
  const reasons = new Map();
  for (const e of all) {
    if (![8002, 8003, 12013, 11006].includes(e.id)) continue;
    const r = wlReason(e) || (e.message || '').split('\n').find((x) => /причин|reason/i.test(x)) || '';
    if (!r) continue;
    const k = `${e.id}: ${r.trim()}`.slice(0, 160);
    reasons.set(k, (reasons.get(k) || 0) + 1);
  }
  const top = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const topHtml = top.length ? `<div class="sub">${T('Частые причины')}</div><div class="wltop">` + top.map(([k, n]) => `<span class="it"><b>${n}×</b> ${esc(k)}</span>`).join('') + '</div>' : '';
  const ev = wlFiltered();
  if (!ev.length) return tools + stats + topHtml + `<p class="mut">${S.wlGroup && S.wlGroup !== 'all' || S.wlLevel === 'bad' ? T('За {p} событий под фильтр нет.', {p: esc(WL_PERIODS.find((p) => p[0] === hours)[1])}) : T('За {p} событий нет.', {p: esc(WL_PERIODS.find((p) => p[0] === hours)[1])})}</p>`;
  const rows = ev.slice(0, 1000).map((e) => {
    const k = wlKey(e), open = S.wlOpen && S.wlOpen.has(k);
    const d = e.data || {};
    const det = open ? `<tr class="wld"><td colspan="6"><dl class="kv small">${Object.entries(d).map(([a, b]) => `<dt>${esc(a)}</dt><dd>${esc(b)}</dd>`).join('') || `<dt>EventData</dt><dd>${T('нет полей')}</dd>`}</dl></td></tr>` : '';
    return `<tr class="ev wlr ${wlCls(e) || 'info'}" data-wl="${esc(k)}" tabindex="0"><td class="num">${e.t ? new Date(e.t * 1000).toLocaleString(LOC) : ''}</td><td class="num">${e.id}</td><td>${esc(T(e.group))}</td>` +
      `<td><span class="${wlCls(e) ? 'evk ' + wlCls(e) : 'mut'}">${esc(T(e.level_ru))}</span></td><td>${esc(e.ssid || d.SSID || '')}</td><td class="wrapcell">${esc(e.message || JSON.stringify(d))}</td></tr>` + det;
  }).join('');
  return tools + stats + topHtml + `<table class="mini evt"><thead><tr><th>${T('Время')}</th><th>ID</th><th>${T('Стадия')}</th><th>${T('Уровень')}</th><th>SSID</th><th>${T('Сообщение Windows (нажми - поля события)')}</th></tr></thead><tbody>` + rows + '</tbody></table>' +
    (ev.length > 1000 ? `<p class="mut small">${T('Показаны первые 1000 из {n}; полный список - в CSV.', {n: ev.length})}</p>` : '') +
    `<p class="mut small">${T('Журнал Microsoft-Windows-WLAN-AutoConfig/Operational: текст событий берётся из Windows на языке системы. Прав администратора не нужно.')}</p>`;
}

async function loadWinlog(hours, silent) {
  hours = hours || S.wlHours || 24;
  S.wlHours = hours;
  const prev = S.winlog;
  S.winlog = Object.assign({}, silent && prev ? prev : {}, {loading: true});
  if (!silent && S.tab === 'winlog') renderPanel();
  let r;
  try { r = await api('/api/winlog?hours=' + hours); } catch (e) { r = {ok: false, status: e.message}; }
  S.winlog = r.ok ? Object.assign(r.data, {at: Date.now()}) : Object.assign({}, prev || {}, {error: T('журнал не прочитан: {s}', {s: r.status}), at: Date.now()});
  S.winlog.loading = false;
  const bad = (S.winlog.events || []).filter((e) => wlBad(e) && e.t > Date.now() / 1000 - 86400).length;
  $('cntWl').textContent = bad || '';
  $('cntWl').title = bad ? T('ошибок за сутки: {n}', {n: bad}) : '';
  if (S.tab === 'lab' || S.tab === 'winlog' || (S.tab === 'sessions' && S.sesSel != null)) renderPanel();
}

function winlogCsv() {
  const ev = wlFiltered();
  const q = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const lines = [['time', 'event_id', 'level', 'stage', 'ssid', 'bssid', 'reason', 'message', 'data'].join(';')];
  for (const e of ev) {
    const d = e.data || {};
    lines.push([e.t ? new Date(e.t * 1000).toISOString() : '', e.id, e.level_ru, e.group, e.ssid || d.SSID || '', e.bssid || '',
      wlReason(e), (e.message || '').replace(/\r?\n/g, ' '), JSON.stringify(d)].map(q).join(';'));
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(['﻿' + lines.join('\r\n')], {type: 'text/csv;charset=utf-8'}));
  a.download = `wifi-winlog-${S.wlHours || 24}h.csv`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// события Windows рядом с сессией: от 3 с до начала до 10 с после конца
function sesWinEvents(s) {
  const ev = S.winlog && S.winlog.events;
  if (!ev || !ev.length) return '';
  const t0 = s.t_start - 3, t1 = Math.max(s.t_end || 0, s.t_ip || 0, s.t_connected || 0, s.t_start) + 10;
  const near = ev.filter((e) => e.t >= t0 && e.t <= t1).sort((a, b) => a.t - b.t);
  if (!near.length) return `<p class="mut small">${T('В журнале Windows рядом с этой сессией событий нет.')}</p>`;
  return `<div class="sub">${T('События журнала Windows рядом с сессией')}</div><table class="mini evt"><thead><tr><th>${T('Время')}</th><th>ID</th><th>${T('Стадия')}</th><th>${T('Сообщение Windows')}</th></tr></thead><tbody>` +
    near.map((e) => `<tr class="ev ${wlCls(e) || 'info'}"><td class="num">${(e.t - s.t_start >= 0 ? '+' : '') + Math.round((e.t - s.t_start) * 1000)} ${T('мс')}</td><td class="num">${e.id}</td><td>${esc(T(e.group))}</td><td class="wrapcell">${esc(e.message)}</td></tr>`).join('') +
    '</tbody></table>';
}

// ---------- обход: план этажа и карта покрытия ----------
const SV_BINS = [[-60, 130, T('от −60: отлично')], [-67, 95, T('−60…−67: голос и видео')], [-72, 55, T('−67…−72: данные')],
  [-80, 25, T('−72…−80: слабо')], [-200, 0, T('ниже −80: нет покрытия')]];
const CNT_BINS = [[3, 130, T('3 и больше')], [2, 95, T('2: роуминг возможен')], [1, 35, T('1: нет запасной AP')], [0, 0, T('0: не слышно')]];

function svColor(v, alpha) {
  const bins = S.svLayer && S.svLayer.startsWith('cnt:') ? CNT_BINS : SV_BINS;
  const hue = (bins.find(([lo]) => v >= lo) || bins[bins.length - 1])[1];
  return `hsla(${hue}, 72%, ${DARK ? 52 : 44}%, ${alpha})`;
}

function svRgb(v) {
  // тот же цвет, что svColor, но числами для ImageData
  const bins = S.svLayer && S.svLayer.startsWith('cnt:') ? CNT_BINS : SV_BINS;
  const hh = (bins.find(([lo]) => v >= lo) || bins[bins.length - 1])[1] / 360, ss = 0.72, ll = (DARK ? 52 : 44) / 100;
  const q = ll < 0.5 ? ll * (1 + ss) : ll + ss - ll * ss, pp = 2 * ll - q;
  const f = (t) => { t = (t + 1) % 1; return t < 1 / 6 ? pp + (q - pp) * 6 * t : t < 0.5 ? q : t < 2 / 3 ? pp + (q - pp) * (2 / 3 - t) * 6 : pp; };
  return [Math.round(f(hh + 1 / 3) * 255), Math.round(f(hh) * 255), Math.round(f(hh - 1 / 3) * 255)];
}

function svLayers() {
  const pts = (S.survey && S.survey.points) || [];
  const cnt = new Map();
  for (const p of pts) for (const v of Object.values(p.results || {})) cnt.set(v[0], (cnt.get(v[0]) || 0) + 1);
  const fs = S.data ? S.data.focus : [];
  const ssids = [...new Set(fs.concat([...cnt.entries()].sort((a, b) => b[1] - a[1]).map((e) => e[0])))].filter((s) => s && s !== '<hidden>').slice(0, 30);
  const out = ssids.map((s) => ['ssid:' + s, T('Сигнал сети {s}', {s})]);
  out.push(['conn', T('Сигнал подключения ноутбука')]);
  for (const s of ssids.slice(0, 5)) out.push(['cnt:' + s, T('Сколько BSS сети {s} слышно от −75', {s})]);
  return out;
}

function svValue(p, layer) {
  if (p.status !== 'done') return null;
  const res = Object.values(p.results || {});
  if (layer === 'conn') return p.conn && p.conn.rssi != null ? p.conn.rssi : null;
  if (layer.startsWith('ssid:')) {
    const n = layer.slice(5);
    const v = res.filter((r) => r[0] === n).map((r) => r[3]);
    return v.length ? Math.max(...v) : -100;          // сеть не слышна в точке - это «нет покрытия», а не пропуск
  }
  if (layer.startsWith('cnt:')) { const n = layer.slice(4); return res.filter((r) => r[0] === n && r[3] >= -75).length; }
  return null;
}

function svFmt(v) {
  if (v == null) return '—';
  return S.svLayer && S.svLayer.startsWith('cnt:') ? String(v) : v <= -100 ? T('нет сигнала') : v + '';
}
// то же с единицей: «-63 дБм», но «нет сигнала» без «дБм»
const svFmtU = (v) => (v != null && v > -100 && !(S.svLayer || '').startsWith('cnt:') ? svFmt(v) + ' ' + T('дБм') : svFmt(v));

function renderSurveyShell() {
  const sv = S.data.survey || {};
  if (!sv.has_plan) {
    return `<div class="svempty"><p><b>${T('Обход с картой покрытия.')}</b> ${T('Загрузи план этажа, встань в точку и нажми на её место на плане: программа сделает скан и запомнит, что слышно в этой точке. По точкам строится карта покрытия выбранной сети.')}</p>` +
      `<div class="toolbar"><button type="button" class="primary" data-sv="plan">${T('Загрузить план этажа (PNG или JPG)')}</button>` +
      `<button type="button" data-sv="open">${T('Открыть проект обхода')}</button></div>` +
      `<p class="mut">${T('Совет: точки ставь через 5–10 м и обязательно у границ помещений. Ноутбук держи так, как его держат пользователи.')}</p></div>`;
  }
  const layers = svLayers();
  if (!S.svLayer || !layers.some(([k]) => k === S.svLayer)) S.svLayer = layers[0] ? layers[0][0] : 'conn';
  const bins = S.svLayer.startsWith('cnt:') ? CNT_BINS : SV_BINS;
  return `<div class="toolbar"><span class="seg"><button type="button" data-svmode="measure" class="${S.svMode !== 'view' ? 'on' : ''}">${T('Замер')}</button>` +
    `<button type="button" data-svmode="view" class="${S.svMode === 'view' ? 'on' : ''}">${T('Просмотр')}</button></span>` +
    `<select id="svLayer" aria-label="${T('Что показывать на карте')}">${layers.map(([k, l]) => `<option value="${esc(k)}"${k === S.svLayer ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>` +
    `<label class="chk">${T('прозрачность')} <input type="range" id="svOpacity" min="0.15" max="0.85" step="0.05" value="${P.svOpacity || 0.5}"></label>` +
    `<label class="chk"><input type="checkbox" id="svVals"${S.svVals === false ? '' : ' checked'}> ${T('значения')}</label>` +
    `<span class="grow"></span><span class="mut" id="svInfo"></span>` +
    `<button type="button" class="small" data-sv="save">${T('Сохранить проект')}</button><button type="button" class="small" data-sv="open">${T('Открыть')}</button>` +
    `<button type="button" class="small" data-sv="png">${T('Карта в PNG')}</button><button type="button" class="small" data-sv="plan">${T('Новый план')}</button>` +
    `<button type="button" class="small" data-sv="clear">${T('Удалить все точки')}</button>` +
    `<button type="button" class="small" data-sv="max">${$('app').classList.contains('max') ? T('Обычный вид') : T('Во весь экран')}</button></div>` +
    `<div class="svleg">${bins.map(([lo, h, l]) => `<span><i style="background:hsla(${h},72%,${DARK ? 52 : 44}%,.85)"></i>${esc(l)}</span>`).join('')}` +
    `<span class="mut">${S.svMode === 'view' ? T('Нажми на точку, чтобы увидеть подробности.') : T('Встань в точку и нажми на её место на плане: скан займёт около 5 секунд.')}</span></div>` +
    `<div class="svmain"><div class="svwrap" id="svWrap"><img id="svImg" alt="${T('План этажа')}" draggable="false">` +
    `<canvas id="svHeat"></canvas><svg id="svPts"></svg></div><div class="svside" id="svSide"></div></div>`;
}

function svPlanUrl() {
  const sv = S.data.survey;
  if (S.svPlanRev === sv.plan_rev && S.svPlanUrl) return Promise.resolve(S.svPlanUrl);
  return api('/api/survey/plan', undefined, true).then(async (r) => {
    if (!r.ok) throw new Error(T('план не загрузился'));
    const image = await r.blob();
    if (sv.plan_rev !== S.data.survey?.plan_rev) return null;
    if (S.svPlanRev === sv.plan_rev && S.svPlanUrl) return S.svPlanUrl;
    if (S.svPlanUrl) URL.revokeObjectURL(S.svPlanUrl);
    S.svPlanUrl = URL.createObjectURL(image);
    S.svPlanRev = sv.plan_rev;
    return S.svPlanUrl;
  });
}

async function svFetchPoints() {
  const sv = S.data.survey || {};
  if (S.survey && S.survey.rev === sv.rev) return false;
  const r = await api('/api/survey/points');
  if (r.ok && r.data.rev === S.data.survey?.rev) { S.survey = r.data; return true; }
  return false;
}

function svFit() {
  // план целиком в панели: иначе часть плана уходит за край окна и по ней нельзя кликнуть
  const img = $('svImg'), wrap = $('svWrap'), pb = $('panelBody');
  if (!img || !wrap) return;
  const top = wrap.getBoundingClientRect().top - pb.getBoundingClientRect().top + pb.scrollTop;
  img.style.maxHeight = Math.max(200, pb.clientHeight - top - 14) + 'px';
}

function svDraw() {
  const img = $('svImg'), cv = $('svHeat'), svg = $('svPts');
  if (!img || !img.naturalWidth) return;
  svFit();
  const w = img.clientWidth, h = img.clientHeight, dpr = window.devicePixelRatio || 1;
  cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
  cv.style.width = w + 'px'; cv.style.height = h + 'px';
  svg.setAttribute('viewBox', `0 0 ${w} ${h}`); svg.style.width = w + 'px'; svg.style.height = h + 'px';
  const pts = ((S.survey && S.survey.points) || []).map((p) => ({p, v: svValue(p, S.svLayer), px: p.x * w, py: p.y * h}));
  const valued = pts.filter((q) => q.v != null);
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const alpha = +(P.svOpacity || 0.5);
  if (valued.length) {
    // IDW (вес 1/d²) в радиусе от ближайшей точки: вдали от замеров карта не выдумывает покрытие.
    // Радиус - от типичного расстояния между соседними точками, край мягкий; считаем в низком разрешении
    // и растягиваем со сглаживанием.
    const nn = valued.length > 1 ? valued.map((a) => Math.min(...valued.filter((q) => q !== a).map((q) => Math.hypot(a.px - q.px, a.py - q.py)))).sort((a, b) => a - b) : [];
    const med = nn.length ? nn[Math.floor(nn.length / 2)] : 0.25 * Math.min(w, h);
    const R = clamp(med * 1.3, 30, 0.4 * Math.max(w, h)), soft = 0.3 * R;
    const step = 4, gw = Math.ceil(w / step), gh = Math.ceil(h / step);
    const off = document.createElement('canvas');
    off.width = gw; off.height = gh;
    const octx = off.getContext('2d');
    const im = octx.createImageData(gw, gh);
    for (let gy = 0; gy < gh; gy++) {
      for (let gx = 0; gx < gw; gx++) {
        const cx = (gx + 0.5) * step, cy = (gy + 0.5) * step;
        let num = 0, den = 0, dmin = 1e9, exact = null;
        for (const q of valued) {
          const d2 = (q.px - cx) ** 2 + (q.py - cy) ** 2;
          if (d2 < 1) { exact = q.v; dmin = 0; break; }
          num += q.v / d2; den += 1 / d2;
          if (d2 < dmin) dmin = d2;
        }
        const dist = exact !== null ? 0 : Math.sqrt(dmin);
        if (dist > R) continue;
        const [r, g, b] = svRgb(exact !== null ? exact : num / den);
        const k = (gy * gw + gx) * 4;
        im.data[k] = r; im.data[k + 1] = g; im.data[k + 2] = b;
        im.data[k + 3] = Math.round(255 * alpha * clamp((R - dist) / soft, 0, 1));
      }
    }
    octx.putImageData(im, 0, 0);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(off, 0, 0, w, h);
  }
  const showV = S.svVals !== false;
  svg.innerHTML = pts.map(({p, v, px, py}) => {
    const sel = S.svSel === p.id ? ' sel' : '';
    if (p.status === 'pending') return `<g class="spt pending${sel}"><circle cx="${px}" cy="${py}" r="8"/><title>${T('Точка {n}: идёт скан…', {n: p.id})}</title></g>`;
    if (p.status === 'failed') return `<g class="spt failed${sel}" data-pid="${p.id}"><circle cx="${px}" cy="${py}" r="7"/><title>${T('Точка {n}: ошибка скана', {n: p.id})}</title></g>`;
    const fill = v == null ? 'var(--mut)' : svColor(v, 1);
    return `<g class="spt${sel}" data-pid="${p.id}"><circle cx="${px}" cy="${py}" r="6.5" style="fill:${fill}"/>` +
      (showV ? `<text x="${px + 9}" y="${py + 4}">${esc(svFmt(v))}</text>` : '') + `<title>${T('Точка {n}', {n: p.id})}: ${esc(svFmt(v))}</title></g>`;
  }).join('');
  const sv = S.data.survey || {};
  $('svInfo').textContent = T('точек: {n}', {n: sv.points || 0}) + (sv.pending ? T(', ждут скан: {n}', {n: sv.pending}) : '');
  svSide();
}

function svSide() {
  const side = $('svSide');
  if (!side) return;
  const p = ((S.survey && S.survey.points) || []).find((q) => q.id === S.svSel);
  if (!p) {
    const pts = (S.survey && S.survey.points) || [];
    const vals = pts.map((q) => svValue(q, S.svLayer)).filter((v) => v != null);
    const isCnt = S.svLayer.startsWith('cnt:');
    const bad = vals.filter((v) => isCnt ? v < 2 : v < -72).length;
    side.innerHTML = vals.length ? `<div class="sub">${T('Сводка по слою')}</div><dl class="kv small">` +
      `<dt>${T('Точек с данными')}</dt><dd>${vals.length}</dd>` +
      (isCnt ? `<dt>${T('Без запасной AP')}</dt><dd>${bad} (${Math.round(bad / vals.length * 100)}%)</dd>`
        : `<dt>${T('Лучшая')}</dt><dd>${svFmtU(Math.max(...vals))}</dd><dt>${T('Худшая')}</dt><dd>${svFmtU(Math.min(...vals))}</dd>` +
          `<dt>${T('Слабее −72')}</dt><dd>${bad} (${Math.round(bad / vals.length * 100)}%)</dd>`) + '</dl>' +
      `<p class="mut small">${T('Нажми на точку в режиме «Просмотр», чтобы увидеть, что слышно в ней.')}</p>`
      : `<p class="mut small">${T('Точек с данными пока нет.')}</p>`;
    return;
  }
  const res = Object.entries(p.results || {}).sort((a, b) => b[1][3] - a[1][3]).slice(0, 12);
  const error = p.status === 'failed' && (p.error || (LANG === 'en' ? 'Measurement incomplete' : 'Замер не завершён'));
  side.innerHTML = '<div class="sub">' + T('Точка {n}', {n: p.id}) + '</div>' +
    (error ? '<p class="bad">' + esc(error) + '</p>' : '') +
    '<dl class="kv small"><dt>' + T('Время') + '</dt><dd>' + fmtClock(p.t) + '</dd>' +
    (p.adapter ? '<dt>' + (LANG === 'en' ? 'Adapter' : 'Адаптер') + '</dt><dd>' + esc(p.adapter) + '</dd>' : '') +
    (Number.isFinite(p.scan_t) ? '<dt>' + (LANG === 'en' ? 'Scan started' : 'Начало скана') + '</dt><dd>' + fmtClock(p.scan_t) + '</dd>' : '') +
    `<dt>${T('Подключение')}</dt><dd>${p.conn ? esc(p.conn.ssid) + ', ' + sigSpan(p.conn.rssi, ' ' + T('дБм')) : T('нет')}</dd>` +
    `<dt>${T('Слышно BSS')}</dt><dd>${Object.keys(p.results || {}).length}</dd></dl>` +
    `<table class="mini"><tbody>${res.map(([b, v]) => `<tr><td>${esc(v[0])}</td><td class="mono">${esc(b.slice(-8))}</td><td>${esc(v[1])}/${v[2]}</td><td class="num">${sigSpan(v[3])}</td></tr>`).join('')}</tbody></table>` +
    `<div class="toolbar"><button type="button" class="small" data-sv="del">${T('Удалить точку')}</button></div>`;
}

function renderSurveyPanel(body) {
  const sv = S.data.survey || {};
  const key = [sv.has_plan, sv.plan_rev, S.svMode, S.svLayer, DARK, layersKey()].join('|');
  if (body.dataset.svKey === key && $('svImg')) {        // структура та же - обновляем только слой и точки
    svFetchPoints().then(() => { const k2 = layersKey(); if (k2 !== key.split('|').pop()) { body.dataset.svKey = ''; renderPanel(); } else svDraw(); });
    return;
  }
  body.innerHTML = renderSurveyShell();
  body.dataset.svKey = [sv.has_plan, sv.plan_rev, S.svMode, S.svLayer, DARK, layersKey()].join('|');
  if (!sv.has_plan) return;
  Promise.all([svPlanUrl(), svFetchPoints()]).then(([url, changed]) => {
    const img = $('svImg');
    if (!img || !url || sv.plan_rev !== S.data.survey?.plan_rev) return;
    if (changed && layersKey() !== body.dataset.svKey.split('|').pop()) { body.dataset.svKey = ''; renderPanel(); return; }
    img.onload = svDraw;
    if (img.src !== url) img.src = url; else svDraw();
  }).catch((e) => banner(T('Обход:') + ' ' + e.message, true));
}

function layersKey() { return svLayers().map((l) => l[0]).join(','); }

async function svUploadPlan(file) {
  if (!/^image\/(png|jpeg)$/.test(file.type)) { banner(T('План должен быть PNG или JPG.'), true); return; }
  if (file.size > 8 * 1024 * 1024) { banner(T('План больше 8 МБ: уменьши картинку.'), true); return; }
  const buf = new Uint8Array(await file.arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  const r = await api('/api/survey/plan', {mime: file.type, data: btoa(bin), name: file.name.replace(/\.[^.]+$/, '')});
  if (!r.ok) { banner(T('План не загружен:') + ' ' + ((r.data && r.data.error) || r.status), true); return; }
  S.survey = null; S.svSel = null;
  await refresh();
  renderPanel();
}

async function svClick(ev) {
  const img = $('svImg');
  if (!img || !img.naturalWidth) return;
  const rc = img.getBoundingClientRect();
  const x = (ev.clientX - rc.left) / rc.width, y = (ev.clientY - rc.top) / rc.height;
  if (x < 0 || x > 1 || y < 0 || y > 1) return;
  if (S.svMode === 'view') {
    const pts = (S.survey && S.survey.points) || [];
    let best = null, bd = 16;
    for (const p of pts) { const d = Math.hypot(p.x * rc.width - (ev.clientX - rc.left), p.y * rc.height - (ev.clientY - rc.top)); if (d < bd) { bd = d; best = p; } }
    S.svSel = best ? best.id : null;
    svDraw();
    return;
  }
  const r = await api('/api/survey/point', {x, y, interface: selectedAdapter()});
  if (!r.ok) { banner(T('Точка не добавлена:') + ' ' + ((r.data && r.data.error) || r.status), true); return; }
  await refresh();
  renderPanel();
}

function svExportPng() {
  const img = $('svImg'), cv = $('svHeat');
  if (!img || !img.naturalWidth) return;
  const W = img.naturalWidth, H = img.naturalHeight, k = W / img.clientWidth;
  const out = document.createElement('canvas');
  out.width = W; out.height = H + 40;
  const c = out.getContext('2d');
  c.fillStyle = '#fff'; c.fillRect(0, 0, W, H + 40);
  c.drawImage(img, 0, 0, W, H);
  c.drawImage(cv, 0, 0, W, H);
  for (const p of (S.survey && S.survey.points) || []) {
    const v = svValue(p, S.svLayer);
    c.beginPath(); c.arc(p.x * W, p.y * H, 6.5 * k, 0, 7);
    c.fillStyle = v == null ? '#888' : svColor(v, 1); c.fill();
    c.lineWidth = 2 * k; c.strokeStyle = '#fff'; c.stroke();
    if (S.svVals !== false) { c.fillStyle = '#111'; c.font = `${Math.round(12 * k)}px Segoe UI, sans-serif`; c.fillText(svFmt(v), p.x * W + 9 * k, p.y * H + 4 * k); }
  }
  const lay = svLayers().find(([key]) => key === S.svLayer);
  c.fillStyle = '#111'; c.font = '16px Segoe UI, sans-serif';
  c.fillText(`${(S.data.survey || {}).name || T('Обход')} · ${lay ? lay[1] : ''} · ${new Date().toLocaleString(LOC)}`, 10, H + 26);
  out.toBlob((blob) => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'wifi-survey-map.png';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });
}

function renderFindings() {
  const fs = S.data.findings;
  if (!fs.length) return `<p class="mut">${T('По заданным правилам проблем не найдено.')}</p>`;
  const SEV = {critical: T('Критично'), warning: T('Внимание'), info: T('Информация')};
  const hint = `<div class="toolbar"><span class="mut">${S.hl.size ? T('Подсвечено в таблице: {n} BSS.', {n: S.hl.size}) : T('Нажми на проблему, чтобы подсветить затронутые BSS в таблице.')}</span>` +
    `${S.hl.size ? `<button type="button" class="small" id="clrHl">${T('Сбросить')}</button>` : ''}</div>`;
  return hint + fs.map((f, i) => `
    <div class="f ${f.severity}${i === S.hlIdx ? ' on' : ''}" data-i="${i}" tabindex="0">
      <span class="t">${esc(f.title)}</span><span class="code">${esc(SEV[f.severity] || f.severity)}, ${esc(f.code)}</span>
      <div>${esc(f.detail)}</div>
      ${f.recommendation ? `<div class="rec">${T('Что проверить:')} ${esc(f.recommendation)}</div>` : ''}
      <div class="mut mono">BSS: ${f.bssids.length}</div>
    </div>`).join('');
}

// ---------- beacon ----------
function renderBeacon() {
  const b = S.data.bss.find((x) => x.bssid === S.sel);
  if (!b) return `<p class="mut">${T('Выбери строку в таблице: здесь появятся все поля beacon с расшифровкой.')}</p>`;
  const tree = (b.ie_tree || []).map(WbsLab.explain);
  if (S.ieFor !== b.bssid || !S.ieOpen) {
    S.ieFor = b.bssid;
    S.ieOpen = new Set(tree.map((ie, i) => (OPEN_IE.includes(ie.id) ? i : -1)).filter((i) => i >= 0));
  }
  const rows = beaconRows(b);
  const left = '<dl class="kv">' + rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v && v.h ? v.h : esc(v)}</dd>`).join('') + '</dl>';
  const ies = tree.map((ie, i) => {
    const fields = ie.fields.length
      ? `<dl class="kv small">${ie.fields.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>` : '';
    return `<details class="ie" data-ie="${i}"${S.ieOpen.has(i) ? ' open' : ''}>` +
      `<summary><span class="ieid">${ie.id}</span><b>${esc(ie.name)}</b> <span class="mut">${ie.len} ${T('байт')}${ie.summary ? ':' : ''}</span>` +
      `${ie.summary ? ' <span>' + esc(ie.summary) + '</span>' : ''}</summary>${fields}<pre class="hex">${esc(ie.hex)}</pre></details>`;
  }).join('');
  const bar = `<div class="toolbar"><b>${esc(b.ssid)}</b><span class="mono mut">${esc(b.bssid)}</span><span class="grow"></span>` +
    `<button type="button" class="small" data-ie-all="1">${T('Раскрыть все')}</button>` +
    `<button type="button" class="small" data-ie-all="0">${T('Свернуть все')}</button>` +
    `<button type="button" class="small" data-copy="bssid">${T('Копировать BSSID')}</button>` +
    `<button type="button" class="small" data-copy="text">${T('Копировать расшифровку')}</button>` +
    `<button type="button" class="small primary" data-beacon-report>${LANG === 'en' ? 'Beacon report · HTML' : 'Отчёт Beacon · HTML'}</button></div>`;
  return bar + `<div class="bgrid"><div>${left}</div><div><div class="sub">Information Elements: ${tree.length}</div>` +
    `${ies || `<p class="mut">${T('IE не найдены')}</p>`}</div></div>`;
}

function beaconRows(b) {
  const yn = (v) => v ? T('да') : T('нет');
  return [
    ['SSID', b.ssid], ['BSSID', b.bssid + (b.random_mac ? ' ' + T('(локально администрируемый)') : '')],
    [T('Вендор'), b.vendor || '—'],
    [T('Диапазон и канал'), T('{b} ГГц, канал {c}, ширина {w} МГц, центр {x}', {b: b.band, c: b.channel, w: b.width, x: b.center})],
    [T('Сигнал'), {text: b.rssi + " dBm · " + b.quality + "%", h: `${sigSpan(b.rssi, ' ' + T('дБм'))}, ${T('качество по драйверу {q}%', {q: b.quality})}`}],
    [T('Поколение'), `${b.gen}${b.streams ? ', ' + T('потоков: {n}', {n: b.streams}) : ''}`],
    [T('Макс. MCS'), b.mcs == null ? (b.phy === 'legacy' ? T('legacy (без HT/VHT/HE)') : '—') : `${b.phy} MCS 0–${b.mcs}, ${T('потоков {n}', {n: b.nss})}`],
    [T('Макс. PHY-скорость'), b.rate == null ? '—' : T('{r} Мбит/с на {w} МГц (потолок по beacon, не текущая скорость)', {r: b.rate, w: b.width})],
    ['BSS Color', b.bss_color == null ? '—' : String(b.bss_color)],
    [T('Безопасность'), b.security], ['AKM', b.akm.join(', ') || '—'], [T('Шифры'), b.ciphers.join(', ') || '—'],
    ['PMF (802.11w)', b.pmf || '—'], ['WPS', yn(b.wps)],
    ...STD.map(([c, , t]) => {
      if (c === 'r' && b.mdid != null && !WbsLab.audit(b).ft) return [t, T('MDIE без FT AKM')];
      return [t, (b.std || {})[c] ? T('да') + ': ' + b.std[c] : T('Не заявлено')];
    }),
    [T('Загрузка и станции'), b.util == null ? T('QBSS Load не вещается') : `${b.util.toFixed(0)}%, ${T('станций {n}', {n: b.stations})}`],
    [T('Страна'), b.country || '—'], ['Beacon interval', `${b.beacon} TU`], ['DTIM', b.dtim == null ? '—' : String(b.dtim)],
    ['Capability', b.cap], ['HT protection', String(b.ht_prot)], [T('Размер IE'), b.ie_len + ' ' + T('байт')],
  ];
}
async function exportBeacon(data, b) {
  try {
    const body = {scope:'list', bssids:[b.bssid], revision:data.revision};
    const r = await api('/api/export/json', body);
    if (!r.ok) {
      if (r.status === 409) refresh();
      throw Error(r.data?.error || 'HTTP ' + r.status);
    }
    const report = WbsDoc.beacon(data, b, r.data, beaconRows(b), WbsLab.explain, esc, LANG);
    WbsDoc.save(report, 'wifi-beacon-' + b.bssid.replace(/[^a-f0-9]/gi,'').slice(0,12));
  } catch (e) {
    banner((LANG === 'en' ? 'Beacon report · ' : 'Отчёт Beacon · ') + e.message, true);
  }
}

function beaconText(b) {
  const lines = [`${b.ssid}  ${b.bssid}  ${b.band} GHz ch ${b.channel} ${b.width} MHz  ${b.rssi} dBm  ${b.security}`,
    b.rate == null ? '' : `max: ${b.phy} MCS ${b.mcs} x${b.nss}, ${b.rate} Mbit/s`, ''];
  for (const ie of (b.ie_tree || []).map(WbsLab.explain)) {
    lines.push(`[${ie.id}] ${ie.name} (${ie.len})${ie.summary ? ': ' + ie.summary : ''}`);
    for (const [k, v] of ie.fields) lines.push(`    ${k}: ${v}`);
    lines.push(`    hex: ${ie.hex}`);
  }
  return lines.join('\n');
}

// ---------- сравнение ----------
function renderCompare() {
  const base = S.data.baseline, d = S.data.diff;
  const btns = `<button type="button" class="small" data-base="current">${T('Сделать текущий скан базовым')}</button>` +
    `<button type="button" class="small" data-base="file">${T('Взять базу из файла снапшота')}</button>`;
  if (!base) {
    return `<p>${T('Сравнение показывает, что изменилось в эфире между двумя сканами: например, до и после правки на контроллере.')}</p>` +
      `<div class="toolbar">${btns}</div>` +
      `<p class="mut">${T('Зафиксируй базу сейчас, внеси изменения и сделай новый скан. Или возьми сохранённый ранее снапшот.')}</p>`;
  }
  const head = `<div class="toolbar"><span>${T('База:')} <b>${esc(fmtDateTime(base.taken_at))}</b>, BSS ${base.count}</span><span class="grow"></span>` +
    `${btns}<button type="button" class="small" data-base="clear">${T('Убрать базу')}</button></div>`;
  if (!d) return head + `<p class="mut">${T('База совпадает с текущим сканом. Сделай новый скан, и здесь появится разница.')}</p>`;
  const brief = (x) => `<div class="drow"><span class="dot" style="background:${ssidColor(x.ssid)}"></span><b>${esc(x.ssid)}</b> ` +
    `<span class="mono mut">${esc(x.bssid)}</span> ${esc(x.band)} ${T('ГГц')}, ${T('канал {c}', {c: x.channel})}, ${sigSpan(x.rssi, ' ' + T('дБм'))}, ${esc(x.security)}</div>`;
  const sec = (title, n, body) => `<div><div class="sub">${title}: ${n}</div>${n ? body : `<div class="mut">${T('нет')}</div>`}</div>`;
  const changed = d.changed.map((c) => `<div class="drow"><span class="dot" style="background:${ssidColor(c.ssid)}"></span><b>${esc(c.ssid)}</b> ` +
    `<span class="mono mut">${esc(c.bssid)}</span><dl class="chg">${c.changes.map((x) =>
      `<dt>${esc(x.field)}</dt><dd><span class="old">${esc(x.old)}</span> → <b>${esc(x.new)}</b></dd>`).join('')}</dl></div>`).join('');
  const rssi = d.rssi.map((r) => `<div class="drow"><b>${esc(r.ssid)}</b> <span class="mono mut">${esc(r.bssid)}</span> ` +
    `${sigSpan(r.old)} → ${sigSpan(r.new)} ${T('дБм')} <b class="${r.delta < 0 ? 'bad' : 'good'}">${r.delta > 0 ? '+' : ''}${r.delta}</b></div>`).join('');
  return head + `<div class="dgrid">` +
    sec(T('Изменились настройки'), d.changed.length, changed) +
    sec(T('Появились'), d.added.length, d.added.map(brief).join('')) +
    sec(T('Пропали'), d.removed.length, d.removed.map(brief).join('')) +
    sec(T('Сигнал изменился на {d} дБ и больше', {d: d.rssi_delta}), d.rssi.length, rssi) +
    `</div><p class="mut">${T('Без изменений: {n} BSS. Пропавшая BSS не всегда выключена: слабую точку скан может просто не услышать.', {n: d.same})}</p>`;
}

function diffCount() {
  const d = S.data && S.data.diff;
  return d ? d.added.length + d.removed.length + d.changed.length : 0;
}

function renderPanel() {
  if (S.data) Measurement.render(S.data, S.sel, S.tab);
  const body = $('panelBody');
  for (const t of document.querySelectorAll('#tabs [role=tab]')) {
    const on = t.dataset.tab === S.tab;
    t.classList.toggle('on', on);
    t.setAttribute('aria-selected', on ? 'true' : 'false');
  }
  $('cntFind').textContent = S.data && S.data.findings.length ? S.data.findings.length : '';
  $('cntDiff').textContent = diffCount() || '';
  if (S.tab !== 'survey') body.dataset.svKey = '';
  if (S.data && S.tab === 'survey') { renderSurveyPanel(body); return; }
  if (!S.data || (!S.data.bss.length && !['conn', 'sessions', 'winlog', 'lab'].includes(S.tab))) {
    body.innerHTML = `<p class="mut">${T('Данных пока нет. Нажми «Сканировать», и здесь появятся графики.')}</p>`;
    return;
  }
  const fn = {channels: renderChannels, overview: renderOverview, util: renderUtil, signal: renderSignal, conn: renderConn, sessions: renderSessions, winlog: renderWinlog,
    findings: renderFindings, beacon: renderBeacon, lab: () => WbsLab.render(S, esc, fmtClock), compare: renderCompare}[S.tab];
  const top = body.scrollTop;
  body.innerHTML = fn();
  body.scrollTop = top;
}

function renderAll() {
  renderHead(); renderTable(); renderStrip(); renderPanel();
  $('onlyFocusWrap').hidden = !(S.data && S.data.focus.length);
}

// ---------- меню «Вид» ----------
// Фильтр по дополнениям 802.11: число рядом - сколько BSS в эфире объявляет дополнение
function renderStdMenu() {
  const all = S.data ? S.data.bss : [];
  $('stdList').innerHTML = STD.map(([c, , t]) => {
    const n = all.filter((b) => (b.std || {})[c]).length;
    return `<label class="chk"><input type="checkbox" data-std="${c}"${S.std.includes(c) ? ' checked' : ''}> ${esc(t)}<span class="cnt">${n}</span></label>`;
  }).join('');
  for (const r of document.querySelectorAll('input[name=stdMode]')) r.checked = r.value === S.stdMode;
  const btn = $('stdBtn');
  btn.classList.toggle('on', S.std.length > 0);
  btn.textContent = S.std.length ? `802.11: ${S.stdMode === 'none' ? T('без') + ' ' : ''}${S.std.map((c) => STD.find((x) => x[0] === c)[1]).join(' ')} ▾` : '802.11 ▾';
}

// «О программе»: версия, источник данных, где журнал; проверка обновлений - только по кнопке
async function renderAbout() {
  if (S.about) return;
  const r = await api('/api/about');
  if (!r.ok) return;
  S.about = r.data;
  const a = r.data;
  $('aboutBox').innerHTML = `<div><b>Wi-Fi Beacon Scanner ${esc(a.version)}</b></div>` +
    `<div class="mut small">${T('источник:')} ${esc(a.backend)}, Python ${esc(a.python)}, ${esc(a.os)}</div>` +
    `<div class="mut small">${T('журнал:')} <span class="mono">${esc(a.log || a.log_dir)}</span></div>`;
}
async function checkUpdate() {
  const out = $('updResult');
  out.textContent = T('Проверяю GitHub…');
  const r = await api('/api/update');
  const d = r.ok ? r.data : {error: 'HTTP ' + r.status};
  if (d.error && !d.latest) { out.innerHTML = `<span class="bad">${esc(d.error)}</span>`; return; }
  out.innerHTML = d.newer
    ? T('Есть новая версия {v} (у тебя {c}).', {v: `<b>${esc(d.latest)}</b>`, c: esc(d.current)}) + ` <a href="${esc(d.url)}" target="_blank" rel="noopener">${T('Открыть страницу релиза')}</a>`
    : T('Установлена последняя версия ({c}).', {c: esc(d.current) + (d.latest && d.latest !== d.current ? ', ' + T('на GitHub {v}', {v: esc(d.latest)}) : '')});
}

function renderViewMenu() {
  $('themes').innerHTML = THEMES.map((t) =>
    `<button type="button" data-theme-id="${t.id}" class="${P.theme === t.id ? 'on' : ''}" aria-pressed="${P.theme === t.id}">` +
    `<span class="sw">${t.c.map((c) => `<i style="background:${c}"></i>`).join('')}</span>${esc(t.name)}</button>`).join('');
  $('colList').innerHTML = COLS.filter((c) => !c.fixed).map((c) =>
    `<label class="chk"><input type="checkbox" data-col="${c.k}"${P.cols.includes(c.k) ? ' checked' : ''}> ${esc(c.t)}</label>`).join('');
  for (const r of document.querySelectorAll('input[name=density]')) r.checked = r.value === P.density;
  for (const r of document.querySelectorAll('input[name=lang]')) r.checked = r.value === LANG;
}

// ---------- сеть ----------
// Ошибки страницы уходят в журнал программы (app.log), чтобы их можно было разобрать потом.
let clientLogN = 0;
function clientLog(level, msg) {
  if (++clientLogN > 200) return;
  try {
    fetch('/api/clientlog', {method: 'POST', keepalive: true, headers: {'Content-Type': 'application/json', 'X-Token': TOKEN || ''},
      body: JSON.stringify({level, msg: String(msg).slice(0, 4000)})}).catch(() => {});
  } catch (e) { /* программа недоступна */ }
}
window.addEventListener('error', (e) => clientLog('error', `${e.message} (${e.filename}:${e.lineno}:${e.colno})` + (e.error && e.error.stack ? ' ' + e.error.stack : '')));
window.addEventListener('unhandledrejection', (e) => clientLog('error', 'promise: ' + (e.reason && (e.reason.stack || e.reason.message) || e.reason)));

async function openTarget(target) {
  const r = await api('/api/open', {target});
  if (!r.ok) banner(T('Не удалось открыть:') + ' ' + ((r.data && r.data.error) || r.status), true);
  else if (r.data && r.data.ok === false) note(T('Путь:') + ' ' + r.data.path);
}

// src: откуда сообщение. Плашки «scan» и «link» снимает сама программа, когда проблема ушла;
// остальные ошибки (экспорт, обход) висят, пока их не закроют или не появится новое сообщение.
function banner(msg, isErr, action, src) {
  const b = $('banner');
  const key = [msg || '', isErr ? 1 : 0, src || '', action ? action.label : ''].join('\u0001');
  if (msg && b.dataset.key === key && !b.hidden) return;      // та же плашка: не пересоздаём кнопки каждую секунду
  b.dataset.key = msg ? key : '';
  if (msg && isErr) clientLog('warn', 'плашка: ' + msg);
  b.hidden = !msg;
  b.className = 'banner' + (isErr ? ' err' : '');
  b.dataset.src = src || '';
  b.textContent = msg || '';
  if (msg && action) {
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'small'; btn.textContent = action.label;
    btn.addEventListener('click', action.run);
    b.append(' ', btn);
  }
  if (msg && isErr && !src) {
    const x = document.createElement('button');
    x.type = 'button'; x.className = 'bclose'; x.title = T('Закрыть'); x.textContent = '×';
    x.addEventListener('click', () => banner(''));
    b.append(x);
  }
}
let noteTimer = null;
function note(msg) { banner(msg, false); clearTimeout(noteTimer); noteTimer = setTimeout(() => { if ($('banner').textContent === msg) banner(''); }, 2500); }

function fmtTime(iso) { const d = new Date(iso); return isNaN(d) ? '' : d.toLocaleTimeString(LOC); }
function fmtDateTime(iso) { const d = new Date(iso); return isNaN(d) ? String(iso) : d.toLocaleString(LOC); }

function handleState(d) {
  const prevIfaces = S.data ? JSON.stringify(S.data.interfaces) : '';
  S.data = d;
  if (!S.sel || !d.bss.some((b) => b.bssid === S.sel)) {
    const first = visibleBss()[0] || d.bss[0];
    S.sel = first ? first.bssid : null;
  }
  if (prevIfaces !== JSON.stringify(d.interfaces)) {
    const selected = selectedAdapter();
    $('iface').innerHTML = d.interfaces.map((n, i) => `<option value="${i}">${esc(n)}</option>`).join('');
    if (selected < d.interfaces.length) $('iface').value = String(selected);
  }
  Measurement.render(d, S.sel, S.tab);
  $('scan').disabled = d.scanning;
  $('scan').textContent = d.scanning ? T('Сканирую…') : T('Сканировать');
  $('status').textContent = d.taken_at ? T('обновлено {t}', {t: fmtTime(d.taken_at)}) : '';
  if (d.error && d.error_kind === 'location') banner(d.error, true, {label: T('Открыть параметры расположения'), run: () => openTarget('location-settings')}, 'scan');
  else if (d.error) banner(T('Ошибка скана:') + ' ' + d.error, true, null, 'scan');
  else if (d.interfaces_error && !d.taken_at) banner(T('Адаптеры недоступны:') + ' ' + d.interfaces_error, true, null, 'scan');
  else if (['scan', 'link'].includes($('banner').dataset.src)) banner('');
  if (document.activeElement !== $('focus')) $('focus').value = d.focus.join(', ');
  const cs = d.conn && d.conn.samples, sv = d.survey || {};
  const sig = JSON.stringify([d.revision, d.scan_count, !d.taken_at && d.scanning, d.error, d.taken_at, d.focus, d.weak_rssi, S.sel, d.baseline,
    d.conn && d.conn.current && d.conn.current.bssid, sv.rev]);
  if (sig !== S.sig) { S.sig = sig; renderAll(); }
  else if (S.tab === 'conn' && cs && cs.length && cs[cs.length - 1][0] !== S.connT) renderPanel();   // журнал живёт раз в секунду
  else if (S.tab === 'sessions' || S.tab === 'lab') {
    const ss = d.sessions && d.sessions.sessions, k = ss && ss.length ? ss.length + ':' + JSON.stringify(ss.slice(-2)) : '0';
    if (k !== S.sesKey) { S.sesKey = k; renderPanel(); }
  }
  if (cs && cs.length) S.connT = cs[cs.length - 1][0];
}

let polling = null, queued = null;
function refresh() {
  // Coalesce overlapping requests. A caller awaiting a mutation must also wait
  // for the follow-up read, even when the previous poll is still in flight.
  if (!polling) {
    polling = pollState().finally(() => { polling = null; });
    return polling;
  }
  if (!queued) queued = polling.then(() => { queued = null; return refresh(); });
  return queued;
}

async function pollState() {
  try {
    const r = await api('/api/state?since=' + (S.data?.revision || 0));
    if (!r.ok) throw new Error((r.data && r.data.error) || 'HTTP ' + r.status);
    handleState(Measurement.merge(S.data, r.data));
    return true;
  } catch (e) {
    banner(T('Нет связи с программой ({e}). Если окно долго было свёрнуто, подожди пару секунд; если сообщение не уходит - программа закрыта, запусти её снова.', {e: e.message}), true, null, 'link');
    return false;
  }
}

function selectedAdapter() { return Number($('iface').value || 0); }

let scanSending = false, openingFile = false;
async function startScan() {
  if (S.data?.scanning || scanSending || openingFile) return;
  scanSending = true;
  S.lastScan = Date.now();
  try {
    const r = await api('/api/scan', {interface: selectedAdapter(), wait: 4});
    if (r.status !== 202 && r.status !== 409) throw Error(r.data?.error || r.status);
    await refresh();
  } catch (e) {
    banner(T('Не удалось запустить скан:') + ' ' + e.message, true);
  } finally { scanSending = false; }
}

async function saveFocus() {
  const list = $('focus').value.split(',').map((s) => s.trim()).filter(Boolean);
  await api('/api/config', {focus: list});
  S.hl.clear(); S.hlIdx = -1;
  refresh();
}

async function doDownload(path, fallback) {
  const r = await api(path, undefined, true);
  if (!r.ok) {
    let msg = 'HTTP ' + r.status;
    try { msg = (await r.json()).error || msg; } catch (e) { /* не JSON */ }
    banner(T('Не удалось скачать:') + ' ' + msg, true);
    return;
  }
  const blob = await r.blob();
  const m = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = m ? m[1] : fallback;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// Запасной путь для PDF: открыть HTML-отчёт в отдельном окне, дальше Ctrl+P → «Сохранить как PDF».
async function openPrintable(body) {
  const w = window.open('', '_blank');
  const r = await api('/api/export/html', body, true);
  if (!r.ok) { if (w) w.close(); banner(T('Не удалось подготовить отчёт:') + ' HTTP ' + r.status, true); return; }
  const url = URL.createObjectURL(new Blob([await r.text()], {type: 'text/html'}));
  if (w) w.location = url; else window.open(url, '_blank');
  banner(T('Отчёт открыт в новом окне: нажми Ctrl+P и выбери «Сохранить как PDF».'), false);
  setTimeout(() => URL.revokeObjectURL(url), 120000);
}

async function doExport(fmt) {
  if (fmt === 'journal') return doDownload('/api/export/journal', 'wifi-journal.csv');
  if (fmt === 'sessions') return doDownload('/api/export/sessions', 'wifi-sessions.csv');
  if (fmt === 'pdf') banner(T('Готовлю PDF через Edge, это займёт несколько секунд…'), false);
  // «Как в таблице» передаёт ровно те строки, что видны сейчас: с фильтрами, поиском и «Только мои»
  const sc = P.expScope || 'table';
  const body = sc === 'table' ? {scope: 'list', bssids: visibleBss().map((b) => b.bssid)} : {scope: sc};
  if (S.data?.revision) body.revision = S.data.revision;
  let r;
  try {
    r = await api('/api/export/' + fmt, body, true);
  } catch (e) {
    banner(T('Экспорт не удался: программа не ответила ({e})', {e: e.message}), true);
    return;
  }
  if (!r.ok) {
    let msg = 'HTTP ' + r.status, fallback = '';
    try { const j = await r.json(); msg = j.error || msg; fallback = j.fallback || ''; } catch (e) { /* не JSON */ }
    if (r.status === 409) refresh();
    banner(T('Экспорт не удался:') + ' ' + msg, true, fallback === 'html' && fmt === 'pdf'
      ? {label: T('Открыть отчёт для печати (Ctrl+P → «Сохранить как PDF»)'), run: () => openPrintable(body)} : null);
    return;
  }
  if (fmt === 'pdf') banner('');
  const blob = await r.blob();
  const m = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = m ? m[1] : 'wifi-export';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

async function readJsonFile(input) {
  const f = input.files[0];
  input.value = '';
  if (!f) return null;
  return JSON.parse(await f.text());
}

async function setBaseline(body) {
  const r = await api('/api/baseline', body);
  if (!r.ok) banner(T('Не удалось задать базу:') + ' ' + ((r.data && r.data.error) || r.status), true);
  refresh();
}

async function copyText(text, what) {
  try { await navigator.clipboard.writeText(text); note(T('{w} скопирован в буфер обмена.', {w: what})); }
  catch (e) { banner(T('Не удалось скопировать: браузер запретил доступ к буферу обмена.'), true); }
}

// ---------- события ----------
function select(bssid) {
  S.sel = bssid;
  renderTable(); renderPanel();
}
function setTab(tab) {
  S.tab = tab; P.tab = tab; savePrefs();
  renderPanel();
}
function closeMenus(except) {
  for (const m of document.querySelectorAll('.menu-list')) if (m !== except) m.hidden = true;
}

async function init() {
  translateDom(document.body);
  try {      // настройки с прошлого запуска хранит программа
    const r = await api('/api/prefs');
    if (r.ok && r.data && Object.keys(r.data).length) {
      Object.assign(P, r.data);
      normalizePrefs(); applyTheme();
      S.tab = TABS.includes(P.tab) ? P.tab : 'channels';
    }
  } catch (e) { /* останемся на локальных настройках */ }
  P.lang = LANG;        // язык задаёт программа; старое значение из localStorage не должно его переключить
  renderViewMenu();
  if (P.panelH) $('panel').style.height = P.panelH + 'px', $('panel').style.flexBasis = P.panelH + 'px';
  $('group').checked = !!P.group;
  $('auto').checked = P.auto !== false;
  if ([5, 10, 30, 60].includes(+P.interval)) $('interval').value = String(P.interval);
  $('auto').addEventListener('change', (e) => { P.auto = e.target.checked; savePrefs(); if (P.auto) startScan(); renderTable(); });
  $('interval').addEventListener('change', (e) => { P.interval = +e.target.value; savePrefs(); });
  $('openLogs').addEventListener('click', () => { closeMenus(); openTarget('logs'); });
  $('checkUpd').addEventListener('click', checkUpdate);

  $('scan').addEventListener('click', startScan);
  $('iface').addEventListener('change', () => {
    if (S.data) Measurement.render(S.data, S.sel, S.tab);
  });
  $('focus').addEventListener('change', saveFocus);
  $('focus').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveFocus(); });
  $('q').addEventListener('input', (e) => { S.q = e.target.value; renderTable(); });
  $('minRssi').addEventListener('change', (e) => { S.minRssi = parseInt(e.target.value, 10); renderTable(); });
  $('secFilter').addEventListener('change', (e) => { S.sec = e.target.value; renderTable(); });
  renderStdMenu();      // фильтр, как и остальные фильтры таблицы, не запоминается между запусками
  $('stdMenu').addEventListener('change', (e) => {
    if (e.target.name === 'stdMode') S.stdMode = e.target.value;
    else if (e.target.dataset.std) S.std = [...$('stdList').querySelectorAll('input[data-std]:checked')].map((x) => x.dataset.std);
    renderStdMenu(); renderTable();
  });
  $('stdReset').addEventListener('click', () => { S.std = []; renderStdMenu(); renderTable(); });
  $('group').addEventListener('change', (e) => { P.group = e.target.checked; savePrefs(); renderTable(); });
  $('onlyFocus').addEventListener('change', (e) => { S.onlyFocus = e.target.checked; renderTable(); });
  for (const cb of document.querySelectorAll('.band')) {
    cb.addEventListener('change', () => { S.bands[cb.value] = cb.checked; renderTable(); });
  }

  // перетаскивание границы столбца
  $('thead').addEventListener('pointerdown', (e) => {
    const h = e.target.closest('.colrz');
    if (!h) return;
    e.preventDefault(); e.stopPropagation();
    freezeColWidths();
    const k = h.dataset.rz, x0 = e.clientX, w0 = P.colW[k] || COLW_NEW;
    h.setPointerCapture(e.pointerId);
    h.classList.add('on'); document.body.classList.add('colresize');
    const move = (ev) => { P.colW[k] = clamp(Math.round(w0 + ev.clientX - x0), COLW_MIN, COLW_MAX); applyColWidths(); };
    const up = () => {
      h.removeEventListener('pointermove', move); h.removeEventListener('pointerup', up); h.removeEventListener('pointercancel', up);
      h.classList.remove('on'); document.body.classList.remove('colresize');
      S.rzAt = Date.now(); savePrefs();
    };
    h.addEventListener('pointermove', move);
    h.addEventListener('pointerup', up);
    h.addEventListener('pointercancel', up);
  });
  $('thead').addEventListener('dblclick', (e) => {
    const h = e.target.closest('.colrz');
    if (h) { e.preventDefault(); fitColumn(h.dataset.rz); }
  });
  $('colWReset').addEventListener('click', () => { P.colW = {}; savePrefs(); applyColWidths(); });

  $('thead').addEventListener('click', (e) => {
    const th = e.target.closest('th');
    if (!th) return;
    if (e.target.closest('.colrz') || Date.now() - (S.rzAt || 0) < 300) return;     // это было изменение ширины, не сортировка
    const k = th.dataset.k;
    S.sort = S.sort.k === k ? {k, dir: -S.sort.dir} : {k, dir: ['rssi', 'rssi_avg', 'util', 'stations', 'seen_pct'].includes(k) ? -1 : 1};
    renderHead(); renderTable();
  });
  $('thead').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.target.click(); } });

  $('tbody').addEventListener('click', (e) => {
    const g = e.target.closest('tr.grp');
    if (g) { const k = g.dataset.g; if (S.collapsed.has(k)) S.collapsed.delete(k); else S.collapsed.add(k); renderTable(); return; }
    const tr = e.target.closest('tr');
    if (tr) select(tr.dataset.b);
  });
  $('tbody').addEventListener('keydown', (e) => {
    const tr = e.target.closest('tr');
    if (!tr) return;
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tr.click(); return; }
    let nxt = e.key === 'ArrowDown' ? tr.nextElementSibling : e.key === 'ArrowUp' ? tr.previousElementSibling : null;
    while (nxt && nxt.classList.contains('grp')) nxt = e.key === 'ArrowDown' ? nxt.nextElementSibling : nxt.previousElementSibling;
    if (nxt) {
      e.preventDefault();
      select(nxt.dataset.b);
      const row = $('tbody').querySelector('tr.sel');
      if (row) row.focus();
    }
  });

  $('tabs').addEventListener('click', (e) => {
    const b = e.target.closest('[role=tab]');
    if (b) setTab(b.dataset.tab);
  });
  $('maxBtn').addEventListener('click', () => {
    const on = $('app').classList.toggle('max');
    $('maxBtn').textContent = on ? T('Свернуть') : T('Развернуть');
    $('panelBody').dataset.svKey = '';
    renderPanel();
  });
  $('strip').addEventListener('click', (e) => { const b = e.target.closest('[data-goto]'); if (b) setTab(b.dataset.goto); });

  const body = $('panelBody');
  body.addEventListener('toggle', (e) => {      // запоминаем, какие IE раскрыты, чтобы скан их не схлопывал
    const d = e.target.closest && e.target.closest('details.ie');
    if (!d || !S.ieOpen) return;
    const i = parseInt(d.dataset.ie, 10);
    if (d.open) S.ieOpen.add(i); else S.ieOpen.delete(i);
  }, true);
  body.addEventListener('change', (e) => {
    if (e.target.dataset.heatall) { P.heatAll = e.target.checked; savePrefs(); renderPanel(); }
    if (e.target.id === 'svLayer') { S.svLayer = e.target.value; S.svSel = null; renderPanel(); }
    if (e.target.id === 'svVals') { S.svVals = e.target.checked; svDraw(); }
  });
  body.addEventListener('input', (e) => {
    if (e.target.id === 'svOpacity') { P.svOpacity = +e.target.value; savePrefs(); svDraw(); }
  });
  body.addEventListener('click', (e) => {
    const sv = e.target.closest('[data-sv]');
    if (sv) {
      const a = sv.dataset.sv;
      if (a === 'plan') $('planFile').click();
      else if (a === 'open') $('projFile').click();
      else if (a === 'save') doDownload('/api/survey/project', 'wifi-survey.json');
      else if (a === 'png') svExportPng();
      else if (a === 'max') { $('maxBtn').click(); }
      else if (a === 'clear') { if (S.svConfirm === 'clear') { S.svConfirm = null; api('/api/survey/clear', {}).then(refresh); } else { S.svConfirm = 'clear'; note(T('Нажми «Удалить все точки» ещё раз, чтобы подтвердить.')); setTimeout(() => { S.svConfirm = null; }, 4000); } }
      else if (a === 'del' && S.svSel != null) { api('/api/survey/delete', {id: S.svSel}).then(() => { S.svSel = null; refresh(); }); }
      return;
    }
    const md = e.target.closest('[data-svmode]');
    if (md) { S.svMode = md.dataset.svmode; S.svSel = null; renderPanel(); return; }
    if (e.target.closest('#svWrap')) { svClick(e); return; }
    const cw = e.target.closest('[data-cwin]');
    if (cw) { P.connWin = +cw.dataset.cwin; savePrefs(); renderPanel(); return; }
    const cf = e.target.closest('[data-cfilter]');
    if (cf) { S.cfilter = cf.dataset.cfilter; renderPanel(); return; }
    const sf = e.target.closest('[data-sesf]');
    if (sf) { S.sesFilter = sf.dataset.sesf; renderPanel(); return; }
    const sx = e.target.closest('[data-sesx]');
    if (sx) { doDownload('/api/export/sessions', 'wifi-sessions.csv'); return; }
    const sr = e.target.closest('[data-ses]');
    if (sr) { const id = +sr.dataset.ses; S.sesSel = S.sesSel === id ? null : id; renderPanel(); return; }
    const wlh = e.target.closest('[data-wlh]');
    if (wlh) { loadWinlog(+wlh.dataset.wlh); return; }
    const wlg = e.target.closest('[data-wlg]');
    if (wlg) { S.wlGroup = wlg.dataset.wlg; renderPanel(); return; }
    const wf = e.target.closest('[data-wlf]');
    if (wf) { S.wlLevel = wf.dataset.wlf; renderPanel(); return; }
    const wlx = e.target.closest('[data-wlx]');
    if (wlx) { if (wlx.dataset.wlx === 'csv') winlogCsv(); else loadWinlog(S.wlHours); return; }
    const wlr = e.target.closest('[data-wl]');
    if (wlr) {
      S.wlOpen = S.wlOpen || new Set();
      const k = wlr.dataset.wl;
      if (S.wlOpen.has(k)) S.wlOpen.delete(k); else S.wlOpen.add(k);
      renderPanel(); return;
    }
    const jr = e.target.closest('[data-journal]');
    if (jr) {
      if (jr.dataset.journal === 'csv') doDownload('/api/export/journal', 'wifi-journal.csv');
      else api('/api/conn/clear', {}).then(refresh);
    }
  });
  body.addEventListener('click', (e) => {
    const t = e.target;
    const lab = t.closest('[data-lab]');
    if (lab) {
      if (lab.dataset.lab === 'report') WbsDoc.save(WbsLab.report(S, esc));
      else if (lab.dataset.lab === 'copy') copyText(body.querySelector('.lab').innerText, T('Испытания'));
      else WbsLab.action(lab.dataset.lab, renderPanel);
      return;
    }
    const cb = t.closest('[data-cb]');
    if (cb) { S.cb = cb.dataset.cb; renderPanel(); return; }
    const sgc = t.closest('[data-sigcolor]');
    if (sgc) { P.sigColor = sgc.dataset.sigcolor; savePrefs(); renderPanel(); return; }
    const sg = t.closest('[data-sig]');
    if (sg) { P.sigMode = sg.dataset.sig; savePrefs(); renderPanel(); return; }
    if (t.closest('[data-hist]')) { doExport('history'); return; }
    if (t.closest('#clrHl')) { S.hl.clear(); S.hlIdx = -1; renderTable(); renderPanel(); return; }
    const all = t.closest('[data-ie-all]');
    const cur = S.data.bss.find((x) => x.bssid === S.sel);
    if (all && cur) {
      S.ieOpen = all.dataset.ieAll === '1' ? new Set((cur.ie_tree || []).map((_, i) => i)) : new Set();
      renderPanel(); return;
    }
    if (t.closest('[data-beacon-report]') && cur) { exportBeacon(S.data, cur); return; }
    const cp = t.closest('[data-copy]');
    if (cp && cur) { if (cp.dataset.copy === 'bssid') copyText(cur.bssid, 'BSSID'); else copyText(beaconText(cur), T('Текст beacon')); return; }
    const bs = t.closest('[data-base]');
    if (bs) {
      if (bs.dataset.base === 'current') setBaseline({current: true});
      else if (bs.dataset.base === 'clear') setBaseline({clear: true});
      else $('baseFile').click();
      return;
    }
    const f = t.closest('.f');
    if (f) {
      const i = parseInt(f.dataset.i, 10);
      if (S.hlIdx === i) { S.hl.clear(); S.hlIdx = -1; }
      else { S.hlIdx = i; S.hl = new Set(S.data.findings[i].bssids); }
      renderTable(); renderPanel();
      const first = $('tbody').querySelector('tr.hl');
      if (first) first.scrollIntoView({block: 'nearest'});
      return;
    }
    const sh = t.closest('[data-bssid]');
    if (sh) select(sh.dataset.bssid);
  });

  // меню
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-menu]');
    if (btn) {
      const m = $(btn.dataset.menu); closeMenus(m); m.hidden = !m.hidden;
      if (!m.hidden && m.id === 'exportMenu') renderExportMenu();
      if (!m.hidden && m.id === 'stdMenu') renderStdMenu();
      if (!m.hidden && m.id === 'viewMenu') renderAbout();
      return;
    }
    // composedPath, а не closest: меню «Вид» перерисовывается при клике, и исходный элемент уже вне документа
    if (!e.composedPath().some((n) => n.classList && n.classList.contains('menu-list'))) closeMenus();
  });
  $('exportMenu').addEventListener('click', (e) => { const b = e.target.closest('button[data-fmt]'); if (b) { closeMenus(); doExport(b.dataset.fmt); } });
  $('exportMenu').addEventListener('change', (e) => { if (e.target.name === 'expScope') { P.expScope = e.target.value; savePrefs(); } });
  $('viewMenu').addEventListener('click', (e) => {
    const t = e.target.closest('[data-theme-id]');
    if (t) { P.theme = t.dataset.themeId; savePrefs(); applyTheme(); renderViewMenu(); renderAll(); }
  });
  $('viewMenu').addEventListener('change', (e) => {
    const c = e.target.dataset.col;
    if (c) {
      P.cols = e.target.checked ? P.cols.concat(c) : P.cols.filter((k) => k !== c);
      savePrefs(); renderHead(); renderTable();
    } else if (e.target.name === 'density') {
      P.density = e.target.value; savePrefs(); applyTheme();
    } else if (e.target.name === 'lang' && e.target.value !== LANG) {
      // язык меняет программа (отчёты, проблемы, расшифровка beacon), страница перезагружается уже на новом языке
      P.lang = e.target.value; clearTimeout(prefTimer);
      try { localStorage.setItem('wd_prefs', JSON.stringify(P)); } catch (er) { /* без сохранения */ }
      api('/api/prefs', P).then(() => location.reload(), () => location.reload());
    }
  });
  mq.addEventListener('change', () => { if (P.theme === 'auto') { applyTheme(); renderAll(); } });

  $('load').addEventListener('click', () => $('file').click());
  $('file').addEventListener('change', async (e) => {
    try {
      const body2 = await readJsonFile(e.target);
      if (!body2) return;
      openingFile = true;
      const r = await api('/api/load', body2);
      if (!r.ok) throw new Error((r.data && r.data.error) || 'HTTP ' + r.status);
      $('auto').checked = false;
      S.sel = null; S.hl.clear(); S.hlIdx = -1;
      await refresh();
    } catch (err) { banner(T('Не удалось открыть снапшот:') + ' ' + err.message, true); }
    finally { openingFile = false; }
  });
  $('baseFile').addEventListener('change', async (e) => {
    try { const b = await readJsonFile(e.target); if (b) setBaseline(b); }
    catch (err) { banner(T('Не удалось прочитать файл:') + ' ' + err.message, true); }
  });

  $('quit').addEventListener('click', async () => {
    await api('/api/quit', {});
    document.body.innerHTML = `<p style="padding:24px;font:14px system-ui">${T('Программа остановлена. Окно можно закрыть.')}</p>`;
    window.close();
  });

  // разделитель между панелью и таблицей
  const rz = $('rz'), panel = $('panel');
  rz.addEventListener('pointerdown', (e) => {
    rz.setPointerCapture(e.pointerId);
    const move = (ev) => {
      const h = clamp(panel.getBoundingClientRect().bottom - ev.clientY, 170, innerHeight - 240);   // панель снизу: тянем её верхний край
      panel.style.height = h + 'px'; panel.style.flexBasis = h + 'px'; P.panelH = Math.round(h);
    };
    const up = () => { rz.removeEventListener('pointermove', move); rz.removeEventListener('pointerup', up); savePrefs(); renderPanel(); };
    rz.addEventListener('pointermove', move);
    rz.addEventListener('pointerup', up);
  });
  $('planFile').addEventListener('change', (e) => { const f = e.target.files[0]; e.target.value = ''; if (f) svUploadPlan(f); });
  $('projFile').addEventListener('change', async (e) => {
    try {
      const b = await readJsonFile(e.target);
      if (!b) return;
      const r = await api('/api/survey/project', b);
      if (!r.ok) throw new Error((r.data && r.data.error) || 'HTTP ' + r.status);
      S.survey = null; S.svSel = null; await refresh(); renderPanel();
    } catch (err) { banner(T('Проект не открыт:') + ' ' + err.message, true); }
  });
  let rsz = null;
  window.addEventListener('resize', () => { clearTimeout(rsz); rsz = setTimeout(renderPanel, 120); });

  // клавиши
  document.addEventListener('keydown', (e) => {
    if (e.key === 'F5') { e.preventDefault(); startScan(); return; }
    const typing = e.target.matches('input[type=text],input[type=search],textarea,select');
    if (e.key === 'Escape') {
      closeMenus();
      if (typing) e.target.blur();
      if (S.q || S.hl.size) { S.q = ''; $('q').value = ''; S.hl.clear(); S.hlIdx = -1; renderTable(); renderPanel(); }
      return;
    }
    if (typing || e.ctrlKey || e.altKey || e.metaKey) return;
    if (e.key === '/') { e.preventDefault(); $('q').focus(); return; }
    const n = e.key === '0' ? 10 : parseInt(e.key, 10);
    if (n >= 1 && n <= TABS.length) setTab(TABS[n - 1]);
  });

  // автоскан и опрос состояния
  setInterval(() => {
    if (!$('auto').checked || !S.data || S.data.scanning) return;
    if (Date.now() - S.lastScan >= parseInt($('interval').value, 10) * 1000) startScan();
  }, 1000);
  setInterval(refresh, 1000);
  // окно закрывают - сообщаем серверу, чтобы программа не осталась висеть в фоне (перезагрузка это отменит)
  // Только если страница видна: свёрнутое окно Edge может выгрузить страницу из памяти, и это не закрытие.
  window.addEventListener('pagehide', () => {
    if (document.visibilityState !== 'visible') return;
    try { fetch('/api/bye', {method: 'POST', keepalive: true, headers: {'X-Token': TOKEN || ''}}); } catch (e) { /* окно уже закрыто */ }
  });
  // окно развернули после сна - обновляем сразу, не дожидаясь таймера
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') refresh(); });

  refresh().then((ok) => {
    if (ok && S.data && !S.data.taken_at && !S.data.scanning) startScan();
    loadWinlog(24, true);       // журнал Windows за сутки - сразу, без кнопки
  });
  setInterval(() => {
    const W = S.winlog;
    if (W && !W.loading && W.at && Date.now() - W.at >= 60000 && document.visibilityState === 'visible') loadWinlog(S.wlHours, true);
  }, 5000);
}

init();
})();
