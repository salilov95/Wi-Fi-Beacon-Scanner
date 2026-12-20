// Optional incremental responses. The legacy server always sends a complete state.
const Measurement = (() => {
  function merge(previous, reply) {
    if (!reply?.partial) return reply;
    if (!previous || previous.revision !== reply.revision) throw Error('State revision mismatch');
    return {...previous, ...reply, partial:false};
  }

  function describe(d, selected, tab, auto, lang, adapter = d.measured_interface) {
    const m = d.measurement;
    const L = (ru, en) => lang === 'en' ? en : ru;
    const parts = [];
    if (d.error && d.taken_at) parts.push([L('Показан предыдущий снимок', 'Showing previous snapshot'), true]);
    if (d.loaded_file) {
      parts.push([L('Снимок из файла', 'Snapshot from file') + (d.adapter ? ' · ' + d.adapter : '')]);
      if (d.taken_at) {
        const date = new Date(d.taken_at);
        if (!isNaN(date)) parts.push([date.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU')]);
      }
    } else if (d.taken_at && adapter !== d.measured_interface && d.measured_interface != null) {
      parts.push([L('Данные другого адаптера · ', 'Showing another adapter · ') + d.adapter, true]);
    }
    if (m) {
      if (!d.error) {
        const confirmed = m.mode === 'confirmed';
        const label = confirmed ? L('Скан подтверждён', 'Scan confirmed')
          : m.mode === 'timeout' ? L('Тайм-аут · проверено по времени приёма', 'Timeout · checked by reception time')
          : L('Без уведомления Windows', 'No Windows notification') + ' (' + m.code + ')';
        const duration = Number.isFinite(d.last_scan_ms) ? ' · ' + d.last_scan_ms + L(' мс', ' ms') : '';
        parts.push([label + duration, !confirmed]);
      }
      const index = d.bss.findIndex(b => b.bssid === selected);
      if (index >= 0) {
        const t = m.received[index];
        const age = Number.isFinite(t) && d.now >= t - 0.1
          ? Math.max(0, Math.floor(d.now - t)) + L(' с', ' s') : L('неизвестен','unknown');
        parts.push([L('Возраст выбранного BSS · ', 'Selected BSS age · ') + age]);
      }
      if (m.cached) parts.push([L('Пропущено из кэша · ', 'Cached rows skipped · ') + m.cached]);
      if (m.skipped_unknown) parts.push([L('Пропущено без времени · ', 'Skipped without timestamps · ') + m.skipped_unknown]);
      const unknown = m.received.filter(t => t == null).length;
      if (unknown) parts.push([L('Без времени приёма · ', 'Missing timestamps · ') + unknown, true]);
      if (d.secondary_adapter) parts.push([L('Журнал ведётся для первого адаптера', 'Journal uses the first adapter'), true]);
    }
    if (d.backend === 'windows' && auto && ['conn','sessions','lab'].includes(tab)) {
      parts.push([L('Для замера роуминга отключи автоскан', 'Pause auto-scan when measuring roaming'), true]);
    }
    return parts;
  }

  function render(d, selected, tab) {
    const el = document.getElementById('measurement');
    const parts = describe(d, selected, tab, document.getElementById('auto').checked, LANG, Number(document.getElementById('iface').value || 0));
    const key = JSON.stringify(parts);
    if (key === el.dataset.key) return;
    el.dataset.key = key;
    el.hidden = !parts.length;
    el.replaceChildren(...parts.map(([text, warning], i) => {
      const node = document.createElement(i ? 'span' : 'strong');
      node.textContent = text;
      if (warning) node.className = 'warn';
      return node;
    }));
  }
  return {merge, describe, render};
})();
if (typeof module !== 'undefined') module.exports = Measurement;
