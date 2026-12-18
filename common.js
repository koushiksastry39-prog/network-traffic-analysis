/* Shared helpers + the global capture-status pill. */
const NTA = (() => {
  // Dark-mode categorical palette, fixed order, never cycled.
  const COLORS = { TCP: '#338ced', UDP: '#e76624', ICMP: '#00a888', DNS: '#d28e05',
                   ARP: '#e24d8b', TLS: '#0aac23', HTTP: '#9887ef', Other: '#8b98a9' };
  const ORDER = ['TCP', 'UDP', 'ICMP', 'DNS', 'ARP', 'TLS', 'HTTP', 'Other'];

  // Packet text (DNS names, SNI, ...) is untrusted: always escape before innerHTML.
  function esc(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  async function api(path, options = {}) {
    const init = { method: options.method || 'GET', headers: {} };
    if (init.method === 'POST') {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body || {});
    }
    const response = await fetch(path, init);
    let data = {};
    try { data = await response.json(); } catch (e) { /* non-JSON body */ }
    if (!response.ok) throw new Error(data.error || ('Request failed (' + response.status + ')'));
    return data;
  }

  function badge(protocol) {
    const name = ORDER.includes(protocol) ? protocol : 'Other';
    return '<span class="badge ' + name + '">' + esc(protocol) + '</span>';
  }

  function endpoint(ip, port) {
    if (!ip) return '';
    return port !== undefined && port !== null ? esc(ip) + ':' + esc(port) : esc(ip);
  }

  function renderStatus(status) {
    const pill = document.getElementById('capture-status');
    if (!pill) return;
    const labels = { capturing: 'Capturing (live)', replaying: 'Replaying sample data', idle: 'Idle' };
    pill.className = 'status-pill ' + status.state;
    let text = labels[status.state] || status.state;
    if (status.state === 'idle' && status.mode === 'sample') text = 'Idle (sample data)';
    document.getElementById('capture-status-text').textContent = text + ' - ' + status.packet_count + ' pkts';
  }

  async function pollStatus() {
    try {
      const status = await api('/api/status');
      renderStatus(status);
      document.dispatchEvent(new CustomEvent('nta:status', { detail: status }));
    } catch (e) { /* server restarting - try again next tick */ }
  }

  // Build a generic table from {title, columns, rows}.
  function tableHtml(table) {
    if (!table.rows.length) return '<p class="muted small">No matching packets captured yet.</p>';
    const head = table.columns.map(c => '<th>' + esc(c) + '</th>').join('');
    const body = table.rows.map(r => '<tr>' + r.map(c => '<td>' + esc(c) + '</td>').join('') + '</tr>').join('');
    return '<div class="table-wrap"><table class="mono-cell"><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table></div>';
  }

  document.addEventListener('DOMContentLoaded', () => {
    const menu = document.getElementById('menu-btn');
    if (menu) menu.addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));
    pollStatus();
    setInterval(pollStatus, 2000);
  });

  return { COLORS, ORDER, esc, api, badge, endpoint, tableHtml, renderStatus };
})();
