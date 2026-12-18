/* Capture page: start/stop, live table (incremental polling), filters, packet details. */
(() => {
  const { esc, api, badge, endpoint } = NTA;
  const MAX_ROWS = 1000;                      // keep the DOM small
  let lastId = 0, selectedId = null, running = false, timer = null;
  const $ = id => document.getElementById(id);

  function showError(message) {
    const box = $('error-box');
    box.textContent = message || '';
    box.hidden = !message;
  }

  function filterQuery() {
    const q = new URLSearchParams();
    q.set('protocol', $('f-proto').value);
    if ($('f-src').value.trim()) q.set('src_ip', $('f-src').value.trim());
    if ($('f-dst').value.trim()) q.set('dst_ip', $('f-dst').value.trim());
    return q;
  }

  function rowHtml(p) {
    return '<tr class="clickable" data-id="' + p.id + '"><td>' + p.id + '</td><td class="mono">' + esc(p.time) +
      '</td><td class="mono">' + endpoint(p.src_ip, p.src_port) + '</td><td class="mono">' + endpoint(p.dst_ip, p.dst_port) +
      '</td><td>' + badge(p.protocol) + '</td><td class="num">' + p.length + '</td><td>' + esc(p.info) + '</td></tr>';
  }

  async function fetchPackets(reset) {
    if (reset) { lastId = 0; $('packets').innerHTML = ''; }
    const q = filterQuery();
    q.set('since', lastId);
    let data;
    try { data = await api('/api/packets?' + q.toString()); }
    catch (e) { showError(e.message); return; }
    showError('');
    // Counters can restart after Clear / new capture: if the server's newest id is lower, start over.
    if (data.last_id < lastId) { return fetchPackets(true); }
    lastId = data.last_id;
    const body = $('packets');
    if (data.packets.length) {
      body.insertAdjacentHTML('beforeend', data.packets.map(rowHtml).join(''));
      while (body.rows.length > MAX_ROWS) body.deleteRow(0);
      if ($('autoscroll').checked) { const w = $('table-wrap'); w.scrollTop = w.scrollHeight; }
      if (selectedId) markSelected();
    }
    $('count-note').textContent = data.total + ' packet(s) captured in total';
  }

  function markSelected() {
    document.querySelectorAll('#packets tr.selected').forEach(r => r.classList.remove('selected'));
    const row = document.querySelector('#packets tr[data-id="' + selectedId + '"]');
    if (row) row.classList.add('selected');
  }

  async function showDetails(id) {
    selectedId = id; markSelected();
    try {
      const data = await api('/api/packets/' + id);
      $('detail').innerHTML = '<p><a href="/packet/' + id + '">Open full page</a></p>' + data.sections.map(s =>
        '<div class="detail-section"><h3>' + esc(s.title) + '</h3><dl class="kv">' +
        s.fields.map(f => '<dt>' + esc(f.label) + '</dt><dd>' + esc(f.value) + '</dd>').join('') + '</dl></div>').join('');
    } catch (e) { $('detail').innerHTML = '<p class="notice error">' + esc(e.message) + '</p>'; }
  }

  function syncControls(status) {
    running = status.running;
    $('btn-start').disabled = running;
    $('btn-stop').disabled = !running;
    $('btn-sample-all').disabled = running;
    if (status.error) showError(status.error);
    if (!status.scapy_available && $('mode').value === 'live') {
      showError('Scapy is not installed - run "pip install scapy", or use Sample data mode.');
    }
  }

  function syncMode() {
    const live = $('mode').value === 'live';
    $('iface-field').hidden = !live;
    $('auth-field').hidden = !live;
    showError('');
  }

  async function loadInterfaces() {
    try {
      const data = await api('/api/interfaces');
      $('iface').innerHTML = '<option value="">Default interface</option>' + data.interfaces.map(i =>
        '<option value="' + esc(i.name) + '">' + esc(i.name + (i.ip ? ' (' + i.ip + ')' : '') +
        (i.description && i.description !== i.name ? ' - ' + i.description : '')) + '</option>').join('');
    } catch (e) { /* keep default */ }
  }

  async function control(path, body) {
    showError('');
    try { const status = await api(path, { method: 'POST', body: body || {} }); NTA.renderStatus(status); syncControls(status); }
    catch (e) { showError(e.message); }
    await fetchPackets(true);
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('mode').addEventListener('change', syncMode);
    $('btn-start').addEventListener('click', () => control('/api/capture/start', {
      mode: $('mode').value, interface: $('iface').value || null, authorized: $('authorized').checked }));
    $('btn-stop').addEventListener('click', () => control('/api/capture/stop'));
    $('btn-clear').addEventListener('click', () => { $('detail').innerHTML = ''; control('/api/capture/clear'); });
    $('btn-sample-all').addEventListener('click', () => control('/api/sample/load'));
    $('btn-apply').addEventListener('click', () => fetchPackets(true));
    $('btn-reset').addEventListener('click', () => {
      $('f-proto').value = 'ALL'; $('f-src').value = ''; $('f-dst').value = ''; fetchPackets(true);
    });
    $('f-proto').addEventListener('change', () => fetchPackets(true));
    $('packets').addEventListener('click', ev => {
      const row = ev.target.closest('tr[data-id]');
      if (row) showDetails(Number(row.dataset.id));
    });
    document.addEventListener('nta:status', ev => syncControls(ev.detail));
    syncMode(); loadInterfaces(); fetchPackets(true);
    timer = setInterval(fetchPackets, 1000);
  });
})();
