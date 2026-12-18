/* Dashboard: stat cards, pie chart, line chart, recent packets. Polls /api/stats. */
(() => {
  const { COLORS, ORDER, esc, api, badge, endpoint } = NTA;
  const CARDS = [['total', 'Total packets'], ['TCP', 'TCP'], ['UDP', 'UDP'], ['ICMP', 'ICMP'], ['DNS', 'DNS'],
                 ['ARP', 'ARP'], ['TLS', 'TLS'], ['HTTP', 'HTTP'], ['Other', 'Other']];
  let pie = null, line = null;

  function buildCards() {
    document.getElementById('cards').innerHTML = CARDS.map(([key, label]) =>
      '<div class="card stat"><div class="label">' +
      (key === 'total' ? '' : '<span class="swatch" style="background:' + COLORS[key] + '"></span>') +
      esc(label) + '</div><div class="value" id="card-' + key + '">0</div></div>').join('');
  }

  function buildCharts() {
    if (typeof Chart === 'undefined') {
      document.querySelectorAll('.chart-box').forEach(box => {
        box.innerHTML = '<p class="notice warn">Chart.js could not be loaded (no internet?). See README: "Offline Chart.js".</p>';
      });
      return;
    }
    Chart.defaults.color = '#9aa7b5';
    Chart.defaults.borderColor = '#2a3441';
    pie = new Chart(document.getElementById('pie'), {
      type: 'pie',
      data: { labels: ORDER, datasets: [{ data: ORDER.map(() => 0), backgroundColor: ORDER.map(k => COLORS[k]),
                                          borderColor: '#161b22', borderWidth: 2 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: '#e6edf3' } } } }
    });
    line = new Chart(document.getElementById('line'), {
      type: 'line',
      data: { labels: [], datasets: [{ label: 'Packets', data: [], borderColor: COLORS.TCP, backgroundColor: 'rgba(51,140,237,.15)',
                                       borderWidth: 2, pointRadius: 3, fill: true, tension: .25 }] },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
                 scales: { y: { beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'packets per interval' } } } }
    });
  }

  function render(stats) {
    document.getElementById('card-total').textContent = stats.total_captured;
    ORDER.forEach(k => { document.getElementById('card-' + k).textContent = stats.counts[k]; });
    document.getElementById('dash-hint').hidden = stats.retained > 0;
    document.getElementById('trunc-note').textContent = stats.total_captured > stats.retained
      ? 'Charts cover the latest ' + stats.retained + ' retained packets.' : '';
    if (pie) { pie.data.datasets[0].data = ORDER.map(k => stats.counts[k]); pie.update('none'); }
    if (line) {
      line.data.labels = stats.timeline.labels;
      line.data.datasets[0].data = stats.timeline.values;
      line.update('none');
      document.getElementById('bucket-note').textContent = stats.timeline.labels.length
        ? 'One point = ' + stats.timeline.bucket_seconds + ' second(s).' : '';
    }
    const rows = stats.recent.map(p =>
      '<tr><td>' + p.id + '</td><td class="mono">' + esc(p.time) + '</td><td class="mono">' + endpoint(p.src_ip, p.src_port) +
      '</td><td class="mono">' + endpoint(p.dst_ip, p.dst_port) + '</td><td>' + badge(p.protocol) +
      '</td><td class="num">' + p.length + '</td><td class="wrap">' + esc(p.info) + '</td></tr>');
    document.getElementById('recent').innerHTML = rows.join('') ||
      '<tr><td colspan="7" class="muted">Waiting for packets...</td></tr>';
  }

  async function tick() {
    try { render(await api('/api/stats')); } catch (e) { /* retry next tick */ }
  }

  document.addEventListener('DOMContentLoaded', () => {
    buildCards(); buildCharts(); tick(); setInterval(tick, 2000);
  });
})();
