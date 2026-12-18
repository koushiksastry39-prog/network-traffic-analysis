/* Protocol analysis page: tabs + generic renderer for /api/protocols/<name>. */
(() => {
  const { esc, api, tableHtml } = NTA;
  let current = document.querySelector('.tab.active').dataset.tab;

  function activate(name) {
    current = name;
    document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
    document.querySelectorAll('.panel').forEach(p => { p.hidden = p.dataset.panel !== name; });
    load();
  }

  async function load() {
    const name = current;
    try {
      const data = await api('/api/protocols/' + name);
      document.querySelector('[data-summary="' + name + '"]').innerHTML = data.summary.map(s =>
        '<div class="card stat"><div class="label">' + esc(s.label) + '</div><div class="value">' + esc(s.value) + '</div></div>').join('');
      document.querySelector('[data-tables="' + name + '"]').innerHTML = data.tables.map(t =>
        '<h3 style="margin-top:14px">' + esc(t.title) + '</h3>' + tableHtml(t)).join('') +
        (data.note ? '<p class="notice warn" style="margin-top:12px">' + esc(data.note) + '</p>' : '');
    } catch (e) {
      document.querySelector('[data-tables="' + name + '"]').innerHTML = '<p class="notice error">' + esc(e.message) + '</p>';
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => activate(t.dataset.tab)));
    const wanted = location.hash.replace('#', '');
    if (wanted && document.querySelector('.tab[data-tab="' + wanted + '"]')) activate(wanted); else load();
    setInterval(load, 3000);
  });
})();
