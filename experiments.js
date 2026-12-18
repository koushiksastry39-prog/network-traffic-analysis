/* Experiments page: "Check my capture" buttons call /api/experiments/<id>/result. */
(() => {
  const { esc, api } = NTA;
  const LABELS = { pass: 'PASS - evidence found', partial: 'PARTIAL - some evidence missing', no_data: 'NO DATA - run the commands during a capture' };

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.check-btn').forEach(btn => btn.addEventListener('click', async () => {
      const box = btn.parentElement.querySelector('.check-result');
      try {
        const r = await api('/api/experiments/' + btn.dataset.id + '/result');
        box.innerHTML = '<span class="result-chip ' + r.status + '">' + esc(LABELS[r.status]) + '</span><ul class="checks">' +
          r.checks.map(c => '<li class="' + (c.ok ? 'ok' : '') + '">' + esc(c.label) + '</li>').join('') + '</ul>';
      } catch (e) { box.innerHTML = '<span class="notice error">' + esc(e.message) + '</span>'; }
    }));
  });
})();
