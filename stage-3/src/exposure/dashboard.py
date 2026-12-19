"""Dashboard HTML page (spec stage-2, "Dashboard").

Served by GET /dashboard with no token. It loads nothing from any other
host. It exposes the data-testid attributes required by the spec. The page
reads the fleet through GET /_test/fleet?ecosystem=<e> using the token the
operator typed; a wrong token surfaces a message in dashboard-error and
shows no fleet.
"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure — Operations Dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; background:#0f172a; color:#e2e8f0; }
  header { padding:14px 20px; background:#1e293b; display:flex; gap:10px; align-items:center; }
  header h1 { font-size:18px; margin:0; }
  main { padding:20px; }
  .controls { display:flex; gap:8px; align-items:center; margin-bottom:16px; flex-wrap:wrap; }
  input[type=text], select, button {
    background:#0b1220; color:#e2e8f0; border:1px solid #334155;
    border-radius:6px; padding:8px 10px; font-size:14px;
  }
  button { cursor:pointer; background:#2563eb; color:#fff; }
  button:hover { background:#1d4ed8; }
  #dashboard-error {
    display:none; background:#7f1d1d; color:#fecaca; border:1px solid #b91c1c;
    border-radius:6px; padding:10px 12px; margin-bottom:16px;
  }
  .summary { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:20px; }
  .card { background:#1e293b; border:1px solid #334155; border-radius:8px;
          padding:12px 16px; min-width:120px; }
  .card .label { font-size:12px; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }
  .card .value { font-size:24px; font-weight:600; margin-top:4px; }
  table { border-collapse:collapse; width:100%; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #1e293b; font-size:14px; }
  th { color:#94a3b8; font-weight:500; }
  .state { font-weight:600; }
  .state.exploited { color:#f87171; }
  .state.overdue { color:#fbbf24; }
  .state.open { color:#34d399; }
</style>
</head>
<body>
<header><h1>Exposure — Operations Dashboard</h1></header>
<main>
  <div class="controls">
    <input type="text" data-testid="dashboard-token" placeholder="ops token" autocomplete="off">
    <select data-testid="exposures-ecosystem">
      <option value="">all ecosystems</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
    <button data-testid="dashboard-open">Open</button>
    <button data-testid="dashboard-refresh">Refresh</button>
  </div>

  <div id="dashboard-error" data-testid="dashboard-error"></div>

  <section id="fleet" style="display:none">
    <div class="summary">
      <div class="card"><div class="label">Day</div><div class="value" data-testid="summary-day">–</div></div>
      <div class="card"><div class="label">Open exposures</div><div class="value" data-testid="summary-open-exposures">–</div></div>
      <div class="card"><div class="label">Overdue</div><div class="value" data-testid="summary-overdue">–</div></div>
      <div class="card"><div class="label">Exploited open</div><div class="value" data-testid="summary-exploited-open">–</div></div>
      <div class="card"><div class="label">Risk</div><div class="value" data-testid="summary-risk">–</div></div>
    </div>
    <div data-testid="exposures">
      <table id="exposures-table">
        <thead><tr><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </section>
</main>
<script>
(function () {
  var tokenEl = document.querySelector('[data-testid="dashboard-token"]');
  var ecoEl = document.querySelector('[data-testid="exposures-ecosystem"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var errEl = document.querySelector('[data-testid="dashboard-error"]');
  var fleetEl = document.getElementById('fleet');
  var tbody = document.querySelector('#exposures-table tbody');

  function setError(msg) {
    errEl.textContent = msg;
    errEl.style.display = 'block';
  }
  function clearError() {
    errEl.textContent = '';
    errEl.style.display = 'none';
  }

  function render(data) {
    fleetEl.style.display = 'block';
    document.querySelector('[data-testid="summary-day"]').textContent = data.summary.day;
    document.querySelector('[data-testid="summary-open-exposures"]').textContent = data.summary.open_exposures;
    document.querySelector('[data-testid="summary-overdue"]').textContent = data.summary.overdue;
    document.querySelector('[data-testid="summary-exploited-open"]').textContent = data.summary.exploited_open;
    document.querySelector('[data-testid="summary-risk"]').textContent = data.summary.risk;
    tbody.innerHTML = '';
    for (var i = 0; i < data.exposures.length; i++) {
      var e = data.exposures[i];
      var key = e.deployment_id + '/' + e.advisory_id;
      var tr = document.createElement('tr');
      tr.setAttribute('data-testid', 'exposure-' + key);
      function cell(testid, text) {
        var td = document.createElement('td');
        td.setAttribute('data-testid', testid);
        td.textContent = text;
        return td;
      }
      tr.appendChild(cell('exposure-' + key + '-package', e.ecosystem + ' ' + e.package));
      tr.appendChild(cell('exposure-' + key + '-version', e.version));
      tr.appendChild(cell('exposure-' + key + '-due', String(e.fix_by)));
      var st = cell('exposure-' + key + '-state', e.state);
      st.className = 'state ' + e.state;
      tr.appendChild(st);
      tbody.appendChild(tr);
    }
  }

  function load() {
    var token = tokenEl.value;
    var eco = ecoEl.value;
    var url = '/_test/fleet' + (eco ? '?ecosystem=' + encodeURIComponent(eco) : '');
    fetch(url, { headers: { 'Authorization': 'Bearer ' + token } })
      .then(function (r) {
        if (r.status === 401) {
          fleetEl.style.display = 'none';
          setError('The token is not the ops token.');
          return null;
        }
        if (!r.ok) { throw new Error('status ' + r.status); }
        return r.json();
      })
      .then(function (data) {
        if (data) { clearError(); render(data); }
      })
      .catch(function () {
        fleetEl.style.display = 'none';
        setError('Could not read the fleet.');
      });
  }

  openBtn.addEventListener('click', load);
  refreshBtn.addEventListener('click', load);
})();
</script>
</body>
</html>
"""
