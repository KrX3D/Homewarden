// ESPHome integration for Homewarden (beta). Notify only.
//
// The device is the ESPHome dashboard (Docker, LXC or pip; port 6052). GET /devices lists
// every configured node with deployed_version (firmware on the node, from its last
// connection) and current_version (the dashboard's ESPHome). A node whose firmware is
// older than the dashboard needs a recompile + OTA, which the dashboard does over a
// WebSocket; the sandbox has HTTP only, so Homewarden reports it and links the release
// notes. The dashboard itself is compared with the newest esphome/esphome release.
// Optional dashboard login (--username/--password): form POST /login, cookie
// "authenticated". The Home Assistant add-on (ingress) is not supported; HA shows its
// ESPHome update entities itself.

var cookie = '';

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function base(ctx) {
  return (setting(ctx, 'https', false) ? 'https://' : 'http://') + ctx.device.host + ':' + setting(ctx, 'port', 6052);
}

function login(ctx) {
  var cred = ctx.secret('login');
  if (!cred) throw new Error('The ESPHome dashboard asks for a login: add it in the integration setup.');
  var r = ctx.http.request({ method: 'POST', url: base(ctx) + '/login', noRedirect: true, timeout: 15, insecure: true,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'username=' + encodeURIComponent(cred.username || '') + '&password=' + encodeURIComponent(cred.secret) });
  var m = /authenticated=[^;\s]+/.exec((r.headers && r.headers['set-cookie']) || '');
  if (!m) throw new Error('The ESPHome dashboard refused the login (HTTP ' + r.status + ').');
  cookie = m[0];
}

function devices(ctx) {
  for (var i = 0; i < 2; i++) {
    var r = ctx.http.request({ method: 'GET', url: base(ctx) + '/devices', noRedirect: true, timeout: 20, insecure: true,
      headers: cookie ? { Cookie: cookie } : {} });
    if (r.status === 200 && r.json) return r.json;
    if ((r.status === 302 || r.status === 401 || r.status === 403) && i === 0) { login(ctx); continue; }
    throw new Error('No ESPHome dashboard answers at ' + base(ctx) + ' (HTTP ' + r.status + ').');
  }
}

function releaseUrl(v) { return 'https://github.com/esphome/esphome/releases/tag/' + v; }

// Pure, tested: /devices answer -> node components (skips nodes never flashed by it).
function nodeComponents(ctx, d) {
  var out = [];
  ((d || {}).configured || []).forEach(function (n) {
    var dep = String(n.deployed_version || ''), cur = String(n.current_version || '');
    if (!dep) return;
    var newer = !!cur && ctx.util.compareVersions(cur, dep) > 0;
    var name = n.friendly_name || n.name || n.configuration;
    out.push({ id: 'node:' + (n.name || n.configuration), name: name, group: 'plugin', installed: dep, available: newer ? cur : '',
      updateAvailable: newer, updatable: false,
      meta: { warning: 'reboots', summary: [n.target_platform, n.address].filter(function (x) { return x; }).join(' · '),
        changelog: newer ? releaseUrl(cur) : undefined,
        note: newer ? 'Install in the ESPHome dashboard (' + (n.configuration || name) + ', Install, Wirelessly): it compiles and flashes the node over the air.' : undefined } });
  });
  out.sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });
  return { components: out, version: (((d || {}).configured || [])[0] || {}).current_version || '' };
}

function detect(ctx) {
  var d = devices(ctx);
  var nodes = nodeComponents(ctx, d);
  var app = { id: 'dashboard', name: 'ESPHome dashboard', group: 'app', installed: nodes.version, available: '', updateAvailable: false, updatable: false,
    meta: { note: 'Update the dashboard where it runs (Docker image, LXC/pip), then reinstall the nodes.' } };
  if (setting(ctx, 'releaseCheck', true)) {
    try {
      var r = ctx.http.request({ method: 'GET', url: 'https://api.github.com/repos/esphome/esphome/releases/latest', timeout: 20,
        headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Homewarden' } });
      var v = r.status === 200 && r.json ? String(r.json.tag_name || '') : '';
      if (v) {
        app.meta.changelog = releaseUrl(v);
        if (nodes.version && ctx.util.compareVersions(v, nodes.version) > 0) {
          app.available = v; app.updateAvailable = true;
          app.meta.releasedAt = Math.floor(Date.parse(r.json.published_at || '') / 1000) || undefined;
        }
      }
    } catch (e) { ctx.log('Release check: ' + (e.message || e)); }
  }
  var cfg = (d.configured || []).length;
  ctx.log('ESPHome ' + (nodes.version || '?') + ', ' + cfg + ' nodes, ' + nodes.components.filter(function (c) { return c.updateAvailable; }).length + ' behind.');
  return { facts: { version: nodes.version, nodes: cfg, importable: (d.importable || []).length },
    components: (nodes.version ? [app] : []).concat(nodes.components) };
}
