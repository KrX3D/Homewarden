// HB-RF-ETH (Homematic radio module over Ethernet) integration for Homewarden (beta).
//
// /sysinfo.json (no login) has the installed and the newest version; the device checks
// its own release repository (GitHub). With the admin password (credential setting
// password) the update runs on the device: POST /api/update/check, then
// /api/update/install; it downloads the firmware itself and restarts. Firmware builds
// without the update API (alexreinert's original) are notify only.

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function base(ctx) { return 'http://' + ctx.device.host; }

function sysinfo(ctx) {
  var r = ctx.http.request({ method: 'GET', url: base(ctx) + '/sysinfo.json', timeout: 15 });
  if (r.status !== 200 || !r.json || !r.json.sysInfo) throw new Error('No HB-RF-ETH answers at ' + ctx.device.host + ' (/sysinfo.json: HTTP ' + r.status + ').');
  return r.json.sysInfo;
}

function login(ctx) {
  var cred = ctx.secret('password');
  if (!cred) return '';
  var r = ctx.http.request({ method: 'POST', url: base(ctx) + '/login.json', body: { password: cred.secret }, timeout: 15 });
  if (r.status !== 200 || !r.json || !r.json.isAuthenticated) throw new Error('HB-RF-ETH refused the admin password.');
  return r.json.token;
}

function api(ctx, token, method, path, body) {
  var r = ctx.http.request({ method: method, url: base(ctx) + path, body: body, timeout: 20, headers: { Authorization: 'Token ' + token } });
  if (r.status === 404) return null; // firmware without the update API
  if (r.status === 401) throw new Error('HB-RF-ETH: not authorized (' + path + ').');
  if (r.status !== 200 || !r.json) throw new Error('HB-RF-ETH ' + method + ' ' + path + ': HTTP ' + r.status);
  return r.json.update || r.json;
}

// Pure, tested: component from sysinfo and (optional) the update API state.
function firmwareComponent(ctx, input) {
  var si = input.sysinfo || {}, up = input.update;
  var cur = String(si.currentVersion || ''), lat = String((up && up.latestVersion) || si.latestVersion || '');
  var newer = !!lat && lat !== 'n/a' && ctx.util.compareVersions(lat, cur) > 0;
  var c = { id: 'firmware', name: 'HB-RF-ETH firmware', group: 'os', installed: cur, available: newer ? lat : '', updateAvailable: newer,
    updatable: !!(up && up.installable && input.loggedIn), meta: { warning: 'reboots' } };
  if (up && up.repo) c.meta.summary = up.repo;
  if (up && up.releaseUrl) c.meta.changelog = up.releaseUrl;
  else if (up && up.repo && lat) c.meta.changelog = 'https://github.com/' + up.repo + '/releases/tag/v' + lat;
  if (!input.loggedIn) c.meta.note = 'Add the admin password in the integration setup to update from Homewarden.';
  else if (!up) c.meta.note = 'This firmware has no update API: update it in its web UI (Firmware, upload the .bin).';
  if (up && up.state === 'error' && up.error) c.meta.note = 'Last update check failed: ' + up.error;
  return { component: c };
}

function detect(ctx) {
  var si = sysinfo(ctx);
  var token = '', up = null;
  try {
    token = login(ctx);
    if (token) up = api(ctx, token, 'GET', '/api/update');
  } catch (e) { ctx.log(String(e.message || e)); }
  var comp = firmwareComponent(ctx, { sysinfo: si, update: up, loggedIn: !!token }).component;
  var facts = { version: si.currentVersion || '', serial: si.serial || '', radioModule: si.radioModuleType || '', connectedTo: si.rawUartRemoteAddress || '',
    memoryUsage: Math.round(si.memoryUsage || 0), cpuUsage: Math.round(si.cpuUsage || 0), resetReason: si.resetReason || '' };
  var warnings = [];
  if (si.ccuRestartRequired) warnings.push('ccu_restart_required');
  if (!si.rawUartRemoteAddress || si.rawUartRemoteAddress === '0.0.0.0') warnings.push('ccu_not_connected');
  if (warnings.length) facts.warnings = warnings;
  ctx.log('HB-RF-ETH ' + facts.version + (comp.updateAvailable ? ', ' + comp.available + ' available' : '') + (up ? ' (update API ' + up.state + ')' : '') + '.');
  return { facts: facts, components: [comp] };
}

function update(ctx, ids) {
  var token = login(ctx);
  if (!token) throw new Error('No admin password set in the integration setup.');
  var before = String(sysinfo(ctx).currentVersion || '');
  var st = api(ctx, token, 'POST', '/api/update/check');
  if (!st) throw new Error('This firmware has no update API.');
  var until = ctx.now() + 120;
  while (st.state === 'checking' && ctx.now() < until) { ctx.sleep(3000); st = api(ctx, token, 'GET', '/api/update'); }
  ctx.log('Update check: ' + st.state + ', latest ' + (st.latestVersion || '?'));
  if (st.state !== 'available' || !st.installable) throw new Error('Nothing to install (state ' + st.state + (st.error ? ': ' + st.error : '') + ').');
  st = api(ctx, token, 'POST', '/api/update/install');
  ctx.log('Installing ' + st.latestVersion + ' (the device downloads it and restarts).');
  until = ctx.now() + 10 * 60;
  while (ctx.now() < until) {
    ctx.sleep(10000);
    try {
      var v = String(sysinfo(ctx).currentVersion || '');
      if (v && v !== before) { ctx.log('Now on ' + v + '.'); return { version: v }; }
      var t = login(ctx);
      var s = api(ctx, t, 'GET', '/api/update');
      if (s && s.state === 'installing') ctx.log('Installing ' + (s.progress || 0) + '%');
      if (s && s.state === 'error') throw new Error('Update failed: ' + (s.error || 'unknown'));
    } catch (e) {
      if (/Update failed/.test(String(e.message || e))) throw e; // else restarting
    }
  }
  throw new Error('Still on ' + before + ' after 10 minutes.');
}
