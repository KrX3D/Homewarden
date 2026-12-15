// Synology DSM integration for Homewarden (beta). Notify only.
//
// DSM Web API (SYNO.API.Auth login with a DSM user, SYNO.DSM.Info, SYNO.Core.Package) gives
// the installed DSM and packages. The newest versions come from Synology's download
// center (www.synology.com/api/support/findDownloadInfo), the same list the website
// shows per model; it also has the .pat file. Older models (e.g. DS418j) are often not
// offered newer DSM versions in Control Panel, so the DSM row names the exact .pat and
// the manual update steps. Homewarden never installs DSM or packages itself.
// Storage health (SYNO.Storage.CGI.Storage) feeds metrics() and the warning
// syno_disk_problems; SYNO.Core.Hardware.PowerRecovery is checked for "Restore power
// automatically". Wake-on-LAN and the planned wake-up check are core features (device
// page, Automation card), since an offline NAS cannot run an integration call.

var sid = null;

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function base(ctx) {
  var https = setting(ctx, 'https', false);
  return (https ? 'https://' : 'http://') + ctx.device.host + ':' + setting(ctx, 'port', https ? 5001 : 5000) + '/webapi/entry.cgi';
}

function q(params) {
  var out = [];
  for (var k in params) out.push(k + '=' + encodeURIComponent(params[k]));
  return out.join('&');
}

var AUTH_ERRORS = { 400: 'wrong user name or password', 401: 'account disabled', 402: 'permission denied', 403: '2-step verification is on for this user (use a user without it)',
  404: '2-step verification code failed', 406: 'this user must enable 2-step verification', 407: 'blocked IP (DSM auto block)', 408: 'password expired', 409: 'password expired' };

function login(ctx) {
  var cred = ctx.secret('login');
  if (!cred) throw new Error('Synology needs a DSM user: add it in the integration setup.');
  var r = ctx.http.request({ method: 'GET', timeout: 20, insecure: true,
    url: base(ctx) + '?' + q({ api: 'SYNO.API.Auth', version: 6, method: 'login', account: cred.username || '', passwd: cred.secret, session: 'Homewarden', format: 'sid' }) });
  if (r.status !== 200 || !r.json) throw new Error('No DSM answers at ' + base(ctx) + ' (HTTP ' + r.status + '). Check port and HTTPS in the setup.');
  if (!r.json.success) {
    var code = r.json.error && r.json.error.code;
    throw new Error('DSM refused the login: ' + (AUTH_ERRORS[code] || ('error ' + code)) + '.');
  }
  sid = r.json.data.sid;
}

function api(ctx, name, version, method, extra) {
  if (!sid) login(ctx);
  var p = { api: name, version: version, method: method, _sid: sid };
  for (var k in (extra || {})) p[k] = extra[k];
  var r = ctx.http.request({ method: 'GET', timeout: 30, insecure: true, url: base(ctx) + '?' + q(p) });
  if (r.status !== 200 || !r.json) throw new Error('DSM ' + name + ': HTTP ' + r.status);
  if (!r.json.success) throw new Error('DSM ' + name + ': error ' + (r.json.error && r.json.error.code));
  return r.json.data;
}

// Pure, tested: "DSM 7.1.1-42962 Update 9" / "7.1.1-42962 Update 9" -> parts.
function parseDsmVersion(ctx, s) {
  var m = /(\d+)\.(\d+)(?:\.(\d+))?-(\d+)(?:\s+Update\s+(\d+))?/i.exec(String(s || ''));
  if (!m) return { ok: false };
  var micro = m[3] ? +m[3] : 0;
  return { ok: true, major: +m[1], minor: +m[2], micro: micro, build: +m[4], update: m[5] ? +m[5] : 0,
    text: m[1] + '.' + m[2] + (m[3] ? '.' + m[3] : '') + '-' + m[4] + (m[5] ? ' Update ' + m[5] : '') };
}

// Pure, tested: newest DSM from a download center answer for one major.minor.
function dsmRelease(ctx, info) {
  var groups = (((info || {}).system || {}).detail) || [];
  for (var i = 0; i < groups.length; i++) {
    var items = groups[i].items || [];
    for (var j = 0; j < items.length; j++) {
      var it = items[j];
      if (it.type !== 'DSM' && it.key !== 'DSM') continue;
      var v = String(it.build_ver || '') + '-' + it.build_num + (it.latest_nano ? ' Update ' + it.latest_nano : '');
      var notes = (it.notes || []).filter(function (n) { return n.label === 'release_notes'; })[0];
      return { ok: true, version: v, build: +it.build_num, update: +(it.latest_nano || 0), pat: ((it.files || [])[0] || {}).url || '',
        notes: notes ? 'https://www.synology.com/en-global' + notes.url : '', requiredVer: it.required_ver || '', requiredNum: +(it.required_num || 0) };
    }
  }
  return { ok: false };
}

// Pure, tested: package id -> {version, notes} from the download center.
function centerPackages(ctx, info) {
  var out = {};
  var groups = (((info || {}).packages || {}).detail) || [];
  groups.forEach(function (g) {
    (g.items || []).forEach(function (it) {
      if (!it.package || it.beta) return;
      var notes = (it.notes || []).filter(function (n) { return n.label === 'release_notes'; })[0];
      out[it.package] = { version: String(it.version || ''), name: it.dname || it.package, notes: notes ? 'https://www.synology.com/en-global' + notes.url : '' };
    });
  });
  return out;
}

// Pure, tested: is release r newer than the installed version i (parseDsmVersion)?
function dsmNewer(ctx, a) {
  var i = a.installed, r = a.release;
  if (!i.ok || !r.ok) return { newer: false };
  return { newer: r.build > i.build || (r.build === i.build && r.update > i.update) };
}

function num(v) { var n = Number(v); return isNaN(n) ? 0 : n; }

// Pure, tested: SYNO.Storage.CGI.Storage load_info -> metrics disks/smart and problems.
function storageHealth(ctx, data) {
  data = data || {};
  var out = { disks: [], smart: [], problems: [] };
  (data.volumes || []).forEach(function (v) {
    var total = num(v.size && v.size.total), used = num(v.size && v.size.used);
    var name = v.vol_path || v.display_name || v.id || 'volume';
    if (total > 0) out.disks.push({ mount: name, usedPct: Math.round(100 * used / total), sizeGB: Math.round(total / 1073741824) });
    if (v.status && v.status !== 'normal') out.problems.push(name + ' ' + v.status);
  });
  (data.disks || []).forEach(function (d) {
    var name = d.name || d.longName || d.id || 'disk';
    var smartOK = !d.smart_status || d.smart_status === 'normal' || d.smart_status === 'safe';
    var bad = (d.status && d.status !== 'normal') || !smartOK || d.exceed_bad_sector_thr || d.below_remain_life_thr;
    out.smart.push({ dev: name, model: String(d.model || '').trim(), healthy: !bad, tempC: d.temp !== undefined ? num(d.temp) : null });
    if (bad) {
      var why = [];
      if (d.status && d.status !== 'normal') why.push(d.status);
      if (!smartOK) why.push('SMART ' + d.smart_status);
      if (d.exceed_bad_sector_thr) why.push('bad sectors');
      if (d.below_remain_life_thr) why.push('worn out');
      out.problems.push(name + ': ' + why.join(', '));
    }
  });
  return out;
}

function storage(ctx) { return storageHealth(ctx, api(ctx, 'SYNO.Storage.CGI.Storage', 1, 'load_info')); }

// metrics(ctx): volumes as disks, drives as SMART rows, system temperature.
function metrics(ctx) {
  var st = storage(ctx);
  var out = { disks: st.disks, smart: st.smart, temps: [] };
  try {
    var info = api(ctx, 'SYNO.DSM.Info', 2, 'getinfo');
    if (info.temperature !== undefined) out.temps.push({ name: 'system', c: num(info.temperature) });
  } catch (e) {}
  return out;
}

function center(ctx, model, major, minor) {
  var r = ctx.http.request({ method: 'GET', timeout: 30,
    url: 'https://www.synology.com/api/support/findDownloadInfo?' + q({ lang: 'en-us', product: model, major: major, minor: minor }) });
  if (r.status !== 200 || !r.json || !r.json.success) throw new Error('Synology download center: HTTP ' + r.status);
  return r.json.info;
}

function detect(ctx) {
  var info = api(ctx, 'SYNO.DSM.Info', 2, 'getinfo');
  var model = String(info.model || '').replace(/^Synology\s+/, '');
  var cur = parseDsmVersion(ctx, info.version_string || '');
  var facts = { model: model, dsm: cur.text || info.version_string || '', serial: info.serial || '', temperature: info.temperature, uptime: info.uptime,
    temperatureWarning: !!info.temperature_warn };
  var dsm = { id: 'dsm', name: 'DSM', group: 'os', installed: cur.text || String(info.version_string || ''), available: '', updateAvailable: false, updatable: false,
    meta: { warning: 'reboots' } };
  var comps = [dsm];
  var pkgCenter = {};
  if (model && cur.ok) {
    try {
      var first = center(ctx, model, cur.major, cur.minor);
      pkgCenter = centerPackages(ctx, first);
      var newest = (first.pubVers || [])[0];
      var rel = dsmRelease(ctx, newest && (newest.major !== cur.major || newest.minor !== cur.minor) ? center(ctx, model, newest.major, newest.minor) : first);
      if (rel.ok) {
        if (rel.notes) dsm.meta.changelog = rel.notes;
        if (dsmNewer(ctx, { installed: cur, release: rel }).newer) {
          dsm.available = rel.version;
          dsm.updateAvailable = true;
          dsm.meta.note = 'Install by hand: 1. Back up (Hyper Backup). 2. Download ' + (rel.pat || 'the .pat for ' + model + ' from synology.com Download Center') +
            ' 3. Control Panel, Update & Restore, DSM Update, Manual DSM Update, pick the .pat. The NAS restarts. Control Panel may not offer this version itself.';
          if (rel.requiredNum && cur.build < rel.requiredNum) dsm.meta.note += ' This .pat needs at least DSM ' + rel.requiredVer + ' (build ' + rel.requiredNum + ') installed first.';
        }
      }
    } catch (e) { ctx.log(String(e.message || e)); }
  }
  try {
    var pk = api(ctx, 'SYNO.Core.Package', 2, 'list', { additional: '["status"]' });
    (pk.packages || []).forEach(function (p) {
      var c = pkgCenter[p.id];
      var newer = !!(c && c.version && ctx.util.compareVersions(c.version, String(p.version || '')) > 0);
      comps.push({ id: 'pkg:' + p.id, name: p.name || p.id, group: 'package', installed: String(p.version || ''), available: newer ? c.version : '',
        updateAvailable: newer, updatable: false,
        meta: { warning: 'restarts-services', changelog: c && c.notes ? c.notes : undefined, note: newer ? 'Update in Package Center (Installed, Update).' : undefined } });
    });
  } catch (e) { ctx.log('Packages: ' + (e.message || e)); }
  var warnings = [], details = {};
  try {
    var st = storage(ctx);
    facts.volumes = st.disks;
    facts.drives = st.smart.length;
    if (st.problems.length) { warnings.push('syno_disk_problems'); details.syno_disk_problems = st.problems.join('; '); }
  } catch (e) { ctx.log('Storage: ' + (e.message || e)); }
  if (setting(ctx, 'powerRecoveryCheck', true)) {
    try {
      var pr = api(ctx, 'SYNO.Core.Hardware.PowerRecovery', 1, 'get');
      facts.restorePower = !!pr.rc_power_config;
      if (!pr.rc_power_config) warnings.push('syno_power_recovery_off');
    } catch (e) { ctx.log('Power recovery: ' + (e.message || e)); }
  }
  if (warnings.length) { facts.warnings = warnings; facts.warningDetails = details; }
  ctx.log('Synology ' + (model || '?') + ', DSM ' + (dsm.installed || '?') + (dsm.updateAvailable ? ', newest ' + dsm.available : '') + '.');
  return { facts: facts, components: comps };
}
