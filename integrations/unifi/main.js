// UniFi Network integration for Homewarden (beta).
//
// Uses the controller's classic API (stat/device, cmd/devmgr). On UniFi OS consoles it
// lives under /proxy/network. Auth: an API key (X-API-KEY, Network 9.0+) or a local
// account (login sets a TOKEN cookie; changes also need the X-CSRF-Token it returns).

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function root(ctx) {
  return 'https://' + ctx.device.host + ':' + setting(ctx, 'port', 443);
}

function apiBase(ctx) {
  return root(ctx) + (setting(ctx, 'unifiOS', true) ? '/proxy/network' : '') + '/api/s/' + encodeURIComponent(setting(ctx, 'site', 'default'));
}

var session = null; // {cookie, csrf} for this call

function authHeaders(ctx) {
  var key = ctx.secret('apiKey');
  if (key) return { 'X-API-KEY': key.secret, Accept: 'application/json' };
  if (session) {
    var h = { Cookie: session.cookie, Accept: 'application/json' };
    if (session.csrf) h['X-CSRF-Token'] = session.csrf;
    return h;
  }
  var login = ctx.secret('login');
  if (!login) throw new Error('Set an API key or a login in the Integration card.');
  var path = setting(ctx, 'unifiOS', true) ? '/api/auth/login' : '/api/login';
  var r = ctx.http.request({ method: 'POST', url: root(ctx) + path, body: { username: login.username, password: login.secret, remember: false },
    insecure: !!setting(ctx, 'insecure', true), timeout: 30 });
  if (r.status === 401 || r.status === 403 || r.status === 400) throw new Error('UniFi refused the login. Use a local account without 2FA.');
  if (r.status >= 300) throw new Error('UniFi login: HTTP ' + r.status);
  var setCookie = r.headers['set-cookie'] || '';
  var m = /(TOKEN|unifises)=[^;]+/.exec(setCookie);
  if (!m) throw new Error('UniFi login gave no session cookie.');
  session = { cookie: m[0], csrf: r.headers['x-csrf-token'] || r.headers['x-updated-csrf-token'] || '' };
  return authHeaders(ctx);
}

function call(ctx, method, path, body) {
  var r;
  try {
    r = ctx.http.request({ method: method, url: apiBase(ctx) + path, body: body, headers: authHeaders(ctx),
      insecure: !!setting(ctx, 'insecure', true), timeout: 60 });
  } catch (e) {
    var msg = String(e && e.message || e);
    if (/refused|no such host|timeout|unreachable|no route/i.test(msg)) {
      throw new Error('No UniFi console answers at ' + apiBase(ctx) + ' (' + msg.replace(/^.*: /, '') + '). ' +
        'Pick UniFi Network only on the console itself (UDM, UCG, Cloud Key, or the host of a self-hosted controller). ' +
        'Other devices get their network details (switch port, access point, signal) from it automatically.');
    }
    throw e;
  }
  if (r.status === 401) throw new Error('UniFi refused the credentials (HTTP 401).');
  if (r.status === 404) throw new Error('UniFi API not found at ' + apiBase(ctx) + '. Check UniFi OS console, port and site.');
  if (r.status >= 400) throw new Error('UniFi ' + method + ' ' + path + ': HTTP ' + r.status);
  if (!r.json || (r.json.meta && r.json.meta.rc && r.json.meta.rc !== 'ok')) throw new Error('UniFi: ' + ((r.json && r.json.meta && r.json.meta.msg) || 'unexpected answer'));
  return r.json.data || [];
}

var TYPES = { uap: 'access point', usw: 'switch', ugw: 'gateway', udm: 'gateway', uxg: 'gateway', ucg: 'gateway', uck: 'cloud key', ubb: 'bridge', uph: 'phone' };

// ---- releases from community.ui.com (public GraphQL, the API behind its Releases page)

var COMMUNITY = 'https://community.svc.ui.com/';

function communityReleases(ctx, args) {
  var r = ctx.http.request({ method: 'POST', url: COMMUNITY, timeout: 20, headers: { 'Content-Type': 'application/json' },
    body: { query: '{ releases(' + args + ') { items { id title version stage slug createdAt } } }' } });
  if (r.status !== 200 || !r.json || !r.json.data || !r.json.data.releases) throw new Error('community.ui.com: HTTP ' + r.status);
  return r.json.data.releases.items || [];
}

function releaseURL(rel) { return 'https://community.ui.com/releases/' + rel.slug + '/' + rel.id; }

// Pure, tested: the newest Network application release of the wanted stage
// (GA, or RC = GA and RC). Other products share the tag and are skipped.
function pickNetworkRelease(ctx, input) {
  var stages = input.channel === 'RC' ? { GA: 1, RC: 1 } : { GA: 1 };
  var best = null;
  (input.items || []).forEach(function (r) {
    if (r.title !== 'UniFi Network Application' || !stages[r.stage] || !/^\d+(\.\d+)+$/.test(r.version || '')) return;
    if (!best || ctx.util.compareVersions(r.version, best.version) > 0) best = r;
  });
  return { release: best };
}

// Pure, tested: the release notes entry of a firmware version ("6.7.63.17512" is
// release "6.7.63"), preferring a title that names the model family.
function matchFirmwareRelease(ctx, input) {
  var v = String(input.version || '');
  var hit = null;
  (input.items || []).forEach(function (r) {
    if (!r.version || !(v === r.version || v.indexOf(r.version + '.') === 0 || v.indexOf(r.version + '+') === 0)) return;
    if (!hit || (input.model && r.title.indexOf(input.model) >= 0)) hit = r;
  });
  return { release: hit };
}

function detect(ctx) {
  var sys = (call(ctx, 'GET', '/stat/sysinfo') || [])[0] || {};
  var devs = call(ctx, 'GET', '/stat/device');
  var comps = [];
  var channel = setting(ctx, 'releaseCheck', 'GA');
  var app = { id: 'network-app', name: 'UniFi Network application', group: 'app', installed: sys.version || '',
    available: sys.update_available ? 'newer version' : '', updateAvailable: !!sys.update_available, updatable: false,
    meta: { note: 'Notify only: update it in UniFi OS, Settings, Control Plane, Updates (or Applications). Read the release notes first; major versions can change the firewall model.' } };
  if (channel !== 'off') {
    try {
      var rel = pickNetworkRelease(ctx, { channel: channel, items: communityReleases(ctx, 'limit: 25, tags: ["unifi-network"]') }).release;
      if (rel) {
        app.meta.changelog = releaseURL(rel);
        if (app.installed && ctx.util.compareVersions(rel.version, app.installed) > 0) {
          app.available = rel.version;
          app.updateAvailable = true;
          app.meta.releasedAt = Math.floor(Date.parse(String(rel.createdAt).replace(/\.\d+Z$/, 'Z')) / 1000) || undefined;
          if (rel.stage !== 'GA') app.meta.summary = 'release candidate';
        }
      }
    } catch (e) { ctx.log('Network application release check: ' + (e.message || e)); }
  }
  comps.push(app);
  var notes = {};
  var offline = 0;
  devs.forEach(function (d) {
    var up = !!d.upgradable;
    if (d.state !== 1) offline++;
    comps.push({
      id: 'dev:' + d.mac, name: (d.name || d.model || d.mac) + ' (' + (TYPES[d.type] || d.type || 'device') + ')', group: 'firmware',
      installed: d.version || '', available: up ? (d.upgrade_to_firmware || 'newer firmware') : '', updateAvailable: up,
      updatable: up && d.state === 1,
      meta: { warning: d.type === 'udm' || d.type === 'uxg' || d.type === 'ugw' || d.type === 'ucg' ? 'restarts-host' : 'reboots', model: d.model, ip: d.ip, state: d.state }
    });
    // Release notes link for the offered firmware, one lookup per version.
    if (up && d.upgrade_to_firmware && channel !== 'off') {
      var v = d.upgrade_to_firmware;
      if (notes[v] === undefined) {
        try {
          var short = (/^\d+\.\d+\.\d+/.exec(v) || [v])[0];
          notes[v] = matchFirmwareRelease(ctx, { version: v, items: communityReleases(ctx, 'limit: 10, searchTerm: ' + JSON.stringify(short)) }).release;
        } catch (e) { notes[v] = null; ctx.log('Firmware release notes ' + v + ': ' + (e.message || e)); }
      }
      if (notes[v]) comps[comps.length - 1].meta.changelog = releaseURL(notes[v]);
    }
  });
  var facts = { networkApp: sys.version || '', site: setting(ctx, 'site', 'default'), devices: devs.length, offlineDevices: offline };
  var warnings = [];
  if (offline) warnings.push('unifi_offline');
  // Internet: WAN state and the gateway's last speed test (overview "Internet" tile).
  try {
    var health = call(ctx, 'GET', '/stat/health') || [];
    var wan = health.filter(function (h) { return h.subsystem === 'wan'; })[0];
    var www = health.filter(function (h) { return h.subsystem === 'www'; })[0];
    if (wan || www) {
      facts.wan = { status: (wan && wan.status) || (www && www.status) || '', ip: (wan && wan.wan_ip) || '', isp: (wan && (wan.isp_name || wan.isp_organization)) || '',
        latency: www ? www.latency || null : null, down: www ? www.xput_down || null : null, up: www ? www.xput_up || null : null,
        speedtestAt: www ? www.speedtest_lastrun || null : null, uptime: www ? www.uptime || null : null };
      if (wan && wan.status && wan.status !== 'ok') warnings.push('wan_down');
    }
  } catch (e) { ctx.log('WAN state: ' + (e.message || e)); }
  // Known clients not seen for N days (read only; UniFi keeps every client it ever saw).
  var staleDays = Number(setting(ctx, 'staleClientDays', 30));
  if (staleDays > 0) {
    try {
      var st = staleClients(ctx, { users: call(ctx, 'GET', '/rest/user') || [], now: ctx.now(), days: staleDays });
      facts.knownClients = st.total;
      facts.staleClients = st.stale;
      facts.staleClientDays = staleDays;
      if (st.stale) ctx.log(st.stale + ' of ' + st.total + ' known clients not seen for ' + staleDays + ' days (' + st.named + ' of them named).');
    } catch (e) { ctx.log('Known clients: ' + (e.message || e)); }
  }
  if (warnings.length) facts.warnings = warnings;
  ctx.log('UniFi Network ' + (sys.version || '?') + ', ' + devs.length + ' devices, ' + comps.filter(function (c) { return c.updateAvailable; }).length + ' updates.');
  return { facts: facts, components: comps };
}

// Pure, tested: known clients (/rest/user) whose last_seen (unix seconds) is older than
// `days`. Clients without last_seen are not counted as stale.
function staleClients(ctx, input) {
  var limit = (input.now || 0) - (input.days || 0) * 86400;
  var out = { total: 0, stale: 0, named: 0 };
  (input.users || []).forEach(function (u) {
    out.total++;
    if (u.last_seen && u.last_seen < limit) {
      out.stale++;
      if (u.name) out.named++;
    }
  });
  return out;
}

// Network details for one client, shown in the Network card of the matching device.
function networkOf(c, names) {
  var n = { source: 'UniFi', via: c.is_wired ? 'wired' : 'wifi', ip: c.ip || '', mac: c.mac,
    network: c.network || '', vlan: c.vlan || null, uptime: c.uptime || null, lastSeen: c.last_seen || null,
    alias: c.name || '', hostname: c.hostname || '' };
  if (c.is_wired) {
    n.uplink = names[c.sw_mac] || c.sw_mac || '';
    n.port = c.sw_port || null;
  } else {
    n.uplink = names[c.ap_mac] || c.ap_mac || '';
    n.ssid = c.essid || '';
    n.signal = c.signal || c.rssi || null;
    n.channel = c.channel || null;
    n.radio = c.radio_proto || '';
    if (c.tx_rate) n.txMbps = Math.round(c.tx_rate / 1000);
    if (c.rx_rate) n.rxMbps = Math.round(c.rx_rate / 1000);
  }
  return n;
}

// Names given in UniFi stick to a MAC. Containers on a macvlan/br0 network get a new
// random MAC when they are recreated, so the connected client has no name while the
// old, now offline record still has it. Known clients (/rest/user) with a name are
// matched by their fixed IP, else by their last IP when that record is not online.
function aliasesByIP(ctx, sta) {
  var online = {};
  sta.forEach(function (c) { online[c.mac] = true; });
  var users = [];
  try { users = call(ctx, 'GET', '/rest/user'); } catch (e) { return {}; }
  var fixed = {}, last = {};
  users.forEach(function (u) {
    if (!u.name) return;
    if (u.use_fixedip && u.fixed_ip) fixed[u.fixed_ip] = u.name;
    else if (u.last_ip && !online[u.mac] && !last[u.last_ip]) last[u.last_ip] = u.name;
  });
  var out = {};
  Object.keys(last).forEach(function (ip) { out[ip] = last[ip]; });
  Object.keys(fixed).forEach(function (ip) { out[ip] = fixed[ip]; });
  return out;
}

function discover(ctx) {
  var devs = call(ctx, 'GET', '/stat/device');
  var names = {};
  devs.forEach(function (d) { names[d.mac] = d.name || d.model || d.mac; });
  var out = devs.map(function (d) {
    return { externalId: 'dev:' + d.mac, name: d.name || d.model || d.mac, host: d.ip || '', mac: d.mac, kind: 'generic',
      state: d.state === 1 ? 'running' : 'stopped', group: 'UniFi' };
  });
  // Clients always feed the Network card of devices Homewarden already has; with
  // importClients they also land in the inbox.
  var importClients = !!setting(ctx, 'importClients', false);
  var sta = call(ctx, 'GET', '/stat/sta');
  var alias = aliasesByIP(ctx, sta);
  sta.forEach(function (c) {
    out.push({ externalId: 'client:' + c.mac, name: c.name || alias[c.ip] || c.hostname || c.oui || c.mac, host: c.ip || '', mac: c.mac, kind: 'generic',
      state: 'running', group: 'Clients', enrichOnly: !importClients, network: networkOf(c, names),
      presence: c.ip ? { reach: { method: 'ping' }, ready: { method: 'none' }, settleSeconds: 0, intervalSeconds: 60 } : null });
  });
  return out;
}

var GATEWAY = /^(udm|uxg|ugw|ucg)$/;

// Hops from the gateway, following each device's uplink. Upgrading the deepest devices
// first means a device never loses its own path to the controller while it waits.
function depth(d, byMac) {
  var n = 0, cur = d, seen = {};
  while (cur && cur.uplink && cur.uplink.uplink_mac && !seen[cur.mac] && n < 20) {
    seen[cur.mac] = true;
    cur = byMac[cur.uplink.uplink_mac];
    n++;
  }
  return n;
}

// Waits until the device is online again with a firmware other than `before`.
function waitBack(ctx, mac, before, minutes) {
  var until = ctx.now() + minutes * 60;
  while (ctx.now() < until) {
    ctx.sleep(10000);
    var now;
    try { now = call(ctx, 'GET', '/stat/device'); } catch (e) { continue; } // the gateway (and the controller on it) may be rebooting
    var d = now.filter(function (x) { return x.mac === mac; })[0];
    if (d && d.state === 1 && d.version !== before) return d.version;
  }
  return '';
}

// One device at a time: upgrading everything at once takes Wi-Fi and the switches down
// together. Edge devices first, gateways last; stops at the first device that does not
// come back, so a bad firmware does not reach the rest.
function update(ctx, ids) {
  var all = ids.indexOf('*') >= 0;
  var devs = call(ctx, 'GET', '/stat/device');
  var byMac = {};
  devs.forEach(function (d) { byMac[d.mac] = d; });
  var targets = devs.filter(function (d) { return d.upgradable && d.state === 1 && (all || ids.indexOf('dev:' + d.mac) >= 0); });
  if (!targets.length) { ctx.log('Nothing to upgrade.'); return { upgraded: 0 }; }
  targets.sort(function (a, b) {
    return ((GATEWAY.test(a.type) ? 1 : 0) - (GATEWAY.test(b.type) ? 1 : 0)) || (depth(b, byMac) - depth(a, byMac));
  });
  var done = 0;
  targets.forEach(function (d, i) {
    var name = d.name || d.model || d.mac;
    ctx.log('(' + (i + 1) + '/' + targets.length + ') Upgrading ' + name + ' ' + d.version + ' -> ' + (d.upgrade_to_firmware || 'newest'));
    call(ctx, 'POST', '/cmd/devmgr', { cmd: 'upgrade', mac: d.mac });
    var v = waitBack(ctx, d.mac, d.version, 15);
    if (!v) {
      var rest = targets.slice(i + 1).map(function (x) { return x.name || x.mac; });
      throw new Error(name + ' did not come back with new firmware within 15 minutes; check it in UniFi.' +
        (rest.length ? ' Not started: ' + rest.join(', ') + '.' : ''));
    }
    ctx.log('  ' + name + ' is back on ' + v);
    done++;
  });
  return { upgraded: done };
}
