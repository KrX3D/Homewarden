// NanoKVM (Sipeed) integration for Homewarden (beta).
//
// Web API of the NanoKVM application: POST /api/auth/login {username, password}, the
// password encrypted like the web UI does (CryptoJS AES with the key from its frontend,
// ctx.util.opensslAES); the session is the cookie the login sets (nano-kvm-token).
// GET /api/application/version -> {code, data: {current, latest}} is the device's own
// update check; POST /api/application/update installs it (the app restarts).

var UI_KEY = 'nanokvm-sipeed-2024'; // public, in the NanoKVM web UI (encrypt.js)
var cookie = null;

function base(ctx) { return 'http://' + ctx.device.host; }

function login(ctx) {
  var cred = ctx.secret('login');
  if (!cred) throw new Error('NanoKVM needs a login: add it in the integration setup.');
  var pw = encodeURIComponent(ctx.util.opensslAES(cred.secret, UI_KEY));
  var r = ctx.http.request({ method: 'POST', url: base(ctx) + '/api/auth/login', timeout: 15,
    body: { username: cred.username || 'admin', password: pw } });
  var res = loginResult(ctx, { status: r.status, json: r.json, setCookie: r.headers ? r.headers['set-cookie'] : '' });
  if (res.error) throw new Error(res.error);
  cookie = res.cookie;
}

// Pure, tested: login answer -> {cookie} or {error}.
function loginResult(ctx, r) {
  var j = r.json || {};
  if (r.status !== 200) return { error: 'NanoKVM login: HTTP ' + r.status + '.' };
  if (j.code !== 0) {
    var why = { '-2': 'wrong user name or password', '-4': 'login is locked for all users', '-5': 'this user is locked (too many tries)' }[String(j.code)];
    return { error: 'NanoKVM refused the login: ' + (why || j.msg || ('code ' + j.code)) + '.' };
  }
  var sc = String(r.setCookie || '');
  var m = /nano-kvm-token=[^;,\s]+/.exec(sc);
  if (m) return { cookie: m[0] };
  if (j.data && j.data.token) return { cookie: 'nano-kvm-token=' + j.data.token };
  return { error: 'NanoKVM login gave no session token.' };
}

function api(ctx, method, path, timeout) {
  if (!cookie) login(ctx);
  var r = ctx.http.request({ method: method, url: base(ctx) + path, timeout: timeout || 20, headers: { Cookie: cookie } });
  if (r.status === 401) { cookie = null; login(ctx); r = ctx.http.request({ method: method, url: base(ctx) + path, timeout: timeout || 20, headers: { Cookie: cookie } }); }
  if (r.status !== 200 || !r.json) throw new Error('NanoKVM ' + path + ': HTTP ' + r.status);
  if (r.json.code !== 0) throw new Error('NanoKVM ' + path + ': ' + (r.json.msg || ('code ' + r.json.code)));
  return r.json.data;
}

// Pure, tested: version answer -> component.
function appComponent(ctx, v) {
  v = v || {};
  var cur = String(v.current || ''), lat = String(v.latest || '');
  var newer = !!lat && !!cur && ctx.util.compareVersions(lat, cur) > 0;
  return { component: { id: 'application', name: 'NanoKVM application', group: 'app', installed: cur, available: newer ? lat : '',
    updateAvailable: newer, updatable: true,
    meta: { warning: 'restarts-services', changelog: 'https://github.com/sipeed/NanoKVM/releases' + (newer ? '/tag/v' + lat.replace(/^v/, '') : ''),
      note: 'Restarts the NanoKVM application (remote screens disconnect for a moment); the host it is attached to keeps running.' } } };
}

function detect(ctx) {
  var r = ctx.http.request({ method: 'GET', url: base(ctx) + '/api/application/version', timeout: 15 });
  if (r.status !== 401 && r.status !== 200) throw new Error('No NanoKVM answers at ' + ctx.device.host + ' (HTTP ' + r.status + ').');
  var v = api(ctx, 'GET', '/api/application/version', 30);
  var facts = { version: v.current || '' };
  try {
    var info = api(ctx, 'GET', '/api/vm/info');
    if (info && typeof info === 'object') {
      ['ip', 'mac', 'image', 'application', 'deviceKey'].forEach(function (k) { if (info[k] && k !== 'deviceKey') facts[k] = info[k]; });
    }
  } catch (e) { ctx.log('vm/info: ' + (e.message || e)); }
  ctx.log('NanoKVM application ' + (v.current || '?') + ', newest ' + (v.latest || '?') + '.');
  return { facts: facts, components: [appComponent(ctx, v).component] };
}

function update(ctx, ids) {
  var before = api(ctx, 'GET', '/api/application/version', 30);
  if (!before.latest || ctx.util.compareVersions(before.latest, before.current) <= 0) { ctx.log('Already on ' + before.current + '.'); return {}; }
  ctx.log('Updating NanoKVM application ' + before.current + ' -> ' + before.latest + '.');
  try { api(ctx, 'POST', '/api/application/update', 900); } catch (e) { ctx.log('Update call: ' + (e.message || e) + ' (the app restarts, checking the version).'); }
  var deadline = ctx.now() + 15 * 60;
  while (ctx.now() < deadline) {
    ctx.sleep(15000);
    try {
      cookie = null;
      var v = api(ctx, 'GET', '/api/application/version', 30);
      if (v.current && ctx.util.compareVersions(v.current, before.current) > 0) { ctx.log('Now on ' + v.current + '.'); return { version: v.current }; }
    } catch (e) { /* restarting */ }
  }
  throw new Error('Still on ' + before.current + ' after 15 minutes (check Settings, Update in the NanoKVM web UI).');
}
