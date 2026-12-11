// Tasmota integration for Homewarden (beta).
//
// Status 0 over the HTTP command API (/cm), optional web password. The firmware is
// compared with the newest release of arendst/Tasmota (or releaseRepo). An update runs
// "Upgrade 1": the device downloads the image from its own OtaUrl and restarts. Only
// offered when OtaUrl is an http(s) URL; builds with a note there instead (e.g. a
// custom SML build that must not be replaced) stay notify only.

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function cmnd(ctx, command, timeout) {
  var q = 'cmnd=' + encodeURIComponent(command);
  var cred = ctx.secret('password');
  if (cred) q += '&user=' + encodeURIComponent(cred.username || 'admin') + '&password=' + encodeURIComponent(cred.secret);
  var r = ctx.http.request({ method: 'GET', url: 'http://' + ctx.device.host + '/cm?' + q, timeout: timeout || 15 });
  if (r.status === 401 || (r.json && r.json.WARNING)) throw new Error('Tasmota needs the web password: add it in the integration setup.');
  if (r.status !== 200 || !r.json) throw new Error('No Tasmota answers at ' + ctx.device.host + ' (HTTP ' + r.status + ').');
  return r.json;
}

// Pure, tested: "15.3.0(bitShake)" -> {version, variant}; OtaUrl usable for Upgrade 1.
function parseFirmware(ctx, input) {
  var m = /^([\d.]+)(?:\(([^)]*)\))?/.exec(String(input.version || ''));
  var ota = String(input.otaUrl || '').trim();
  return { version: m ? m[1] : String(input.version || ''), variant: m && m[2] ? m[2] : '', otaOk: /^https?:\/\/\S+$/i.test(ota) };
}

function latest(ctx) {
  var repo = setting(ctx, 'releaseRepo', 'arendst/Tasmota');
  var r = ctx.http.request({ method: 'GET', url: 'https://api.github.com/repos/' + repo + '/releases/latest', timeout: 20,
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Homewarden' } });
  if (r.status !== 200 || !r.json) throw new Error('GitHub ' + repo + ': HTTP ' + r.status);
  return r.json;
}

function detect(ctx) {
  var s = cmnd(ctx, 'Status 0');
  var fwr = s.StatusFWR || {}, prm = s.StatusPRM || {}, net = s.StatusNET || {}, sts = s.StatusSTS || {};
  var fw = parseFirmware(ctx, { version: fwr.Version, otaUrl: prm.OtaUrl });
  var comp = { id: 'firmware', name: 'Tasmota firmware', group: 'os', installed: fw.version, available: '', updateAvailable: false,
    updatable: fw.otaOk, meta: { warning: 'reboots', summary: [fw.variant, fwr.Hardware].filter(function (x) { return x; }).join(' · ') } };
  if (!fw.otaOk) comp.meta.note = 'Notify only: OtaUrl is not a download URL (' + (prm.OtaUrl || 'empty') + ').';
  else if (fw.variant) comp.meta.note = 'Upgrade 1 installs the image from ' + prm.OtaUrl + ', not necessarily the ' + fw.variant + ' build.';
  if (setting(ctx, 'releaseCheck', true)) {
    try {
      var rel = latest(ctx);
      var v = String(rel.tag_name || '').replace(/^v/, '');
      comp.meta.changelog = rel.html_url;
      if (v && ctx.util.compareVersions(v, fw.version) > 0) {
        comp.available = v;
        comp.updateAvailable = true;
        comp.meta.releasedAt = Math.floor(Date.parse(rel.published_at || '') / 1000) || undefined;
      }
    } catch (e) { ctx.log('Release check: ' + (e.message || e)); }
  }
  var st = s.Status || {};
  var facts = { name: st.DeviceName || (st.FriendlyName || [])[0] || '', version: fw.version, variant: fw.variant, hardware: fwr.Hardware || '',
    otaUrl: prm.OtaUrl || '', uptime: prm.Uptime || sts.Uptime || '', mac: (net.Mac || '').toLowerCase(), wifiSignal: sts.Wifi ? sts.Wifi.Signal : null };
  ctx.log('Tasmota ' + (fwr.Version || '?') + ' on ' + (fwr.Hardware || '?') + '.');
  return { facts: facts, components: [comp] };
}

function update(ctx, ids) {
  var s = cmnd(ctx, 'Status 0');
  var before = parseFirmware(ctx, { version: (s.StatusFWR || {}).Version, otaUrl: (s.StatusPRM || {}).OtaUrl });
  if (!before.otaOk) throw new Error('OtaUrl is not a download URL; update this device by hand.');
  ctx.log('Upgrade 1 from ' + s.StatusPRM.OtaUrl);
  var r = cmnd(ctx, 'Upgrade 1', 30);
  ctx.log(JSON.stringify(r));
  var deadline = ctx.now() + 10 * 60;
  ctx.sleep(30000);
  while (ctx.now() < deadline) {
    try {
      var v = parseFirmware(ctx, { version: (cmnd(ctx, 'Status 2').StatusFWR || {}).Version }).version;
      if (v !== before.version) { ctx.log('Now on ' + v + '.'); return { version: v }; }
    } catch (e) { /* restarting */ }
    ctx.sleep(15000);
  }
  throw new Error('Still on ' + before.version + ' after 10 minutes (check the console of the device).');
}
