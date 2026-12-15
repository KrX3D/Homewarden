// WLED integration for Homewarden (beta).
//
// Reads /json/info (no login) and compares the firmware with the newest GitHub release
// of the build's repository (setting releaseRepo, else the repo the firmware reports,
// else wled/WLED). Update: the core downloads the release's .bin for this build
// (WLED_<version>_<release>.bin, release = /json/info "release", e.g. ESP32) and uploads
// it to the device's /update form (ctx.http.upload); WLED then reboots. Builds whose
// .bin is not in the release (custom builds, older firmware without "release") stay
// notify only. Optional busy check: playlist running or preset active.

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function info(ctx) {
  var r = ctx.http.request({ method: 'GET', url: 'http://' + ctx.device.host + '/json/info', timeout: 15 });
  if (r.status !== 200 || !r.json || !r.json.ver) throw new Error('No WLED answers at ' + ctx.device.host + ' (/json/info: HTTP ' + r.status + ').');
  return r.json;
}

// Pure, tested: which GitHub repository the releases come from.
function releaseRepo(ctx, input) {
  var set = String(input.setting || '').trim();
  if (/^[\w.-]+\/[\w.-]+$/.test(set)) return { repo: set };
  var rep = String(input.repo || '');
  if (/^[\w.-]+\/[\w.-]+$/.test(rep)) return { repo: rep };
  return { repo: 'wled/WLED' };
}

function latest(ctx, repo) {
  var path = setting(ctx, 'prerelease', false) ? '/releases?per_page=5' : '/releases/latest';
  var r = ctx.http.request({ method: 'GET', url: 'https://api.github.com/repos/' + repo + path, timeout: 20,
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Homewarden' } });
  if (r.status !== 200 || !r.json) throw new Error('GitHub ' + repo + ': HTTP ' + r.status);
  return r.json.length !== undefined ? r.json[0] : r.json;
}

// Pure, tested: the release asset for this build. Exact name WLED_<ver>_<release>.bin
// (case-insensitive, leading v dropped); no guessing between similar builds.
function pickAsset(ctx, input) {
  var rel = String(input.release || '').trim();
  var ver = String(input.version || '').replace(/^v/, '');
  if (!rel || !ver) return { asset: null };
  var want = ('WLED_' + ver + '_' + rel + '.bin').toLowerCase();
  var a = (input.assets || []).filter(function (x) { return String(x.name || '').toLowerCase() === want; })[0];
  return { asset: a ? { name: a.name, url: a.browser_download_url, size: a.size || 0 } : null };
}

function detect(ctx) {
  var i = info(ctx);
  var repo = releaseRepo(ctx, { setting: setting(ctx, 'releaseRepo', ''), repo: i.repo }).repo;
  var comp = { id: 'firmware', name: 'WLED firmware', group: 'os', installed: i.ver, available: '', updateAvailable: false, updatable: false,
    meta: { warning: 'reboots', summary: (i.release || '') + (i.arch ? ' · ' + i.arch : ''),
      note: 'Notify only: download the .bin for this build (' + (i.release || i.arch || '') + ') and upload it in WLED, Config, Security & Updates, Manual OTA.' } };
  if (setting(ctx, 'releaseCheck', true)) {
    try {
      var rel = latest(ctx, repo);
      var v = String(rel.tag_name || '').replace(/^v/, '');
      comp.meta.changelog = rel.html_url;
      if (v && ctx.util.compareVersions(v, i.ver) > 0) {
        comp.available = v;
        comp.updateAvailable = true;
        comp.meta.releasedAt = Math.floor(Date.parse(rel.published_at || '') / 1000) || undefined;
        var a = pickAsset(ctx, { release: i.release, version: v, assets: rel.assets }).asset;
        if (a && setting(ctx, 'ota', true)) {
          comp.updatable = true;
          comp.meta.note = 'Installs ' + a.name + ' over OTA; the device reboots.';
        } else if (!a) {
          comp.meta.note = 'No ' + (i.release ? 'WLED_' + v + '_' + i.release + '.bin' : 'matching .bin (the firmware does not report its build)') +
            ' in the release: update by hand in WLED, Config, Security & Updates, Manual OTA.';
        }
      }
    } catch (e) { ctx.log('Release check: ' + (e.message || e)); }
  }
  var facts = { name: i.name || '', version: i.ver, build: i.release || '', arch: i.arch || '', repo: repo, leds: i.leds ? i.leds.count : null,
    wifiSignal: i.wifi ? i.wifi.signal : null, uptime: i.uptime || null, freeHeap: i.freeheap || null, mac: i.mac || '' };
  var warnings = [];
  if (i.wifi && i.wifi.signal < 30) warnings.push('weak_wifi');
  if (warnings.length) facts.warnings = warnings;
  ctx.log('WLED ' + i.ver + ' (' + (i.release || '?') + '), releases from ' + repo + '.');
  return { facts: facts, components: [comp] };
}

function update(ctx, ids) {
  if (ids.indexOf('*') < 0 && ids.indexOf('firmware') < 0) return { updated: 0 };
  if (!setting(ctx, 'ota', true)) throw new Error('OTA updates are off in the WLED settings.');
  var i = info(ctx);
  var repo = releaseRepo(ctx, { setting: setting(ctx, 'releaseRepo', ''), repo: i.repo }).repo;
  var rel = latest(ctx, repo);
  var v = String(rel.tag_name || '').replace(/^v/, '');
  if (!v || ctx.util.compareVersions(v, i.ver) <= 0) { ctx.log('WLED ' + i.ver + ' is current.'); return { updated: 0 }; }
  var a = pickAsset(ctx, { release: i.release, version: v, assets: rel.assets }).asset;
  if (!a) throw new Error('No WLED_' + v + '_' + (i.release || '?') + '.bin in ' + repo + ' ' + rel.tag_name + '; update by hand.');
  ctx.log('Uploading ' + a.name + ' (' + Math.round(a.size / 1024) + ' KB) to ' + ctx.device.host + '.');
  var r = ctx.http.upload({ from: { url: a.url, headers: { Accept: 'application/octet-stream' }, maxBytes: 8388608 },
    url: 'http://' + ctx.device.host + '/update', field: 'update', filename: a.name, timeout: 300 });
  if (r.status >= 400 || /fail/i.test(r.body || '')) {
    throw new Error('WLED refused the firmware (HTTP ' + r.status + '): ' + String(r.body || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 200) +
      '. If OTA lock is on, turn it off in Config, Security & Updates.');
  }
  ctx.log('Upload done' + (r.error ? ' (connection closed by the reboot)' : '') + '; waiting for WLED to come back.');
  for (var n = 0; n < 24; n++) {
    ctx.sleep(5000);
    try {
      var now = info(ctx);
      if (ctx.util.compareVersions(now.ver, v) >= 0) { ctx.log('WLED runs ' + now.ver + '.'); return { updated: 1 }; }
    } catch (e) {}
  }
  throw new Error('WLED did not come back with ' + v + ' within 2 minutes.');
}

// busy(ctx): setting busyCheck. A running playlist, or (light on) an active preset.
function busy(ctx) {
  if (!setting(ctx, 'busyCheck', false)) return { busy: false, reason: '' };
  var r = ctx.http.request({ method: 'GET', url: 'http://' + ctx.device.host + '/json/state', timeout: 15 });
  var st = r.json || {};
  if (st.pl !== undefined && st.pl > -1) return { busy: true, reason: 'playlist ' + st.pl + ' is running' };
  if (st.on && st.ps !== undefined && st.ps > 0) return { busy: true, reason: 'preset ' + st.ps + ' is active' };
  return { busy: false, reason: '' };
}
