// WLED integration for Homewarden (beta).
//
// Reads /json/info (no login) and compares the firmware with the newest GitHub release
// of the build's repository (setting releaseRepo, else the repo the firmware reports,
// else wled/WLED). Notify only: WLED takes firmware only as an uploaded file
// (/update), it cannot download a release itself.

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
