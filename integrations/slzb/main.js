// SMLIGHT SLZB-06 (and other SLZB) Zigbee coordinator integration for Homewarden (beta).
//
// /ha_info (no login) gives the SLZB-OS version and the Zigbee radio firmware. The
// newest SLZB-OS comes from SMLIGHT's update list (setting releaseCheck); it is only
// reported when it is newer than the installed one. Notify only: updates run in the
// device's web UI (Settings, Firmware update).

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

var OTA = 'https://smlight.tech/flasher/firmware/bin/slzb06x/ota.php?type=';

function haInfo(ctx) {
  var r = ctx.http.request({ method: 'GET', url: 'http://' + ctx.device.host + '/ha_info', timeout: 15 });
  if (r.status !== 200 || !r.json || !r.json.Info) throw new Error('No SLZB answers at ' + ctx.device.host + ' (/ha_info: HTTP ' + r.status + ').');
  return r.json.Info;
}

// Pure, tested: newest non-dev release of an SMLIGHT firmware list ({fw: [...]}).
function newestCore(ctx, input) {
  var best = null;
  ((input.list && input.list.fw) || []).forEach(function (f) {
    if (!f || f.dev || !f.ver) return;
    if (!best || ctx.util.compareVersions(String(f.ver).replace(/^v/, ''), String(best.ver).replace(/^v/, '')) > 0) best = f;
  });
  return { release: best };
}

function coreList(ctx) {
  var r = ctx.http.request({ method: 'GET', url: OTA + 'ESP', timeout: 20 });
  if (r.status !== 200) throw new Error('SMLIGHT update list: HTTP ' + r.status);
  return r.json || JSON.parse(r.body);
}

function detect(ctx) {
  var i = haInfo(ctx);
  var installed = String(i.sw_version || '').replace(/^v/, '');
  var core = { id: 'core', name: 'SLZB-OS', group: 'os', installed: installed, available: '', updateAvailable: false, updatable: false,
    meta: { warning: 'reboots', summary: (i.model || '') + (i.fw_channel ? ' · ' + i.fw_channel : ''),
      note: 'Notify only: update in the SLZB web UI (Settings, Firmware update). Zigbee keeps running on the radio, but Zigbee2MQTT/ZHA lose the connection while it restarts.' } };
  if (setting(ctx, 'releaseCheck', true)) {
    try {
      var rel = newestCore(ctx, { list: coreList(ctx) }).release;
      if (rel && ctx.util.compareVersions(String(rel.ver).replace(/^v/, ''), installed) > 0) {
        core.available = String(rel.ver).replace(/^v/, '');
        core.updateAvailable = true;
      }
    } catch (e) { ctx.log('Release check: ' + (e.message || e)); }
  }
  var radios = i.radios && i.radios.length ? i.radios : [{ zb_hw: i.zb_hw, zb_version: i.zb_version }];
  var comps = [core];
  radios.forEach(function (rd, n) {
    comps.push({ id: 'zigbee' + (n || ''), name: 'Zigbee radio ' + (rd.zb_hw || ''), group: 'package', installed: String(rd.zb_version || ''),
      available: '', updateAvailable: false, updatable: false, meta: { note: 'Radio firmware: flash it in the SLZB web UI when Zigbee2MQTT or ZHA asks for it.' } });
  });
  var facts = { model: i.model || '', version: installed, channel: i.fw_channel || '', zigbeeChip: i.zb_hw || '', zigbeeFirmware: String(i.zb_version || ''),
    mac: String(i.MAC || '').toLowerCase(), hostname: i.hostname || '', mode: i.coord_mode === 0 ? 'coordinator' : String(i.coord_mode) };
  ctx.log((i.model || 'SLZB') + ' SLZB-OS ' + installed + ', Zigbee ' + facts.zigbeeChip + ' ' + facts.zigbeeFirmware + '.');
  return { facts: facts, components: comps };
}

// changelog(ctx, id): SMLIGHT's notes of the newest SLZB-OS (HTML, shown as text).
function changelog(ctx, id) {
  if (id !== 'core') return { text: '', url: '' };
  var rel = newestCore(ctx, { list: coreList(ctx) }).release;
  return { text: rel ? '## ' + rel.ver + '\n\n' + String(rel.notes || '').replace(/<\/(h\d|p|li)>/gi, '\n').replace(/<li>/gi, '- ').replace(/<[^>]+>/g, '').replace(/\r/g, '').trim() : '',
    url: 'https://smlight.tech/' };
}
