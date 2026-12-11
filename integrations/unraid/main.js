// Unraid integration for Homewarden (beta).
//
// Everything runs over SSH as root. Plugins go through /usr/local/sbin/plugin, the
// same tool Unraid's Plugins page uses: "plugin check" downloads the newest .plg to
// /tmp/plugins and prints its version, "plugin update" installs it.

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function sh(ctx, cmd, timeout) {
  return ctx.ssh.exec(cmd, { sudo: true, timeout: timeout || 120 });
}

// Reads an Unraid .ini file (key="value" lines, [section] headers).
function parseIni(text) {
  var out = {}, sec = null;
  text.split('\n').forEach(function (l) {
    var s = /^\["?([^"\]]+)"?\]/.exec(l);
    if (s) { sec = s[1]; out[sec] = {}; return; }
    var m = /^([A-Za-z0-9_.]+)="?([^"]*)"?$/.exec(l.trim());
    if (!m) return;
    if (sec) out[sec][m[1]] = m[2]; else out[m[1]] = m[2];
  });
  return out;
}

function plgVersion(text) {
  var m = /<!ENTITY\s+version\s+"([^"]+)"/.exec(text) || /version="([^"]+)"/.exec(text);
  return m ? m[1] : '';
}

// Prints "file|local version|newest version" per plugin (newest empty when CHECK=0).
var PLUGINS_SH = 'for p in /boot/config/plugins/*.plg; do [ -f "$p" ] || continue; f=${p##*/}; [ "$f" = unRAIDServer.plg ] && continue; ' +
  'l=$(sed -n \'s/.*<!ENTITY[[:space:]]*version[[:space:]]*"\\([^"]*\\)".*/\\1/p\' "$p" | head -n 1); ' +
  '[ -n "$l" ] || l=$(sed -n \'s/.*version="\\([^"]*\\)".*/\\1/p\' "$p" | head -n 1); ' +
  'r=; [ CHECK = 1 ] && r=$(plugin check "$f" 2>/dev/null | tail -n 1); echo "$f|$l|$r"; done; true';

function parsePlugins(ctx, input) {
  var out = [];
  String(input.raw || '').split('\n').forEach(function (l) {
    var p = l.replace(/\r$/, '').split('|');
    if (p.length < 3 || !/\.plg$/.test(p[0])) return;
    out.push({ file: p[0], local: p[1].trim(), remote: p[2].trim() });
  });
  return { plugins: out };
}

// Array and pool disks: errors, disabled, too hot. The limit is Unraid's own: the
// disk's critical temperature (maxTemp), else the global one for HDDs (max) or SSDs
// (maxssd) from dynamix.cfg, else 55 C / 70 C. Pure, tested in unraid_test.go.
function diskFindings(ctx, input) {
  var disks = parseIni(String(input.disks || ''));
  var dyn = parseIni(String(input.dynamix || '')).display || {};
  var problems = [];
  Object.keys(disks).forEach(function (k) {
    var d = disks[k];
    if (typeof d !== 'object' || (!d.device && !d.id)) return; // empty slot
    var bad = d.status && d.status !== 'DISK_OK' && d.status !== 'DISK_NP' && d.status !== 'DISK_NP_DSBL';
    var errs = Number(d.numErrors || 0);
    if (bad || errs > 0) problems.push(k + (bad ? ' ' + d.status : '') + (errs ? ' ' + errs + ' errors' : ''));
    if (!d.temp || d.temp === '*' || isNaN(Number(d.temp))) return;
    var ssd = d.rotational === '0';
    var limit = Number(d.maxTemp) || Number(ssd ? dyn.maxssd : dyn.max) || (ssd ? 70 : 55);
    if (Number(d.temp) >= limit) problems.push(k + ' ' + d.temp + ' C (limit ' + limit + ')');
  });
  return { problems: problems };
}

// libvirt VMs as "name|state|mac" lines -> discover() entries.
var VMS_SH = 'command -v virsh >/dev/null || exit 0; virsh list --all --name 2>/dev/null | while IFS= read -r d; do [ -n "$d" ] || continue; ' +
  's=$(virsh domstate "$d" 2>/dev/null | head -n 1); m=$(virsh domiflist "$d" 2>/dev/null | awk \'NR>2 && $5 {print $5; exit}\'); echo "$d|$s|$m"; done; true';

function parseVMs(ctx, input) {
  var out = [];
  String(input.raw || '').split('\n').forEach(function (l) {
    var p = l.replace(/\r$/, '').split('|');
    if (p.length < 3 || !p[0]) return;
    out.push({ externalId: 'vm/' + p[0], name: p[0], host: '', mac: p[2].toLowerCase(), kind: 'generic',
      state: p[1] === 'running' ? 'running' : 'stopped', group: 'VMs' });
  });
  return { vms: out };
}

// discover(): the VMs on this server (the HA VM, Windows VMs). Containers come from
// the Docker host device. No address: UniFi and the network scan fill it in by MAC.
function discover(ctx) {
  return parseVMs(ctx, { raw: sh(ctx, VMS_SH, 60).stdout }).vms;
}

function persistKey(ctx) {
  // Unraid 6.9+ restores /boot/config/ssh/root/authorized_keys at boot.
  sh(ctx, 'mkdir -p /boot/config/ssh/root && [ -f /root/.ssh/authorized_keys ] && ' +
    'cat /root/.ssh/authorized_keys /boot/config/ssh/root/authorized_keys 2>/dev/null | sort -u > /tmp/hw_ak && ' +
    // Only write the flash when something changed: this runs on every scan.
    '{ cmp -s /tmp/hw_ak /boot/config/ssh/root/authorized_keys || cp /tmp/hw_ak /boot/config/ssh/root/authorized_keys; }; rm -f /tmp/hw_ak; true');
}

function detect(ctx) {
  var ver = sh(ctx, 'cat /etc/unraid-version 2>/dev/null').stdout;
  var m = /version="?([^"\n]+)"?/.exec(ver);
  if (!m) throw new Error('This does not look like Unraid (/etc/unraid-version missing).');
  var version = m[1];
  if (setting(ctx, 'persistKey', true)) persistKey(ctx);

  var comps = [];
  // OS: Unraid ships its own OS as the unRAIDServer plugin; checking it shows the
  // newest release for the configured branch. Notify only.
  var os = { id: 'os', name: 'Unraid OS', group: 'os', installed: version, available: '', updateAvailable: false, updatable: false,
    meta: { warning: 'self', note: 'Update in Unraid: Tools, Update OS' } };
  var osc = sh(ctx, 'plugin check unRAIDServer.plg 2>/dev/null | tail -1', 120);
  var remoteOS = (osc.stdout || '').trim();
  if (osc.code === 0 && /^\d+\.\d+/.test(remoteOS) && ctx.util.compareVersions(remoteOS, version) > 0) {
    os.available = remoteOS;
    os.updateAvailable = true;
  }
  comps.push(os);

  // One SSH run for all plugins: file|local version|newest version.
  var raw = sh(ctx, PLUGINS_SH.replace('CHECK', setting(ctx, 'checkPlugins', true) ? '1' : '0'), 900).stdout;
  var plgs = parsePlugins(ctx, { raw: raw }).plugins;
  plgs.forEach(function (p) {
    var file = p.file, local = p.local, remote = p.remote;
    var c = { id: 'plg:' + file, name: file.replace(/\.plg$/, ''), group: 'plugin', installed: local, available: '', updateAvailable: false };
    if (remote) {
      if (remote !== local && /^[0-9a-zA-Z.\-_]+$/.test(remote)) {
        if (!local || ctx.util.compareVersions(remote, local) > 0) {
          c.available = remote;
          c.updateAvailable = true;
        }
      }
    }
    comps.push(c);
  });

  var facts = { version: version };
  var warnings = [];
  var vars = parseIni(sh(ctx, 'cat /var/local/emhttp/var.ini 2>/dev/null').stdout);
  facts.array = vars.mdState || '';
  if (vars.mdResyncPos && vars.mdResyncPos !== '0') facts.parity = 'running (' + (vars.mdResyncAction || 'check') + ')';
  var problems = diskFindings(ctx, {
    disks: sh(ctx, 'cat /var/local/emhttp/disks.ini 2>/dev/null').stdout,
    dynamix: sh(ctx, 'cat /boot/config/plugins/dynamix/dynamix.cfg 2>/dev/null').stdout
  }).problems;
  if (problems.length) {
    warnings.push('disk_problems');
    facts.disks = problems.join(', ');
    ctx.log('Disk problems: ' + facts.disks);
  }
  var df = sh(ctx, "df -P /mnt/user 2>/dev/null | tail -1 | awk '{print $5}'").stdout.trim();
  if (df) facts.arrayUsed = df;
  if (setting(ctx, 'driftChecks', true)) {
    try {
      var dr = driftFindings(ctx, { raw: sh(ctx, DRIFT_SH, 90).stdout, ignore: setting(ctx, 'driftIgnore', ''),
        dockerImgPercent: Number(setting(ctx, 'dockerImgPercent', 75)) });
      warnings = warnings.concat(dr.warnings);
      if (dr.warnings.length) {
        facts.warningDetails = dr.details;
        ctx.log('Config drift: ' + dr.warnings.map(function (w) { return w + ' (' + dr.details[w] + ')'; }).join('; '));
      }
    } catch (e) {
      ctx.log('Config drift checks failed: ' + e);
    }
  }
  if (setting(ctx, 'syncDockerStatus', true)) {
    try {
      syncDockerStatus(ctx);
    } catch (e) {
      ctx.log('Docker update status not synced: ' + e);
    }
  }
  if (warnings.length) facts.warnings = warnings;
  ctx.log('Unraid ' + version + ', ' + plgs.length + ' plugins, array ' + facts.array + '.');
  return { facts: facts, components: comps };
}

// ---- config drift (read only)
//
// Settings that should stay off once fixed: public flash or shares, SMB1/NetBIOS,
// UPnP, running containers without autostart or healthcheck, ':latest' on containers
// that keep data in appdata or a volume, and share .cfg files without a share.
// One shell run collects everything; driftFindings() only parses, so it is testable.

var DRIFT_SH = [
  'echo @@flash; cat /boot/config/flash.cfg 2>/dev/null',
  'echo @@ident; cat /boot/config/ident.cfg 2>/dev/null',
  'echo @@user; mountpoint -q /mnt/user 2>/dev/null && echo mounted',
  'echo @@shares; for f in /boot/config/shares/*.cfg; do [ -f "$f" ] || continue; n=${f##*/}; n=${n%.cfg}; d=0; [ -d "/mnt/user/$n" ] && d=1; ' +
    'ex=$(grep "^shareExport=" "$f" | cut -d\\" -f2); se=$(grep "^shareSecurity=" "$f" | cut -d\\" -f2); echo "$n|$d|$ex|$se"; done',
  'echo @@autostart; cat /var/lib/docker/unraid-autostart 2>/dev/null',
  'echo @@agents; ls /boot/config/plugins/dynamix/notifications/agents/ 2>/dev/null',
  'echo @@templates; for f in /boot/config/plugins/dockerMan/templates-user/my-*.xml; do [ -f "$f" ] || continue; sed -n "s:.*<Name>\\(.*\\)</Name>.*:\\1:p" "$f" | head -n 1; done',
  "echo @@all; docker ps -a --format '{{.Names}}' 2>/dev/null",
  'echo @@caau; [ -f /boot/config/plugins/ca.update.applications.plg ] && echo installed',
  "echo @@dockerimg; df -P /var/lib/docker 2>/dev/null | awk 'NR==2{print $1, $5}'",
  "echo @@docker; ids=$(docker ps -q 2>/dev/null); [ -z \"$ids\" ] || docker inspect --format '{{.Name}}|{{.Config.Image}}|{{if .State.Health}}1{{else}}0{{end}}|{{range .Mounts}}{{.Type}}={{.Source}};{{end}}|{{.HostConfig.Privileged}}' $ids 2>/dev/null",
  'true'
].join('; ');

// "name" skips every check for that container/share, "name:check" only one
// (checks: public, cfg, autostart, healthcheck, latest, privileged, template;
// "flash:public" for the flash, "notify" for the agent check, "docker.img").
function parseIgnore(text) {
  var m = {};
  String(text || '').split(/[,\n]/).forEach(function (s) {
    s = s.trim().toLowerCase();
    if (!s) return;
    var i = s.lastIndexOf(':');
    var name = i > 0 ? s.slice(0, i).trim() : s, check = i > 0 ? s.slice(i + 1).trim() : '*';
    (m[name] = m[name] || {})[check] = true;
  });
  return m;
}

// Tag of an image reference; digests count as pinned.
function imageTag(image) {
  if (image.indexOf('@') >= 0) return '';
  var last = image.split('/').pop();
  var i = last.indexOf(':');
  return i < 0 ? 'latest' : last.slice(i + 1);
}

function driftFindings(ctx, input) {
  var sec = {}, cur = null;
  String(input.raw || '').split('\n').forEach(function (l) {
    var h = /^@@(\w+)$/.exec(l.trim());
    if (h) { cur = h[1]; sec[cur] = []; return; }
    if (cur && l.trim()) sec[cur].push(l.replace(/\r$/, ''));
  });
  var ign = parseIgnore(input.ignore);
  var skip = function (name, check) { var e = ign[String(name).toLowerCase()]; return !!(e && (e['*'] || e[check])); };
  var found = {};
  var add = function (code, item) { (found[code] = found[code] || []).push(item); };

  var flash = parseIni((sec.flash || []).join('\n'));
  if (flash.flashExport && flash.flashExport !== '-' && flash.flashSecurity === 'public' && !skip('flash', 'public')) add('public_flash', 'flash');

  var mounted = (sec.user || []).indexOf('mounted') >= 0;
  (sec.shares || []).forEach(function (l) {
    var p = l.split('|');
    if (p.length < 4 || !p[0]) return;
    if (p[2] && p[2] !== '-' && p[3] === 'public' && !skip(p[0], 'public')) add('public_shares', p[0]);
    if (mounted && p[1] === '0' && !skip(p[0], 'cfg')) add('stale_share_cfg', p[0] + '.cfg');
  });

  var ident = parseIni((sec.ident || []).join('\n'));
  if (ident.USE_NETBIOS === 'yes') add('smb1_on', 'NetBIOS');
  if (ident.USE_UPNP === 'yes') add('upnp_on', 'UPnP');

  var auto = {};
  (sec.autostart || []).forEach(function (l) { auto[l.trim().split(/\s+/)[0]] = true; });
  (sec.docker || []).forEach(function (l) {
    var p = l.split('|');
    if (p.length < 4) return;
    var name = p[0].replace(/^\//, ''), image = p[1];
    if (!auto[name] && !skip(name, 'autostart')) add('autostart_off', name);
    if (p[2] !== '1' && !skip(name, 'healthcheck')) add('no_healthcheck', name);
    var stateful = p[3].split(';').some(function (m) {
      return /^volume=/.test(m) || /^bind=.*\/appdata(\/|$)/.test(m);
    });
    if (stateful && imageTag(image) === 'latest' && !skip(name, 'latest')) add('latest_tag', name + ' (' + image + ')');
    if (p[4] === 'true' && !skip(name, 'privileged')) add('privileged', name);
  });

  // Enabled notification agents are scripts in agents/ (disabled ones move out of it).
  if (sec.agents && !sec.agents.some(function (l) { return /\.sh$/.test(l.trim()); }) && !skip('notify', 'agent')) add('no_notify_agent', 'Settings, Notifications');

  // User templates (my-*.xml) of containers that no longer exist. Only while Docker
  // answers, or every template would look stale.
  if (sec.templates && sec.all && sec.all.length) {
    var exists = {};
    sec.all.forEach(function (n) { exists[n.trim()] = true; });
    sec.templates.forEach(function (n) {
      n = n.trim();
      if (n && !exists[n] && !skip(n, 'template')) add('stale_template', n);
    });
  }

  // docker.img (a loop device) filling up; a directory or ZFS dataset is left alone.
  var limit = input.dockerImgPercent === undefined ? 75 : Number(input.dockerImgPercent);
  var img = ((sec.dockerimg || [])[0] || '').split(/\s+/);
  if (limit > 0 && /^\/dev\/loop/.test(img[0] || '') && parseInt(img[1], 10) >= limit && !skip('docker.img', 'full')) add('docker_img_full', parseInt(img[1], 10) + '%');

  // CA Auto Update installed: it and Homewarden may update the same plugins/containers.
  if ((sec.caau || []).indexOf('installed') >= 0 && !skip('ca.update.applications', 'overlap')) add('auto_update_overlap', 'CA Auto Update (ca.update.applications)');

  var order = ['public_flash', 'public_shares', 'smb1_on', 'upnp_on', 'autostart_off', 'no_healthcheck', 'latest_tag', 'stale_share_cfg',
    'privileged', 'no_notify_agent', 'stale_template', 'docker_img_full', 'auto_update_overlap'];
  var out = { warnings: [], details: {} };
  order.forEach(function (code) {
    var l = found[code];
    if (!l) return;
    l.sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; });
    out.warnings.push(code);
    out.details[code] = l.length > 12 ? l.slice(0, 12).join(', ') + ' +' + (l.length - 12) : l.join(', ');
  });
  return out;
}

// ---- changelogs
//
// "plugin check" leaves the newest .plg in /tmp/plugins; its <CHANGES> section is the
// plugin's own release notes (newest first). Fallback: the installed .plg.
function xmlText(s) {
  return s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&#(\d+);/g, function (_, n) { return String.fromCharCode(Number(n)); }).replace(/&amp;/g, '&');
}

// Pure, tested: the <CHANGES> text of a .plg (entities from its DOCTYPE resolved)
// and its pluginURL/support link.
function plgChanges(ctx, input) {
  var text = String(input.text || '');
  var ent = {};
  text.replace(/<!ENTITY\s+(\w+)\s+"([^"]*)"/g, function (_, k, v) { ent[k] = v; return ''; });
  var expand = function (s) {
    for (var i = 0; i < 3; i++) s = s.replace(/&(\w+);/g, function (m, k) { return ent[k] !== undefined ? ent[k] : m; });
    return s;
  };
  var m = /<CHANGES>([\s\S]*?)<\/CHANGES>/.exec(text);
  var changes = m ? xmlText(expand(m[1])).replace(/^\s*\n/, '').replace(/\s+$/, '') : '';
  var lines = changes.split('\n');
  var ind = null;
  lines.forEach(function (l) { if (l.trim()) { var n = /^\s*/.exec(l)[0].length; if (ind === null || n < ind) ind = n; } });
  if (ind) changes = lines.map(function (l) { return l.slice(ind); }).join('\n');
  if (changes.length > 20000) changes = changes.slice(0, 20000) + '\n…';
  var u = /\bsupport="([^"]+)"/.exec(text);
  var url = u ? expand(u[1]) : '';
  return { text: changes, url: /^https?:\/\//.test(url) ? url : '' };
}

function changelog(ctx, id) {
  var file = id === 'os' ? 'unRAIDServer.plg' : id.indexOf('plg:') === 0 ? id.slice(4) : '';
  if (!/^[A-Za-z0-9._\-]+\.plg$/.test(file)) return { text: '', url: '' };
  var raw = sh(ctx, 'cat /tmp/plugins/' + file + ' 2>/dev/null || cat /boot/config/plugins/' + file + ' 2>/dev/null', 30).stdout;
  var out = plgChanges(ctx, { text: raw });
  if (id === 'os') out.url = 'https://docs.unraid.net/unraid-os/release-notes/';
  return out;
}

function busy(ctx) {
  var vars = parseIni(sh(ctx, 'cat /var/local/emhttp/var.ini 2>/dev/null').stdout);
  if (vars.mdResyncPos && vars.mdResyncPos !== '0') return { busy: true, reason: 'parity ' + (vars.mdResyncAction || 'check') + ' running' };
  // The [m] keeps pgrep from matching the shell that runs this very check.
  var mover = sh(ctx, 'pgrep -f "/usr/local/s?bin/[m]over" >/dev/null && echo yes || echo no').stdout.trim();
  if (mover === 'yes') return { busy: true, reason: 'mover is running' };
  return { busy: false, reason: '' };
}

function update(ctx, ids) {
  var all = ids.indexOf('*') >= 0;
  var targets = all ? detect(ctx).components.filter(function (c) { return c.group === 'plugin' && c.updateAvailable; }).map(function (c) { return c.id.slice(4); })
    : ids.filter(function (i) { return i.indexOf('plg:') === 0; }).map(function (i) { return i.slice(4); });
  var failed = [];
  targets.forEach(function (file) {
    if (!/^[A-Za-z0-9._\-]+\.plg$/.test(file)) { failed.push(file); return; }
    ctx.log('Updating plugin ' + file);
    var r = sh(ctx, 'plugin update ' + JSON.stringify(file), 900);
    ctx.log((r.stdout + '\n' + r.stderr).trim().split('\n').slice(-10).join('\n'));
    if (r.code !== 0) failed.push(file);
  });
  if (failed.length) throw new Error('Not updated: ' + failed.join(', '));
  return { plugins: targets.length };
}

// ---- metrics (shared Linux snippet; keep in sync between linux-apt and unraid)

var METRICS_SH = 'read -r _ u n s i w q sq st _ < /proc/stat; sleep 1; read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat; ' +
  't1=$((u+n+s+i+w+q+sq+st)); t2=$((u2+n2+s2+i2+w2+q2+sq2+st2)); d=$((t2-t1)); [ $d -gt 0 ] || d=1; ' +
  'echo "cpu=$(( 100*(d-((i2+w2)-(i+w)))/d ))"; ' +
  "awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}END{print \"mem=\" int((t-a)/1024) \" \" int(t/1024)}' /proc/meminfo; " +
  'echo "load=$(cut -d" " -f1 /proc/loadavg)"; ' +
  "df -P -T -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs -x nsfs 2>/dev/null | awk 'NR>1{gsub(\"%\",\"\",$6); print \"disk=\" $7 \" \" $6 \" \" int($3/1048576)}'; " +
  'for z in /sys/class/thermal/thermal_zone*; do [ -r "$z/temp" ] && echo "temp=$(cat $z/type 2>/dev/null) $(cat $z/temp)"; done; true';

function parseMetrics(out) {
  var m = { cpu: null, memUsedMB: null, memTotalMB: null, memPct: null, load1: null, disks: [], temps: [], smart: [] };
  out.split('\n').forEach(function (l) {
    var i = l.indexOf('=');
    if (i < 0) return;
    var k = l.slice(0, i), v = l.slice(i + 1).trim().split(/\s+/);
    if (k === 'cpu') m.cpu = Math.max(0, Math.min(100, Number(v[0])));
    if (k === 'mem') { m.memUsedMB = Number(v[0]); m.memTotalMB = Number(v[1]); m.memPct = m.memTotalMB ? Math.round(100 * m.memUsedMB / m.memTotalMB) : null; }
    if (k === 'load') m.load1 = Number(v[0]);
    if (k === 'disk' && v[0] && !/^\/(boot\/efi|snap)/.test(v[0])) m.disks.push({ mount: v[0], usedPct: Number(v[1]), sizeGB: Number(v[2]) });
    if (k === 'temp' && v.length >= 2) m.temps.push({ name: v[0], c: Math.round(Number(v[v.length - 1]) / 100) / 10 });
  });
  return m;
}

// SMART through smartctl (needs root or sudo for smartctl). -n standby leaves sleeping
// disks asleep; they simply report nothing this round.
function readSmart(ctx) {
  var out = [];
  var scan;
  try { scan = ctx.ssh.exec('smartctl --scan', { sudo: true, timeout: 30 }); } catch (e) { return out; }
  if (scan.code !== 0) return out;
  scan.stdout.split('\n').forEach(function (l) {
    var dev = (l.split(/\s+/)[0] || '').trim();
    if (!/^\/dev\/[a-z0-9]+$/.test(dev)) return;
    var r;
    try { r = ctx.ssh.exec('smartctl -j -H -A -i -n standby ' + dev, { sudo: true, timeout: 60 }); } catch (e) { return; }
    var j;
    try { j = JSON.parse(r.stdout); } catch (e) { return; }
    if (!j || (j.smartctl && j.smartctl.exit_status & 2)) return; // asleep or no access
    var attr = function (id) {
      var t = (j.ata_smart_attributes && j.ata_smart_attributes.table) || [];
      for (var i = 0; i < t.length; i++) if (t[i].id === id) return t[i].raw ? t[i].raw.value : null;
      return null;
    };
    var nv = j.nvme_smart_health_information_log || {};
    out.push({
      dev: dev, model: j.model_name || '', healthy: j.smart_status ? !!j.smart_status.passed : null,
      tempC: j.temperature ? j.temperature.current : null, hours: j.power_on_time ? j.power_on_time.hours : null,
      reallocated: attr(5), pending: attr(197), wearPct: nv.percentage_used != null ? nv.percentage_used : null,
      mediaErrors: nv.media_errors != null ? nv.media_errors : null
    });
  });
  return out;
}

function metrics(ctx, opts) {
  var r = ctx.ssh.exec(METRICS_SH, { timeout: 60 });
  var m = parseMetrics(r.stdout);
  if (opts && opts.smart) m.smart = readSmart(ctx);
  return m;
}

// ---- Unraid's Docker update status
//
// Unraid remembers the image digest it pulled last ("local") in
// /var/lib/docker/unraid-update-status.json and never re-reads it, so a container
// updated by anything else (Homewarden's Docker integration, Watchtower) shows
// "update ready" forever, even after "Check for updates". This sets "local" to the
// digest the image really has now, exactly what Unraid writes after its own update.

var STATUS_FILE = '/var/lib/docker/unraid-update-status.json';
var STATUS_SH = [
  '[ -f ' + STATUS_FILE + ' ] || exit 0',
  'echo @@file; cat ' + STATUS_FILE,
  "echo; echo @@digests; docker image ls --digests --format '{{.Repository}}:{{.Tag}}|{{.Digest}}' 2>/dev/null"
].join('; ');

// statusFixes({raw}) -> {changed: [image], json: new file content or ''}. Pure.
function statusFixes(ctx, input) {
  var sec = {}, cur = null;
  (input.raw || '').split('\n').forEach(function (l) {
    var m = /^@@(\w+)$/.exec(l.trim());
    if (m) { cur = m[1]; sec[cur] = []; return; }
    if (cur) sec[cur].push(l);
  });
  var status;
  try { status = JSON.parse((sec.file || []).join('\n')); } catch (e) { return { changed: [], json: '' }; }
  if (!status || typeof status !== 'object') return { changed: [], json: '' };
  var digest = {};
  (sec.digests || []).forEach(function (l) {
    var p = l.trim().split('|');
    if (p.length === 2 && /^sha256:[0-9a-f]{64}$/.test(p[1]) && !/:<none>$/.test(p[0])) digest[p[0]] = p[1];
  });
  var changed = [];
  Object.keys(status).forEach(function (img) {
    var e = status[img], d = digest[img];
    if (!e || typeof e !== 'object' || !d || e.local === d) return;
    e.local = d;
    e.status = e.remote ? (e.remote === d ? 'true' : 'false') : 'undef';
    changed.push(img);
  });
  return { changed: changed, json: changed.length ? JSON.stringify(status, null, 4) : '' };
}

function syncDockerStatus(ctx) {
  var fix = statusFixes(ctx, { raw: sh(ctx, STATUS_SH, 60).stdout });
  if (!fix.changed.length) return;
  var w = ctx.ssh.exec('cat > ' + STATUS_FILE + '.hw && mv ' + STATUS_FILE + '.hw ' + STATUS_FILE, { stdin: fix.json, timeout: 30 });
  if (w.code !== 0) throw new Error('writing ' + STATUS_FILE + ' failed: ' + (w.stderr || w.code));
  ctx.log('Unraid Docker page: update status refreshed for ' + fix.changed.join(', ') + ' (updated outside Unraid).');
}
