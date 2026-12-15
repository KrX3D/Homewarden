// Docker host integration for Homewarden.
//
// ctx.docker.request(method, path, body) talks to the Docker Engine API of this host.
// ctx.http.request(...) reaches the registries listed in the manifest (plus the
// user's extra registries) to compare image digests.

var ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
  'application/vnd.oci.image.manifest.v1+json'
].join(', ');

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function dock(ctx, method, path, body, headers) {
  var r = ctx.docker.request(method, path, body, headers || null);
  if (r.status >= 400) {
    var msg = (r.json && r.json.message) || r.body;
    throw new Error('Docker ' + method + ' ' + path.split('?')[0] + ': ' + r.status + ' ' + msg);
  }
  return r;
}

// "lscr.io/linuxserver/sonarr:latest" -> {domain, registry, repo, tag, name}
function parseRef(image) {
  var ref = image.split('@')[0];
  var tag = 'latest';
  var slash = ref.lastIndexOf('/');
  var colon = ref.lastIndexOf(':');
  if (colon > slash) { tag = ref.slice(colon + 1); ref = ref.slice(0, colon); }
  var parts = ref.split('/');
  var domain = 'docker.io';
  if (parts.length > 1 && (parts[0].indexOf('.') >= 0 || parts[0].indexOf(':') >= 0 || parts[0] === 'localhost')) {
    domain = parts.shift();
  }
  var repo = parts.join('/');
  if (domain === 'docker.io' && repo.indexOf('/') < 0) repo = 'library/' + repo;
  var registry = domain === 'docker.io' ? 'registry-1.docker.io' : domain;
  var name = (domain === 'docker.io' ? '' : domain + '/') + (repo.indexOf('library/') === 0 && domain === 'docker.io' ? repo.slice(8) : repo);
  return { domain: domain, registry: registry, repo: repo, tag: tag, name: name, full: name + ':' + tag };
}

var tokens = {};

// Registry request with the anonymous Bearer token dance most registries use.
function reg(ctx, ref, method, path, accept) {
  var key = ref.registry + '/' + ref.repo;
  var headers = { Accept: accept || ACCEPT };
  if (tokens[key]) headers.Authorization = 'Bearer ' + tokens[key];
  var url = 'https://' + ref.registry + '/v2/' + ref.repo + path;
  var r = ctx.http.request({ method: method, url: url, headers: headers, timeout: 30 });
  if (r.status === 401 && !tokens[key]) {
    var h = r.headers['www-authenticate'] || '';
    var realm = /realm="([^"]+)"/.exec(h), service = /service="([^"]+)"/.exec(h), scope = /scope="([^"]+)"/.exec(h);
    if (!realm) throw new Error(ref.registry + ' wants a login: set Private registry and its login in the Integration card');
    var turl = realm[1] + '?scope=' + encodeURIComponent(scope ? scope[1] : 'repository:' + ref.repo + ':pull') + (service ? '&service=' + encodeURIComponent(service[1]) : '');
    var th = {};
    var login = privateLogin(ctx, ref);
    if (login) th.Authorization = 'Basic ' + b64(login.username + ':' + login.secret);
    var t = ctx.http.request({ url: turl, timeout: 30, headers: th });
    if (t.status !== 200 || !t.json) throw new Error('token from ' + realm[1] + ': HTTP ' + t.status);
    tokens[key] = t.json.token || t.json.access_token;
    return reg(ctx, ref, method, path, accept);
  }
  return r;
}

function remoteDigest(ctx, ref) {
  var r = reg(ctx, ref, 'HEAD', '/manifests/' + ref.tag);
  if (r.status === 404) throw new Error('tag ' + ref.tag + ' no longer exists in ' + ref.name);
  if (r.status === 401 || r.status === 403) throw new Error(ref.name + ' is not on ' + ref.domain + ' or needs a login (locally built images cannot be checked)');
  if (r.status !== 200) throw new Error(ref.registry + ': HTTP ' + r.status);
  var d = r.headers['docker-content-digest'];
  if (!d) {
    var g = reg(ctx, ref, 'GET', '/manifests/' + ref.tag);
    d = g.headers['docker-content-digest'];
  }
  return d || '';
}

function versionFromLabels(labels) {
  if (!labels) return '';
  var v = labels['org.opencontainers.image.version'] || labels['version'] || '';
  var b = /version:-\s*(\S+)/.exec(labels['build_version'] || '');
  if (b) v = b[1]; // linuxserver.io images carry the app version here
  return v;
}

// Version (config labels) and build time of the newest image for our architecture.
function remoteVersion(ctx, ref, arch) {
  try {
    var m = reg(ctx, ref, 'GET', '/manifests/' + ref.tag).json;
    if (m && m.manifests) {
      var pick = m.manifests.filter(function (x) { return x.platform && x.platform.os === 'linux' && x.platform.architecture === arch; })[0];
      if (!pick) return { version: '' };
      m = reg(ctx, ref, 'GET', '/manifests/' + pick.digest).json;
    }
    if (!m || !m.config) return { version: '' };
    var cfg = reg(ctx, ref, 'GET', '/blobs/' + m.config.digest, 'application/json').json;
    // Nanosecond fractions (Go timestamps) are cut: Date.parse may not take them.
    var created = cfg && cfg.created ? Math.floor(Date.parse(String(cfg.created).replace(/\.\d+Z$/, 'Z')) / 1000) : 0;
    return { version: cfg && cfg.config ? versionFromLabels(cfg.config.Labels) : '', created: created > 0 ? created : 0 };
  } catch (e) {
    return { version: '' };
  }
}

// Release tags like 1.2.3, v1.2, 2024.11.01, 1.2.3-ls45; floating ("6", "latest") and
// build stamps (sha-..., per-architecture, signatures) are not version names.
var VERSION_TAG = /^v?\d+(\.\d+)+([-+._][0-9a-z.]+)?$/i;
function isVersionTag(t) {
  return VERSION_TAG.test(t) && !/(sig|att|sbom)$/.test(t) && !/(amd64|arm64|armv7|arm\.v\d|armhf|i386|ppc64le|s390x)/.test(t);
}

// versionTag finds the release tag that points at the same digest as a floating tag
// (latest -> 1.4.2), checking the newest few release tags. Pure helper for sorting
// is sortVersionTags; the lookups are cached per image name within one scan.
var tagLists = {};

// Pure, tested: the next page of /tags/list from a Link header
// ('</v2/library/nginx/tags/list?last=x&n=1000>; rel="next"'), as a path below the
// repository ('/tags/list?last=x&n=1000'); '' when there is none.
function nextTagsPath(ctx, input) {
  var m = /<([^>]+)>\s*;\s*rel="?next"?/.exec((input && input.link) || '');
  if (!m) return { path: '' };
  var i = m[1].indexOf('/tags/list');
  return { path: i >= 0 ? m[1].slice(i) : '' };
}

// All tags of a repository: registries return at most n per page (Docker Hub 100, GHCR
// 1000) and link the next one. Cached per repository within one scan.
var allTagsCache = {};
function allTags(ctx, ref) {
  var key = ref.registry + '/' + ref.repo;
  if (allTagsCache[key]) return allTagsCache[key];
  var tags = [], path = '/tags/list?n=1000', seen = {};
  for (var page = 0; path && page < 20 && !seen[path]; page++) {
    seen[path] = true;
    var r = reg(ctx, ref, 'GET', path, 'application/json');
    if (r.status !== 200) {
      if (page === 0) throw new Error(ref.registry + ' tags: HTTP ' + r.status);
      break;
    }
    tags = tags.concat((r.json && r.json.tags) || []);
    path = nextTagsPath(ctx, { link: r.headers['link'] || '' }).path;
  }
  allTagsCache[key] = tags;
  return tags;
}

function sortVersionTags(ctx, input) {
  var tags = (input.tags || []).filter(isVersionTag);
  tags.sort(function (a, b) { return ctx.util.compareVersions(b, a); });
  return { tags: tags.slice(0, input.limit || 8) };
}
function versionTag(ctx, ref, digest) {
  if (!digest || isVersionTag(ref.tag) || !setting(ctx, 'resolveTags', true)) return '';
  try {
    var key = ref.registry + '/' + ref.repo;
    if (!tagLists[key]) {
      tagLists[key] = { tags: sortVersionTags(ctx, { tags: allTags(ctx, ref) }).tags, digests: {} };
    }
    var tl = tagLists[key];
    for (var i = 0; i < tl.tags.length; i++) {
      var t = tl.tags[i];
      if (tl.digests[t] === undefined) {
        var h = reg(ctx, ref, 'HEAD', '/manifests/' + t);
        tl.digests[t] = h.status === 200 ? (h.headers['docker-content-digest'] || '') : '';
      }
      if (tl.digests[t] === digest) return t;
    }
  } catch (e) {
    ctx.log(ref.name + ': no version tag (' + (e.message || e) + ')');
  }
  return '';
}

var SEMVER = /^(v?)(\d+)(\.\d+){1,3}$/;

function newerTag(ctx, ref) {
  var m = SEMVER.exec(ref.tag);
  if (!m) return '';
  var tags;
  try { tags = allTags(ctx, ref); } catch (e) { return ''; }
  var best = ref.tag;
  tags.forEach(function (t) {
    var n = SEMVER.exec(t);
    if (!n || n[1] !== m[1] || n[2] !== m[2]) return; // same "v" style, same major
    if (t.split('.').length !== ref.tag.split('.').length) return;
    if (ctx.util.compareVersions(t, best) > 0) best = t;
  });
  return best !== ref.tag ? best : '';
}

function containers(ctx) {
  return dock(ctx, 'GET', '/containers/json?all=1').json || [];
}

// Pure, tested: containers a CI runner starts for one job (Gitea/Forgejo act_runner
// names them <PREFIX>-ACTIONS-TASK-<n>-...). They are gone after the run: not listed as
// components or devices, but still count as image users for the cleanup.
function ciJob(ctx, name) {
  return { ci: /^\/?(GITEA|FORGEJO)-ACTIONS-TASK-\d+/i.test(String(name || '')) };
}

function isSelf(ctx, c) {
  var h = (ctx.self && ctx.self.hostname) || '';
  return h.length >= 12 && c.Id.indexOf(h) === 0;
}

function shortDigest(d) { return d ? d.replace('sha256:', '').slice(0, 12) : ''; }

// Pure, tested: untagged images no container (running or stopped) uses. Exactly what
// the cleanup (images/prune dangling) removes, so the row goes away after it; images
// of stopped containers (e.g. the safety-net copy after an update) do not count.
function unusedImages(ctx, input) {
  var used = {};
  (input.containers || []).forEach(function (c) { used[c.ImageID] = true; });
  return { images: (input.images || []).filter(function (i) { return !used[i.Id] && !(i.Containers > 0); }) };
}

function detect(ctx) {
  var ver = dock(ctx, 'GET', '/version').json;
  var list = containers(ctx);
  var arch = ver.Arch === 'aarch64' ? 'arm64' : ver.Arch;
  var images = {};
  var checked = {};
  var comps = [];
  var updates = 0;

  list.forEach(function (c) {
    var name = (c.Names[0] || c.Id).replace(/^\//, '');
    if (ciJob(ctx, name).ci) return;
    var imageRef = c.Image;
    if (imageRef.indexOf('sha256:') === 0) {
      imageRef = dock(ctx, 'GET', '/containers/' + c.Id + '/json').json.Config.Image;
    }
    if (!images[c.ImageID]) images[c.ImageID] = dock(ctx, 'GET', '/images/' + c.ImageID + '/json').json;
    var img = images[c.ImageID];
    var ref = parseRef(imageRef);
    var self = isSelf(ctx, c);
    var comp = {
      id: 'ctr:' + name, name: name, group: 'container',
      installed: versionFromLabels(img.Config && img.Config.Labels) || ref.tag,
      available: '', updateAvailable: false, updatable: !self,
      meta: { image: ref.full, state: c.State, digest: shortDigest((img.RepoDigests || [])[0] ? img.RepoDigests[0].split('@')[1] : ''),
        warning: self ? 'self' : 'restarts-container', unraid: !!(c.Labels && c.Labels['net.unraid.docker.managed']) }
    };
    var src = (img.Config && img.Config.Labels && img.Config.Labels['org.opencontainers.image.source']) || '';
    comp.meta.source = src;
    if (src && ctx.secret('rebuildToken') && repoOf(ctx, src)) {
      comps.push({ id: 'rebuild:' + name, name: name + ': rebuild image', group: 'action', installed: '', available: 'start build',
        updateAvailable: false, updatable: true, meta: { note: src, warning: '' } });
    }
    if (!img.RepoDigests || img.RepoDigests.length === 0) {
      comp.meta.note = 'local image';
      comps.push(comp);
      return;
    }
    try {
      if (!checked[ref.full]) {
        var d = remoteDigest(ctx, ref);
        checked[ref.full] = { digest: d };
      }
      var remote = checked[ref.full].digest;
      var current = img.RepoDigests.some(function (rd) { return rd.split('@')[1] === remote; });
      // Floating tag without a version label: name the installed build by its release tag.
      if (comp.installed === ref.tag && !isVersionTag(ref.tag)) {
        var mine = img.RepoDigests.filter(function (rd) { return parseRef(rd.split('@')[0]).name === ref.name; })[0];
        var vt = versionTag(ctx, ref, mine ? mine.split('@')[1] : '');
        if (vt) comp.installed = vt;
      }
      if (!current && remote) {
        if (checked[ref.full].version === undefined) {
          var rv = remoteVersion(ctx, ref, arch);
          checked[ref.full].version = rv.version || versionTag(ctx, ref, remote);
          checked[ref.full].created = rv.created || 0;
        }
        comp.available = checked[ref.full].version || ('new image ' + shortDigest(remote));
        if (checked[ref.full].created) comp.meta.releasedAt = checked[ref.full].created;
        comp.updateAvailable = true;
        updates++;
      }
      if (setting(ctx, 'checkTags', true)) {
        if (checked[ref.full].tag === undefined) checked[ref.full].tag = newerTag(ctx, ref);
        if (checked[ref.full].tag) {
          comps.push({ id: 'tag:' + name, name: name + ': ' + ref.tag + ' → ' + checked[ref.full].tag, group: 'image',
            installed: ref.tag, available: checked[ref.full].tag, updateAvailable: true, updatable: false,
            meta: { image: ref.full, note: 'pinned tag' } });
        }
      }
    } catch (e) {
      comp.meta.error = String(e.message || e);
      ctx.log(name + ': ' + comp.meta.error);
    }
    comps.push(comp);
  });

  var dangling = unusedImages(ctx, { images: dock(ctx, 'GET', '/images/json?filters=' + encodeURIComponent('{"dangling":["true"]}')).json || [],
    containers: list }).images;
  if (dangling.length) {
    var mb = Math.round(dangling.reduce(function (a, i) { return a + (i.Size || 0); }, 0) / 1048576);
    comps.push({ id: 'cleanup', name: 'Unused images', group: 'action', installed: dangling.length + ' images', available: mb + ' MB', updateAvailable: true, meta: { summary: mb + ' MB' } });
  }

  var space = diskUsage(ctx, { df: systemDF(ctx), volumes: setting(ctx, 'volumeCleanup', true) });
  comps = comps.concat(space.components);

  ctx.log(list.length + ' containers, ' + updates + ' with a newer image.');
  return {
    facts: { docker: ver.Version, api: ver.ApiVersion, os: ver.Os + '/' + ver.Arch, containers: list.length,
      running: list.filter(function (c) { return c.State === 'running'; }).length, unusedImages: dangling.length,
      unusedVolumes: space.unusedVolumes, buildCacheMB: space.buildCacheMB },
    components: comps
  };
}

// Build cache and volumes from /system/df (engines before API 1.42 ignore the type
// filter and answer with everything). Errors only cost the two rows.
function systemDF(ctx) {
  var r = ctx.docker.request('GET', '/system/df?type=build-cache&type=volume');
  if (r.status !== 200 || !r.json) {
    ctx.log('disk usage: HTTP ' + r.status);
    return {};
  }
  return r.json;
}

function toMB(bytes) { return Math.round((bytes || 0) / 1048576); }

// Pure, tested: the build-cache and unused-volume action rows. Build cache = what
// POST /build/prune removes: not in use, not shared with an image (its layers stay on
// disk anyway) and no BuildKit internals. Volumes = no container, running or
// stopped, refers to them (RefCount 0); deleting one deletes its data, so the row
// carries the deletes-data warning and is never picked by "update all" or auto rules.
function diskUsage(ctx, input) {
  var df = input.df || {};
  var out = { components: [], unusedVolumes: 0, buildCacheMB: 0 };
  var cache = (df.BuildCache || []).filter(function (b) { return !b.InUse && !b.Shared && b.Type !== 'internal' && b.Type !== 'frontend'; });
  var cacheBytes = cache.reduce(function (a, b) { return a + (b.Size || 0); }, 0);
  out.buildCacheMB = toMB(cacheBytes);
  if (cache.length && cacheBytes > 0) {
    out.components.push({ id: 'buildcache', name: 'Build cache', group: 'action', installed: cache.length + ' entries',
      available: out.buildCacheMB + ' MB', updateAvailable: true, meta: { summary: out.buildCacheMB + ' MB' } });
  }
  var vols = (df.Volumes || []).filter(function (v) { return v.UsageData && v.UsageData.RefCount === 0; });
  out.unusedVolumes = vols.length;
  if (vols.length && input.volumes !== false) {
    var bytes = vols.reduce(function (a, v) { return a + Math.max(0, v.UsageData.Size || 0); }, 0);
    var names = vols.map(function (v) { return v.Name.length > 24 ? v.Name.slice(0, 12) + '…' : v.Name; });
    out.components.push({ id: 'volumes', name: 'Unused volumes', group: 'action', installed: vols.length + ' volumes',
      available: toMB(bytes) + ' MB', updateAvailable: true,
      meta: { summary: toMB(bytes) + ' MB', warning: 'deletes-data', note: names.slice(0, 10).join(', ') + (names.length > 10 ? ', …' : '') } });
  }
  return out;
}

// Removes every volume no container refers to right now (listed again here, not taken
// from the scan). Docker refuses (409) a volume that got a container in between.
function pruneVolumes(ctx) {
  var r = dock(ctx, 'GET', '/volumes?filters=' + encodeURIComponent('{"dangling":["true"]}')).json || {};
  var removed = 0, kept = [];
  (r.Volumes || []).forEach(function (v) {
    var d = ctx.docker.request('DELETE', '/volumes/' + encodeURIComponent(v.Name));
    if (d.status === 204 || d.status === 200) removed++;
    else kept.push(v.Name + ' (' + ((d.json && d.json.message) || 'HTTP ' + d.status) + ')');
  });
  ctx.log('Removed ' + removed + ' unused volumes.' + (kept.length ? ' Kept: ' + kept.join(', ') : ''));
}

// Networks whose containers get their own LAN address (macvlan/ipvlan, Unraid's br0).
function lanNetworks(ctx) {
  var r = ctx.docker.request('GET', '/networks');
  var out = {};
  if (r.status === 200) (r.json || []).forEach(function (n) {
    if (n.Driver === 'macvlan' || n.Driver === 'ipvlan') out[n.Name] = n.Driver;
  });
  return out;
}

// discover(): containers, with address and MAC when they sit on a LAN network, so the
// entry combines with the same container seen by UniFi or a network scan.
function discover(ctx) {
  var lan = lanNetworks(ctx);
  return containers(ctx).filter(function (c) { return !ciJob(ctx, c.Names[0] || '').ci; }).map(function (c) {
    var name = (c.Names[0] || c.Id).replace(/^\//, '');
    var out = { externalId: name, name: name, host: '', kind: 'generic', state: c.State === 'running' ? 'running' : 'stopped' };
    var nets = (c.NetworkSettings && c.NetworkSettings.Networks) || {};
    Object.keys(nets).forEach(function (n) {
      var e = nets[n] || {};
      var ip = e.IPAddress || (e.IPAMConfig && e.IPAMConfig.IPv4Address) || '';
      if (!lan[n] || !ip || out.host) return;
      out.host = ip;
      if (lan[n] === 'macvlan' && e.MacAddress) out.mac = e.MacAddress.toLowerCase();
    });
    return out;
  });
}

function recreate(ctx, name, newImage) {
  var old = dock(ctx, 'GET', '/containers/' + encodeURIComponent(name) + '/json').json;
  if (isSelf(ctx, { Id: old.Id })) throw new Error(name + ' is Homewarden itself; update it from the host');
  if (newImage) {
    ctx.log(name + ': switching image ' + old.Config.Image + ' -> ' + newImage);
    old.Config.Image = newImage;
  }
  var ref = parseRef(old.Config.Image);
  ctx.log(name + ': pulling ' + ref.full);
  var pull = pullImage(ctx, ref);
  var errLine = /"error":\s*"([^"]+)"/.exec(pull.body);
  if (errLine) throw new Error('pull failed: ' + errLine[1]);
  var img = dock(ctx, 'GET', '/images/' + encodeURIComponent(old.Config.Image) + '/json').json;
  if (img.Id === old.Image) {
    ctx.log(name + ': already on the newest image');
    return;
  }
  var wasRunning = old.State.Running;
  var safety = setting(ctx, 'safetyNet', false);
  var tmp = name + '-hw-old';
  if (wasRunning) { ctx.log(name + ': stopping'); dock(ctx, 'POST', '/containers/' + old.Id + '/stop?t=30'); }
  if (safety) {
    dock(ctx, 'POST', '/containers/' + old.Id + '/rename?name=' + encodeURIComponent(tmp));
  } else {
    // Same as Unraid's own update: the old container goes, the new one replaces it.
    dock(ctx, 'DELETE', '/containers/' + old.Id);
  }

  var cfg = JSON.parse(JSON.stringify(old.Config));
  if (cfg.Hostname && old.Id.indexOf(cfg.Hostname) === 0) delete cfg.Hostname; // auto-assigned, not a user setting
  var nets = old.NetworkSettings.Networks || {};
  var names = Object.keys(nets);
  var mode = old.HostConfig.NetworkMode || '';
  // On macvlan networks (Unraid's br0) the MAC is what the router knows the container
  // by: DHCP reservations and UniFi names. Since API 1.44 it lives on the endpoint, so
  // it has to be copied there or the new container gets a random one. Bridge MACs are
  // Docker's own choice and are left alone.
  var macvlan = {};
  names.forEach(function (n) {
    var info = ctx.docker.request('GET', '/networks/' + encodeURIComponent(n));
    macvlan[n] = info.status === 200 && info.json && info.json.Driver === 'macvlan';
  });
  var endpoint = function (n) {
    var e = nets[n];
    var out = { IPAMConfig: e.IPAMConfig, Links: e.Links, Aliases: (e.Aliases || []).filter(function (a) { return old.Id.indexOf(a) !== 0; }) };
    if (macvlan[n] && e.MacAddress) out.MacAddress = e.MacAddress;
    return out;
  };
  cfg.HostConfig = old.HostConfig;
  var first = null;
  if (names.length && mode.indexOf('container:') !== 0 && mode !== 'host') {
    first = names.indexOf(mode) >= 0 ? mode : names[0];
    cfg.NetworkingConfig = { EndpointsConfig: {} };
    cfg.NetworkingConfig.EndpointsConfig[first] = endpoint(first);
  }

  // Creates and starts a container from cfg with the given image; returns its id.
  function launch(image) {
    var c = JSON.parse(JSON.stringify(cfg));
    c.Image = image;
    var created = dock(ctx, 'POST', '/containers/create?name=' + encodeURIComponent(name), c).json;
    try {
      names.forEach(function (n) {
        if (n === first || mode.indexOf('container:') === 0 || mode === 'host') return;
        dock(ctx, 'POST', '/networks/' + encodeURIComponent(n) + '/connect', { Container: created.Id, EndpointConfig: endpoint(n) });
      });
      if (wasRunning) {
        dock(ctx, 'POST', '/containers/' + created.Id + '/start');
        ctx.sleep(5000);
        var st = dock(ctx, 'GET', '/containers/' + created.Id + '/json').json.State;
        if (!st.Running) throw new Error('the new container stopped right away (exit code ' + st.ExitCode + ')');
      }
    } catch (e) {
      ctx.docker.request('DELETE', '/containers/' + created.Id + '?force=1');
      throw e;
    }
    return created.Id;
  }

  try {
    ctx.log(name + ': creating the new container');
    launch(old.Config.Image);
  } catch (e) {
    var why = String(e.message || e);
    if (safety) {
      ctx.log(name + ': ' + why + '. Restoring the old container.');
      dock(ctx, 'POST', '/containers/' + old.Id + '/rename?name=' + encodeURIComponent(name));
      if (wasRunning) dock(ctx, 'POST', '/containers/' + old.Id + '/start');
      throw new Error(name + ': update rolled back: ' + why);
    }
    // No safety net: the old container is gone, but its image is still there.
    ctx.log(name + ': ' + why + '. Recreating it from the previous image.');
    try {
      launch(old.Image);
      throw new Error(name + ': new image failed (' + why + '); running the previous image again');
    } catch (e2) {
      if (String(e2.message).indexOf('running the previous image again') >= 0) throw e2;
      throw new Error(name + ': update failed and the previous image did not start either: ' + why);
    }
  }
  var keptOld = false;
  if (!safety) {
    ctx.log(name + ': updated');
  } else if (setting(ctx, 'removeOld', true)) {
    dock(ctx, 'DELETE', '/containers/' + old.Id);
    ctx.log(name + ': updated, old container removed');
  } else {
    keptOld = true;
    ctx.log(name + ': updated, old container kept as ' + tmp);
  }
  if (!keptOld && setting(ctx, 'removeOldImage', true)) removeImage(ctx, name, old.Image);
}

// The previous image is untagged after the pull. Unraid deletes it after its own
// updates; do the same unless another container still uses it (Docker answers 409).
function removeImage(ctx, name, id) {
  var r = ctx.docker.request('DELETE', '/images/' + encodeURIComponent(id));
  if (r.status === 200) ctx.log(name + ': previous image removed');
  else if (r.status !== 404) ctx.log(name + ': previous image kept (' + (r.json && r.json.message || 'HTTP ' + r.status) + ')');
}

function update(ctx, ids) {
  var targets = [];
  var switches = [];
  var failed = [];
  var cleanup = ids.indexOf('cleanup') >= 0;
  if (ids.indexOf('*') >= 0) {
    detect(ctx).components.forEach(function (c) {
      if (c.group === 'container' && c.updateAvailable && c.updatable) targets.push(c.name);
    });
  } else {
    ids.forEach(function (id) {
      if (id.indexOf('ctr:') !== 0) return;
      var at = id.indexOf('@');
      if (at > 0) { switches.push({ name: id.slice(4, at), tag: id.slice(at + 1) }); return; }
      targets.push(id.slice(4));
    });
  }
  ids.filter(function (id) { return id.indexOf('rebuild:') === 0; }).forEach(function (id) { rebuild(ctx, id.slice(8)); });
  switches.forEach(function (sw) {
    if (!/^[A-Za-z0-9_.\-]{1,128}$/.test(sw.tag)) throw new Error('invalid tag ' + sw.tag);
    var cur = dock(ctx, 'GET', '/containers/' + encodeURIComponent(sw.name) + '/json').json;
    var ref = parseRef(cur.Config.Image);
    try { recreate(ctx, sw.name, ref.name + ':' + sw.tag); } catch (e) { failed.push(sw.name); ctx.log(String(e.message || e)); }
  });
  targets.forEach(function (name) {
    try { recreate(ctx, name); } catch (e) { failed.push(name); ctx.log(String(e.message || e)); }
  });
  if (cleanup) {
    var r = dock(ctx, 'POST', '/images/prune?filters=' + encodeURIComponent('{"dangling":["true"]}')).json;
    ctx.log('Removed ' + ((r.ImagesDeleted || []).length) + ' unused images, freed ' + Math.round((r.SpaceReclaimed || 0) / 1048576) + ' MB.');
  }
  if (ids.indexOf('buildcache') >= 0) {
    var b = dock(ctx, 'POST', '/build/prune').json || {};
    ctx.log('Removed ' + ((b.CachesDeleted || []).length) + ' build cache entries, freed ' + toMB(b.SpaceReclaimed) + ' MB.');
  }
  if (ids.indexOf('volumes') >= 0) pruneVolumes(ctx);
  if (failed.length) throw new Error('Not updated: ' + failed.join(', '));
  return { updated: targets.length - failed.length };
}

// metrics(ctx): CPU and memory of every running container. stream=false makes Docker
// take two samples one second apart, so the CPU share is real.
function metrics(ctx) {
  var out = { containers: [] };
  containers(ctx).filter(function (c) { return c.State === 'running'; }).forEach(function (c) {
    try {
      var st = dock(ctx, 'GET', '/containers/' + c.Id + '/stats?stream=false').json;
      var cpuD = st.cpu_stats.cpu_usage.total_usage - st.precpu_stats.cpu_usage.total_usage;
      var sysD = (st.cpu_stats.system_cpu_usage || 0) - (st.precpu_stats.system_cpu_usage || 0);
      var cpus = st.cpu_stats.online_cpus || (st.cpu_stats.cpu_usage.percpu_usage || []).length || 1;
      var cache = st.memory_stats.stats ? (st.memory_stats.stats.inactive_file || st.memory_stats.stats.cache || 0) : 0;
      out.containers.push({ name: (c.Names[0] || c.Id).replace(/^\//, ''),
        cpu: sysD > 0 ? Math.round(1000 * cpuD / sysD * cpus) / 10 : 0,
        memMB: Math.round(((st.memory_stats.usage || 0) - cache) / 1048576) });
    } catch (e) {}
  });
  return out;
}

// ---- private registry, versions, rebuild, changelog

function b64(str) {
  // btoa is not available in the sandbox; this handles ASCII credentials.
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', out = '', i = 0;
  while (i < str.length) {
    var a = str.charCodeAt(i++), b = str.charCodeAt(i++), c = str.charCodeAt(i++);
    var n = (a << 16) | ((b || 0) << 8) | (c || 0);
    out += chars[(n >> 18) & 63] + chars[(n >> 12) & 63] + (isNaN(b) ? '=' : chars[(n >> 6) & 63]) + (isNaN(c) ? '=' : chars[n & 63]);
  }
  return out;
}

// Up to three private registries, each with its own login (registryHost/registryLogin,
// registryHost2/registryLogin2, registryHost3/registryLogin3).
var LOGIN_SLOTS = ['', '2', '3'];
function registryHosts(ctx) {
  return LOGIN_SLOTS.map(function (n) { return String(setting(ctx, 'registryHost' + n, '')).trim(); }).filter(function (h) { return h; });
}
function privateLogin(ctx, ref) {
  for (var i = 0; i < LOGIN_SLOTS.length; i++) {
    var host = String(setting(ctx, 'registryHost' + LOGIN_SLOTS[i], '')).trim();
    if (host && host === ref.domain) return ctx.secret('registryLogin' + LOGIN_SLOTS[i]);
  }
  return null;
}

function pullImage(ctx, ref) {
  var headers = null;
  var login = privateLogin(ctx, ref);
  if (login) headers = { 'X-Registry-Auth': b64(JSON.stringify({ username: login.username, password: login.secret, serveraddress: ref.domain })) };
  return dock(ctx, 'POST', '/images/create?fromImage=' + encodeURIComponent((ref.domain === 'docker.io' ? '' : ref.domain + '/') + ref.repo) + '&tag=' + encodeURIComponent(ref.tag), null, headers);
}

// choices(ctx, componentId): tags the container can switch to, newest first, plus the
// images already on the host (instant rollback).
function choices(ctx, id) {
  if (!id || id.indexOf('ctr:') !== 0) return { choices: [] };
  var name = id.slice(4);
  var cur = dock(ctx, 'GET', '/containers/' + encodeURIComponent(name) + '/json').json;
  var ref = parseRef(cur.Config.Image);
  var local = (dock(ctx, 'GET', '/images/json').json || []).reduce(function (acc, im) {
    (im.RepoTags || []).forEach(function (t) {
      var r = parseRef(t);
      if (r.name === ref.name && r.tag !== ref.tag) acc.push({ value: r.tag, label: r.tag, note: 'on this host' });
    });
    return acc;
  }, []);
  var remote = [];
  try {
    var tags = allTags(ctx, ref).slice();
    // Version tags (1.2.3, v1.2, 2024.11.01, 1.2.3-ls45) first, newest first; other
    // named tags after them; signatures and per-architecture tags left out.
    var isVer = function (t) { return /^v?\d+(\.\d+)+([-+._][0-9a-z.]+)?$/i.test(t); };
    tags = tags.filter(function (t) { return t !== ref.tag && !/(sig|att|sbom)$/.test(t) && !/(amd64|arm64|armv7|arm\.v\d|armhf|i386|ppc64le|s390x)/.test(t); });
    tags.sort(function (a, b) {
      var va = isVer(a), vb = isVer(b);
      if (va !== vb) return va ? -1 : 1;
      return va ? ctx.util.compareVersions(b, a) : (a < b ? -1 : 1);
    });
    remote = tags.slice(0, 40).map(function (t) { return { value: t, label: t }; });
  } catch (e) { ctx.log('tags: ' + (e.message || e)); }
  var seen = {};
  return { current: ref.tag, choices: local.concat(remote).filter(function (c) { if (seen[c.value]) return false; seen[c.value] = 1; return true; }) };
}

// repoOf turns an image source label into {api, owner, repo, kind} for GitHub or the
// user's Gitea (the private registry host, or an extra registry).
function repoOf(ctx, src) {
  var m = /^https?:\/\/([^\/]+)\/([^\/]+)\/([^\/#?]+?)(\.git)?\/?$/.exec(src);
  if (!m) return null;
  if (m[1] === 'github.com') return { kind: 'github', api: 'https://api.github.com/repos/' + m[2] + '/' + m[3], owner: m[2], repo: m[3] };
  var hosts = (setting(ctx, 'extraRegistries', '') + ',' + registryHosts(ctx).join(',')).split(',').map(function (h) { return h.trim(); });
  if (hosts.indexOf(m[1]) >= 0) return { kind: 'gitea', api: 'https://' + m[1] + '/api/v1/repos/' + m[2] + '/' + m[3], owner: m[2], repo: m[3] };
  return null;
}

function rebuild(ctx, name) {
  var cur = dock(ctx, 'GET', '/containers/' + encodeURIComponent(name) + '/json').json;
  var img = dock(ctx, 'GET', '/images/' + encodeURIComponent(cur.Image) + '/json').json;
  var src = (img.Config && img.Config.Labels && img.Config.Labels['org.opencontainers.image.source']) || '';
  var repo = repoOf(ctx, src);
  var tok = ctx.secret('rebuildToken');
  if (!repo || !tok) throw new Error(name + ': no source repository label or no rebuild token');
  var auth = repo.kind === 'github' ? 'Bearer ' + tok.secret : 'token ' + tok.secret;
  var info = ctx.http.request({ url: repo.api, headers: { Authorization: auth, Accept: 'application/json' } });
  var branch = (info.json && info.json.default_branch) || 'main';
  var wf = setting(ctx, 'rebuildWorkflow', 'docker.yml');
  var r = ctx.http.request({ method: 'POST', url: repo.api + '/actions/workflows/' + encodeURIComponent(wf) + '/dispatches',
    headers: { Authorization: auth, Accept: 'application/json' }, body: { ref: branch } });
  if (r.status >= 300) throw new Error(name + ': starting ' + wf + ' failed: HTTP ' + r.status + ' ' + (r.body || '').slice(0, 200));
  ctx.log(name + ': started ' + wf + ' on ' + repo.owner + '/' + repo.repo + ' (' + branch + '). The new image shows up as an update once the build is done.');
}

// changelog(ctx, componentId): release notes of the image's GitHub repository.
function changelog(ctx, id) {
  var name = (id || '').replace(/^(ctr|tag):/, '').split(':')[0].split('@')[0];
  var cur = dock(ctx, 'GET', '/containers/' + encodeURIComponent(name) + '/json').json;
  var img = dock(ctx, 'GET', '/images/' + encodeURIComponent(cur.Image) + '/json').json;
  var src = (img.Config && img.Config.Labels && img.Config.Labels['org.opencontainers.image.source']) || '';
  var m = /^https?:\/\/github\.com\/([^\/]+)\/([^\/#?]+?)(\.git)?\/?$/.exec(src);
  if (!m) return { text: '', url: src };
  var r = ctx.http.request({ url: 'https://api.github.com/repos/' + m[1] + '/' + m[2] + '/releases?per_page=3', headers: { Accept: 'application/vnd.github+json' } });
  var rel = (r.json || []).map(function (x) { return '## ' + (x.name || x.tag_name) + '\n\n' + (x.body || '').trim(); }).join('\n\n');
  return { text: rel.slice(0, 20000), url: 'https://github.com/' + m[1] + '/' + m[2] + '/releases' };
}
