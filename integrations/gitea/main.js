// Gitea / Forgejo integration for Homewarden (beta).
//
// Lists open pull requests (Renovate, Dependabot and your own) across the repositories
// the token can see, plus open PRs of chosen GitHub repositories. Shown under
// "Waiting for you" on the overview. The Gitea version is compared with the newest
// release (notify only; the container is updated through the Docker integration).

function setting(ctx, key, def) {
  var v = ctx.settings[key];
  return v === undefined || v === null || v === '' ? def : v;
}

function base(ctx) {
  var https = !!setting(ctx, 'https', false);
  return (https ? 'https' : 'http') + '://' + ctx.device.host + ':' + setting(ctx, 'port', https ? 443 : 3000);
}

var BOTS = /renovate|dependabot|bot\b|\[bot\]/i;

function gitea(ctx, path) {
  var cred = ctx.secret('token');
  if (!cred) throw new Error('Pick the Gitea access token in the integration setup.');
  var r = ctx.http.request({ method: 'GET', url: base(ctx) + '/api/v1' + path, insecure: true, timeout: 30,
    headers: { Authorization: 'token ' + cred.secret, Accept: 'application/json' } });
  if (r.status === 401 || r.status === 403) throw new Error('Gitea refused the token (needs read:repository and read:issue).');
  if (r.status >= 400) throw new Error('Gitea GET ' + path + ': HTTP ' + r.status);
  return r.json;
}

// GET that returns {status, json} instead of throwing, for endpoints older Gitea
// versions or non-admin tokens do not have.
function giteaTry(ctx, path) {
  var cred = ctx.secret('token');
  var r = ctx.http.request({ method: 'GET', url: base(ctx) + '/api/v1' + path, insecure: true, timeout: 30,
    headers: { Authorization: 'token ' + cred.secret, Accept: 'application/json' } });
  return { status: r.status, json: r.json };
}

// First endpoint that answers 200 (admin view first, then the token's own user).
function firstOK(ctx, paths) {
  var last = 0;
  for (var i = 0; i < paths.length; i++) {
    var r = giteaTry(ctx, paths[i]);
    if (r.status === 200) return r.json || {};
    last = r.status;
  }
  return { status: last };
}

// Pure, tested: the newest finished run per repository + workflow + branch, failed
// ones listed (pull request runs left out: they belong to the PR). Runs are newest
// first as the API returns them.
function failedRuns(ctx, input) {
  var seen = {}, out = [];
  (input.runs || []).forEach(function (r) {
    if (r.event === 'pull_request' || r.event === 'pull_request_target' || r.status !== 'completed') return;
    var repo = (r.repository && r.repository.full_name) || '';
    var wf = String(r.path || '').replace(/@.*$/, '').split('/').pop();
    var key = repo + '|' + wf + '|' + (r.head_branch || '');
    if (seen[key]) return;
    seen[key] = true;
    if (r.conclusion === 'failure') {
      out.push({ repo: repo, workflow: wf, branch: r.head_branch || '', title: r.display_title || '', url: r.html_url || '',
        at: Math.floor(Date.parse(r.completed_at || r.started_at || '') / 1000) || 0 });
    }
  });
  return { failed: out };
}

// Pure, tested: runners that are offline and not disabled.
function offlineRunners(ctx, input) {
  return { offline: (input.runners || []).filter(function (r) { return r.status === 'offline' && !r.disabled; })
    .map(function (r) { return r.name || ('#' + r.id); }) };
}

// Actions: runners (Gitea 1.24+) and workflow runs (1.25+). An endpoint the version
// or token does not offer is noted in facts, not an error.
function actions(ctx, facts, warnings, details) {
  var rn = firstOK(ctx, ['/admin/actions/runners?limit=50', '/user/actions/runners?limit=50']);
  if (rn.runners) {
    var off = offlineRunners(ctx, { runners: rn.runners }).offline;
    facts.runners = rn.runners.length;
    facts.offlineRunners = off.length;
    if (off.length) { warnings.push('gitea_runner_offline'); details.gitea_runner_offline = off.join(', '); }
  } else {
    facts.runnersApi = 'HTTP ' + rn.status;
    ctx.log('Runners not readable (HTTP ' + rn.status + (rn.status === 403 ? ': the token needs read:admin for instance runners, read:user for your own' : '; needs Gitea 1.24+') + ').');
  }
  var rr = firstOK(ctx, ['/admin/actions/runs?limit=50', '/user/actions/runs?limit=50']);
  if (rr.workflow_runs) {
    var failed = failedRuns(ctx, { runs: rr.workflow_runs }).failed;
    facts.failedRuns = failed;
    facts.failedRunCount = failed.length;
    if (failed.length) {
      warnings.push('gitea_actions_failed');
      details.gitea_actions_failed = failed.map(function (f) { return f.repo + ' ' + f.workflow + (f.branch ? ' (' + f.branch + ')' : ''); }).join(', ');
    }
  } else {
    facts.runsApi = 'HTTP ' + rr.status;
    ctx.log('Workflow runs not readable (HTTP ' + rr.status + (rr.status === 403 ? ': the token needs read:user (or read:admin)' : '; needs Gitea 1.25+') + ').');
  }
}

function github(ctx, path) {
  var headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'Homewarden' };
  var cred = ctx.secret('githubToken');
  if (cred) headers.Authorization = 'Bearer ' + cred.secret;
  var r = ctx.http.request({ method: 'GET', url: 'https://api.github.com' + path, timeout: 30, headers: headers });
  if (r.status >= 400) throw new Error('GitHub GET ' + path + ': HTTP ' + r.status);
  return r.json;
}

function detect(ctx) {
  var ver = (gitea(ctx, '/version') || {}).version || '';
  var prs = [];
  // Issues search across every repository the token can read.
  for (var page = 1; page <= 5; page++) {
    var list = gitea(ctx, '/repos/issues/search?type=pulls&state=open&limit=50&page=' + page) || [];
    list.forEach(function (i) {
      var user = (i.user && i.user.login) || '';
      prs.push({ forge: 'gitea', repo: (i.repository && i.repository.full_name) || '', number: i.number, title: i.title, author: user,
        bot: BOTS.test(user), url: i.html_url, created: Math.floor(Date.parse(i.created_at) / 1000) || 0 });
    });
    if (list.length < 50) break;
  }
  String(setting(ctx, 'githubRepos', '')).split(',').map(function (s) { return s.trim(); }).filter(Boolean).forEach(function (repo) {
    if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) { ctx.log('Skipping "' + repo + '": use owner/repo'); return; }
    try {
      (github(ctx, '/repos/' + repo + '/pulls?state=open&per_page=50') || []).forEach(function (p) {
        var user = (p.user && p.user.login) || '';
        prs.push({ forge: 'github', repo: repo, number: p.number, title: p.title, author: user, bot: BOTS.test(user) || (p.user && p.user.type === 'Bot'),
          url: p.html_url, created: Math.floor(Date.parse(p.created_at) / 1000) || 0 });
      });
    } catch (e) { ctx.log(repo + ': ' + (e.message || e)); }
  });
  prs.sort(function (a, b) { return b.created - a.created; });
  var facts = { version: ver, openPRs: prs.length, botPRs: prs.filter(function (p) { return p.bot; }).length, pullRequests: prs.slice(0, 100) };

  // Forgejo 7+ reports "<forgejo>+gitea-<compatible gitea>" (e.g. 11.0.1+gitea-1.22.0).
  var forgejo = /forgejo|\+gitea-/i.test(ver);
  var comp = { id: 'app', name: forgejo ? 'Forgejo' : 'Gitea', group: 'app', installed: ver.replace(/\+.*$/, ''), available: '',
    updateAvailable: false, updatable: false, meta: { note: 'Update the container through the Docker integration.' } };
  if (!forgejo && setting(ctx, 'releaseCheck', true)) {
    try {
      var rel = github(ctx, '/repos/go-gitea/gitea/releases/latest');
      if (rel && rel.tag_name) {
        comp.available = String(rel.tag_name).replace(/^v/, '');
        comp.updateAvailable = !!comp.installed && ctx.util.compareVersions(comp.available, comp.installed) > 0;
        comp.meta.changelog = rel.html_url;
      }
    } catch (e) { ctx.log('Release check: ' + (e.message || e)); }
  }
  if (!forgejo && setting(ctx, 'actionsCheck', true)) {
    var warnings = [], details = {};
    try { actions(ctx, facts, warnings, details); } catch (e) { ctx.log('Actions: ' + (e.message || e)); }
    if (warnings.length) { facts.warnings = warnings; facts.warningDetails = details; }
  }
  ctx.log('Gitea ' + (ver || '?') + ': ' + prs.length + ' open pull requests (' + facts.botPRs + ' from bots).');
  return { facts: facts, components: [comp] };
}
