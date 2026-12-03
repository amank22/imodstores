#!/usr/bin/env node
// Log a takedown notice in the collector admin panel (operator-side).
//
//   node log-notice.js <notice.txt> --email soc@phishlabs.com --name "PhishLabs Security Operations" \
//        [--org "PhishLabs (on behalf of X)"] [--reason dmca|trademark|impersonation|privacy|other] \
//        [--proof <url>] [--approve] [--yes]
//
// Without --yes it only READS: it asks the panel to parse the notice and prints what it would create.
// With --yes it creates the request (and approves it with --approve).
// Auth: ADMIN_TOKEN in the environment, or a proxy-injected credential for the panel host.
// Needs Node 18+. Never prints the token; never put it on the command line.
const fs = require('fs');

const argv = process.argv.slice(2);
const flag = n => argv.includes('--' + n);
const opt = n => { const i = argv.indexOf('--' + n); return i >= 0 ? argv[i + 1] : undefined; };
const file = argv.find(a => !a.startsWith('--') && fs.existsSync(a));
if (!file) { console.error('usage: node log-notice.js <notice.txt> --email <requester email> --name <requester name> [--org ..] [--reason ..] [--proof ..] [--approve] [--yes]'); process.exit(2); }

const base = (process.env.COLLECTOR_URL || 'https://collector.iappstores.com').replace(/\/$/, '');
const { spawnSync } = require('child_process');
const os = require('os'), path = require('path');

// Uses curl, not fetch: curl honours the environment's proxy and CA bundle (which can inject the
// panel credential); Node's fetch does not, and then lands on the Cloudflare Access sign-in page.
// The token is passed to curl on stdin (-K -), never on the command line.
function call(pathname, body) {
  const tmp = path.join(os.tmpdir(), 'takedown-' + process.pid + '.json');
  fs.writeFileSync(tmp, JSON.stringify(body), { mode: 0o600 });
  const cfg = ['header = "content-type: application/json"', 'header = "x-requested-with: collector"'];
  if (process.env.ADMIN_TOKEN) cfg.push('header = "authorization: Bearer ' + process.env.ADMIN_TOKEN + '"');
  const r = spawnSync('curl', ['-sS', '-m', '90', '-X', 'POST', base + pathname, '--data-binary', '@' + tmp,
    '-D', '-', '-K', '-'], { input: cfg.join('\n'), encoding: 'utf8', maxBuffer: 1 << 24 });
  fs.rmSync(tmp, { force: true });
  if (r.status !== 0) { console.error('curl failed: ' + (r.stderr || '').trim().slice(0, 300)); process.exit(1); }
  const out = r.stdout, i = out.lastIndexOf('\r\n\r\n');
  const head = out.slice(0, i), text = out.slice(i + 4);
  const status = +(head.match(/HTTP\/[\d.]+ (\d+)/g) || ['0']).pop().split(' ')[1];
  if (/cf-mitigated: challenge/i.test(head) || /just a moment|challenge-platform/i.test(text)) {
    console.error('Blocked by a Cloudflare challenge. Stop: do not work around it. Check the WAF skip rule for collector.iappstores.com/api/*.');
    process.exit(3);
  }
  let j;
  try { j = JSON.parse(text); } catch {
    const why = /Cloudflare Access/i.test(text) ? 'the Cloudflare Access sign-in page (no valid credential for the panel from here)' : 'a non-JSON reply';
    console.error(`HTTP ${status}: got ${why}. Set ADMIN_TOKEN, or run where the credential is injected.`);
    process.exit(4);
  }
  if (status < 200 || status >= 300) { console.error(`HTTP ${status}: ${j.error || text.slice(0, 200)}`); process.exit(1); }
  return j;
}

(async () => {
  const notice = fs.readFileSync(file, 'utf8');
  const email = opt('email'), name = opt('name');
  if (!email || !name) { console.error('--email and --name (the requester, normally the notice sender) are required'); process.exit(2); }

  const d = call('/api/takedowns/parse', { text: notice });
  const p = d.parsed;
  const apps = d.apps || [];
  const found = apps.filter(a => a.found);
  const reason = opt('reason') || p.reason || '';
  console.log(`Parsed by ${d.source}${d.llm_error ? ' (' + d.llm_error + ')' : ''}`);
  console.log(`  client:   ${p.client || '?'}`);
  console.log(`  detected: ${p.detected_at || '?'}`);
  console.log(`  reason:   ${reason || '? (pass --reason)'}${p.reason_note && !opt('reason') ? '  (' + p.reason_note + ')' : ''}`);
  for (const a of apps) console.log(`  app:      /${a.slug}  ${a.found ? a.name : 'NOT IN THE DIRECTORY (skipped)'}`);

  if (!flag('yes')) { console.log('\nDry run: nothing created. Re-run with --yes to create' + (flag('approve') ? ' and approve.' : '.')); return; }
  if (!found.length) { console.error('No app from the notice is in the directory.'); process.exit(1); }
  if (!reason) { console.error('No reason: pass --reason.'); process.exit(2); }

  const out = call('/api/takedowns', {
    requester_name: name, requester_email: email,
    requester_org: opt('org') || (p.client ? `${name.split(' ')[0]} (on behalf of ${p.client})` : ''),
    reason, proof_url: opt('proof') || p.proof_url || '', notice_text: notice,
    app_track_ids: found.map(a => a.track_id), app_slugs: found.map(a => a.slug),
    approve: flag('approve'), note: opt('note') || '',
  });
  const r = out.request;
  console.log(`\nRequest #${r.id}: ${r.status}, ${r.apps.length} app(s).`);
  if (flag('approve')) console.log(out.emailed ? `Requester emailed (${r.requester_email}).` : `Requester NOT emailed: ${out.email_error || out.approve_error}`);
})().catch(e => { console.error(e.message); process.exit(1); });
