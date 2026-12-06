import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const directory = mkdtempSync(join(tmpdir(), 'heat-boundary-'));
const database = join(directory, 'approval.sqlite');
const keys = generateKeyPairSync('ed25519');
const keyFile = join(directory, 'synthetic-key.pem');
writeFileSync(keyFile, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const slot = Math.floor(Date.now() / 60_000) * 60_000 - 60_000;
const site = 'river-cluster';

function path(source, target, ports, protocol = 'tcp') {
  return { source, target, protocol, ports };
}

const dispatchPath = path('relay', 'desk', [4100, 4102]);
const hardDeny = path('admin', 'relay', [1000, 9999]);
const network = {
  site, version: 1,
  zones: [
    { id: 'relay', networks: ['192.0.2.0/28'] },
    { id: 'desk', networks: ['198.51.100.0/28'] },
    { id: 'admin', networks: ['203.0.113.0/28'] },
  ],
  collectors: [{ id: 'collector', zone: 'relay',
    publicKey: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
  contracts: [
    { id: 'required-uplink', kind: 'required', path: dispatchPath, minimum: 2 },
    { id: 'no-admin-ingress', kind: 'forbidden', path: hardDeny, minimum: 0 },
  ],
};

function policy(id, rules) {
  return { site, version: 1, id, rules };
}

const baseRule = { id: 'dispatch', action: 'allow', path: dispatchPath };
const baseline = policy('baseline', [baseRule]);
const candidate = policy('new-zone-version', [baseRule,
  { id: 'handoff', action: 'allow', path: path('relay', 'desk', [6100, 6101], 'udp') }]);
const denied = policy('unsafe-preview', [
  { id: 'temporary-rule', action: 'allow', path: path('admin', 'relay', [1460, 1470]) },
  baseRule,
]);

function material(filename, doc) {
  const path = join(directory, filename + '.json');
  writeFileSync(path, JSON.stringify(doc));
  return path;
}

function invoke(command, args, error = null) {
  const child = spawnSync(process.execPath, ['cmd/main.js', command, ...args], {
    encoding: 'utf8', timeout: 5000,
  });
  if (error) {
    assert.equal(child.status, 1, child.stderr);
    assert.ok(child.stderr.includes(error), child.stderr);
    return null;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

function action(command, args = [], error = null) {
  return invoke(command, ['--database', database, ...args], error);
}

function deposit(state, count) {
  const document = {
    site, version: 1, slot, collector: 'collector', status: state,
    flows: [{ source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4101,
      result: 'passed', count }],
  };
  const signed = invoke('sign', ['--input', material(state, document), '--private-key', keyFile]);
  return action('submit', ['--input', material(state + '-signed', signed)]);
}

try {
  const registered = action('init', [
    '--network', material('network', network), '--baseline', material('baseline', baseline),
  ]);
  action('stage', ['--input', material('unsafe', denied)]);
  const early = action('precheck');
  assert.deepEqual(early.violationsByContract['no-admin-ingress'][0].ports, [1460, 1470]);
  action('stage', ['--input', material('candidate', candidate)]);
  const queryWindow = ['--from', String(slot), '--through', String(slot + 60_000)];
  const partial = deposit('partial', 1);
  const incomplete = action('review', queryWindow);
  assert.deepEqual(incomplete.report.blockers, ['coverage-incomplete', 'mandatory-observation-missing']);
  const final = deposit('complete', 5);
  const provenance = action('observation', ['--collector', 'collector', '--slot', String(slot)]);
  assert.equal(provenance.timeline[0].digest, partial.digest);
  assert.equal(provenance.timeline[1].digest, final.digest);
  assert.equal(provenance.timeline[1].newlyObserved, 4);
  const approval = ['--expects', 'baseline', '--operator', 'operator-rehearsal'];
  action('approval', [...approval, '--digest', incomplete.digest, '--allow-expansion'], 'review_stale');
  const report = action('review', queryWindow);
  assert.deepEqual(report.report.blockers, []);
  assert.deepEqual(report.report.warnings, ['expanded-scope']);
  action('approval', [...approval, '--digest', report.digest], 'expansion_not_acknowledged');
  const verified = action('approval', [...approval, '--digest', report.digest, '--allow-expansion']);
  assert.equal(verified.policy, 'new-zone-version');
  assert.equal(action('approval', [...approval, '--digest', report.digest, '--allow-expansion']).duplicate, true);
  const historical = action('audit', ['--digest', incomplete.digest]);
  assert.equal(historical.consistent, true);
  assert.equal(historical.approval, null);
  const audit = action('audit', ['--digest', report.digest]);
  assert.equal(audit.approval.operator, 'operator-rehearsal');
  const portable = action('pack', ['--digest', report.digest]);
  const verificationArgs = ['--network-digest', registered.networkDigest, '--review-digest', report.digest];
  const verifiedOffline = invoke('verify', [
    '--input', material('offline-proof', portable), ...verificationArgs,
  ]);
  assert.equal(verifiedOffline.coverageComplete, true);
  assert.equal(verifiedOffline.inputCount, 1);
  assert.equal(verifiedOffline.proposed.id, verified.policy);
  const altered = structuredClone(portable);
  altered.window.from -= 60_000;
  invoke('verify', ['--input', material('different-window', altered), ...verificationArgs], 'packet_review');
  const ledger = action('ledger');
  assert.deepEqual(ledger.countedActivity, { initialized: 1, staged: 2, reviewed: 2, activated: 1 });
  const paged = action('history', ['--limit', '3']);
  assert.equal(paged.more, true);
  const subsequent = action('history', ['--after', String(paged.next)]);
  assert.equal(subsequent.events.at(-1).details.review, report.digest);
  const reverse = action('trace', [
    '--source', '198.51.100.2', '--target', '192.0.2.1', '--protocol', 'udp', '--port', '6100',
  ]);
  assert.equal(reverse.active.action, 'deny');
  assert.equal(reverse.active.reason, 'default-deny');
  const trace = action('trace', ['--source', '192.0.2.1', '--target', '198.51.100.2',
    '--protocol', 'udp', '--port', '6100']);
  assert.equal(trace.active.action, 'allow');
  assert.equal(trace.active.rule, 'handoff');
  console.log(JSON.stringify({
    prospectiveForbiddenPorts: early.violationsByContract['no-admin-ingress'][0].ports,
    staleReviewRejected: true, earlierReportReconstructed: historical.consistent,
    approvedReference: verified.policy,
    offlineReviewVerified: verifiedOffline.reviewDigest === report.digest,
    orderedEvents: paged.events.length + subsequent.events.length,
    openingAcknowledged: true, effectiveRule: trace.active.rule, reverseDenied: reverse.active.action === 'deny',
  }, null, 2));

  lowFrequencyScenario(directory, material, invoke, slot, site);
} finally {
  rmSync(directory, { recursive: true, force: true });
}

function lowFrequencyScenario(directory, material, invoke, slot, site) {
  const taskDb = join(directory, 'low-frequency.sqlite');
  const routineDb = join(directory, 'routine.sqlite');
  const authority = generateKeyPairSync('ed25519');
  const authorityKey = join(directory, 'task-authority.pem');
  writeFileSync(authorityKey, authority.privateKey.export({ format: 'pem', type: 'pkcs8' }),
    { mode: 0o600 });
  const collectorKey = join(directory, 'collector.pem');
  writeFileSync(collectorKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  const alertPath = path('relay', 'desk', [9200, 9201]);
  const taskNetwork = {
    site, version: 1,
    zones: [
      { id: 'relay', networks: ['192.0.2.0/28'] },
      { id: 'desk', networks: ['198.51.100.0/28'] },
      { id: 'admin', networks: ['203.0.113.0/28'] },
    ],
    collectors: [{ id: 'collector', zone: 'relay',
      publicKey: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
    contracts: [
      { id: 'required-uplink', kind: 'required', path: dispatchPath, minimum: 2 },
      { id: 'cold-alert-read', kind: 'required', path: alertPath, minimum: 1 },
      { id: 'no-admin-ingress', kind: 'forbidden', path: hardDeny, minimum: 0 },
    ],
    taskAuthorities: [{ id: 'duty-desk',
      publicKey: authority.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
    tasks: [{ id: 'low-temperature-alert', contract: 'cold-alert-read', authority: 'duty-desk' }],
  };
  const alertRule = { id: 'cold-alert-readonly', action: 'allow', path: alertPath };
  const taskBaseline = policy('task-baseline', [baseRule, alertRule]);
  const taskCandidate = policy('cold-alert-change', [baseRule,
    { id: 'cold-alert-readonly-v2', action: 'allow', path: path('relay', 'desk', [9200, 9203]) }]);
  const routineCandidate = policy('routine-only-change', [baseRule, alertRule,
    { id: 'routine-udp', action: 'allow', path: path('relay', 'desk', [6300, 6301], 'udp') }]);
  const windowArgs = ['--from', String(slot), '--through', String(slot + 60_000)];

  function local(command, args, error = null) {
    const child = spawnSync(process.execPath, ['cmd/main.js', command, '--database', taskDb, ...args],
      { encoding: 'utf8', timeout: 5000 });
    if (error) {
      assert.equal(child.status, 1, child.stderr);
      assert.ok(child.stderr.includes(error), child.stderr);
      return null;
    }
    assert.equal(child.status, 0, child.stderr);
    return JSON.parse(child.stdout);
  }

  function minuteDoc(status, flows) {
    return { site, version: 1, slot, collector: 'collector', status, flows };
  }

  function deposit(status, flows) {
    const signed = invoke('sign', ['--input', material('lf-' + status, minuteDoc(status, flows)),
      '--private-key', collectorKey]);
    return local('submit', ['--input', material('lf-' + status + '-signed', signed)]);
  }

  function taskRecord(occurred, window = { from: slot, through: slot + 60_000 }) {
    const doc = {
      version: 1, site, task: 'low-temperature-alert', occurred: occurred ? 'did-occur' : 'did-not-occur',
      window, zones: ['desk', 'relay'], collectors: ['collector'],
    };
    const signed = invoke('sign-task', ['--input', material('task-' + occurred, doc),
      '--private-key', authorityKey]);
    return local('submit-task', ['--input', material('task-' + occurred + '-signed', signed)]);
  }

  const registeredTask = local('init', ['--network', material('task-network', taskNetwork),
    '--baseline', material('task-baseline', taskBaseline)]);
  local('stage', ['--input', material('task-candidate', taskCandidate)]);
  const ordinary = [{ source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4101,
    result: 'passed', count: 5 }];
  deposit('partial', ordinary);

  const phaseOne = local('review', windowArgs);
  assert.deepEqual(phaseOne.report.blockers.sort(),
    ['coverage-incomplete', 'task-evidence-outstanding']);
  assert.equal(phaseOne.report.taskEvidence[0].status, 'not-triggered');
  assert.deepEqual(phaseOne.report.commitments.verifiedScope.map((entry) => entry.contract).sort(),
    ['no-admin-ingress', 'required-uplink']);
  local('approval', ['--digest', phaseOne.digest, '--expects', 'task-baseline',
    '--operator', 'duty-lead', '--allow-expansion'], 'review_blocked');

  taskRecord(true);
  const phaseTwo = local('review', windowArgs);
  assert.deepEqual(phaseTwo.report.blockers.sort(),
    ['coverage-incomplete', 'task-coverage-incomplete']);
  assert.equal(phaseTwo.report.taskEvidence[0].status, 'collection-broken');
  assert.deepEqual(phaseTwo.report.taskEvidence[0].missingSlots, [slot]);
  local('approval', ['--digest', phaseTwo.digest, '--expects', 'task-baseline',
    '--operator', 'duty-lead', '--allow-expansion'], 'review_blocked');

  deposit('complete', [...ordinary, { source: '192.0.2.1', target: '198.51.100.2',
    protocol: 'tcp', port: 9200, result: 'passed', count: 1 }]);
  const phaseThree = local('review', windowArgs);
  assert.deepEqual(phaseThree.report.blockers, []);
  assert.equal(phaseThree.report.taskEvidence[0].status, 'proven');
  assert.equal(phaseThree.report.taskEvidence[0].seen, 1);
  const activated = local('approval', ['--digest', phaseThree.digest, '--expects', 'task-baseline',
    '--operator', 'duty-lead', '--allow-expansion']);
  assert.equal(activated.policy, 'cold-alert-change');
  const handoverTicket = local('handover', ['--expects', 'cold-alert-change']);
  assert.equal(handoverTicket.handover.decision.taskEvidence[0].status, 'proven');
  const packet = local('pack', ['--digest', phaseThree.digest]);
  assert.equal(packet.version, 2);
  assert.equal(packet.taskRecords.length, 1);
  const offline = invoke('verify', ['--input', material('lf-packet', packet),
    '--network-digest', registeredTask.networkDigest, '--review-digest', phaseThree.digest]);
  assert.equal(offline.taskRecordCount, 1);
  assert.deepEqual(offline.findings.blockers, []);

  const routineChild = spawnSync(process.execPath, ['cmd/main.js', 'init', '--database', routineDb,
    '--network', material('task-network-copy', taskNetwork),
    '--baseline', material('task-baseline-copy', taskBaseline)], { encoding: 'utf8' });
  assert.equal(routineChild.status, 0, routineChild.stderr);
  function routine(command, args, error = null) {
    const child = spawnSync(process.execPath, ['cmd/main.js', command, '--database', routineDb, ...args],
      { encoding: 'utf8', timeout: 5000 });
    if (error) {
      assert.equal(child.status, 1, child.stderr);
      assert.ok(child.stderr.includes(error), child.stderr);
      return null;
    }
    assert.equal(child.status, 0, child.stderr);
    return JSON.parse(child.stdout);
  }
  routine('stage', ['--input', material('routine-candidate', routineCandidate)]);
  routine('submit', ['--input', material('lf-complete-signed',
    JSON.parse(spawnSync(process.execPath, ['cmd/main.js', 'sign', '--input',
      material('lf-routine-minute', minuteDoc('complete', ordinary)), '--private-key', collectorKey],
    { encoding: 'utf8' }).stdout))]);
  const routineReview = routine('review', windowArgs);
  assert.deepEqual(routineReview.report.blockers, []);
  assert.deepEqual(routineReview.report.commitments.withheld, []);
  const routineActivation = routine('approval', ['--digest', routineReview.digest,
    '--expects', 'task-baseline', '--operator', 'duty-lead', '--allow-expansion']);
  assert.equal(routineActivation.policy, 'routine-only-change');
  const routineTicket = routine('handover', ['--expects', 'routine-only-change']);
  assert.equal(routineTicket.handover.decision.basis, 'review');
  assert.equal(routineTicket.handover.decision.taskEvidence[0].status, 'not-triggered');

  console.log(JSON.stringify({
    lowFrequencyPhaseOne: phaseOne.report.blockers.find((code) => code === 'task-evidence-outstanding'),
    lowFrequencyPhaseTwo: phaseTwo.report.blockers.find((code) => code === 'task-coverage-incomplete'),
    lowFrequencyPhaseThree: phaseThree.report.taskEvidence[0].status,
    gatedHandoverBasis: handoverTicket.handover.decision.basis,
    offlinePacketVersion: packet.version,
    routineScopeApproved: routineActivation.policy,
  }, null, 2));
}
