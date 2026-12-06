import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { boundaryService } from '../release/service.js';
import { signObservation } from '../observe/wire.js';
import { signTaskRecord, verifyTaskRecord } from '../observe/task.js';
import { loadNetwork } from '../config/network.js';
import { SITE, SLOT, WINDOW, NOW, path, policy, BASE_RULE, flow, keys } from './sample.js';

const LOW_FREQUENCY = path('relay', 'desk', [7700, 7702]);
const GATED_RULE = { id: 'cold-alert-readonly', action: 'allow', path: LOW_FREQUENCY };
const GATED_REFRESH = { id: 'cold-alert-readonly-v2', action: 'allow',
  path: path('relay', 'desk', [7700, 7703]) };

function authority() {
  const pair = generateKeyPairSync('ed25519');
  return {
    ...pair,
    encoded: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

function taskNetwork(primary, issuer) {
  return {
    version: 1, site: SITE,
    zones: [
      { id: 'relay', networks: ['192.0.2.0/26'] },
      { id: 'desk', networks: ['198.51.100.0/24'] },
      { id: 'admin', networks: ['203.0.113.0/28'] },
    ],
    collectors: [{ id: 'relay-observer', zone: 'relay', publicKey: primary.encoded }],
    contracts: [
      { id: 'needed', kind: 'required', path: path('relay', 'desk', [4000, 4003]), minimum: 3 },
      { id: 'cold-alert-read', kind: 'required', path: LOW_FREQUENCY, minimum: 1 },
      { id: 'never', kind: 'forbidden', path: path('admin', 'relay', [4500, 6500]), minimum: 0 },
    ],
    taskAuthorities: [{ id: 'duty-desk', publicKey: issuer.encoded }],
    tasks: [{ id: 'low-temperature-alert', contract: 'cold-alert-read', authority: 'duty-desk' }],
  };
}

function taskDoc(overrides = {}) {
  return {
    version: 1, site: SITE, task: 'low-temperature-alert', occurred: 'did-occur',
    window: { from: SLOT, through: SLOT + 60_000 },
    zones: ['desk', 'relay'], collectors: ['relay-observer'], ...overrides,
  };
}

function harness(t) {
  const root = mkdtempSync(join(tmpdir(), 'heat-task-'));
  const database = join(root, 'task.sqlite');
  const primary = keys();
  const issuer = authority();
  let reading = NOW;
  const clock = () => reading;
  const service = boundaryService({ database, clock });
  t.after(() => {
    service.close();
    rmSync(root, { recursive: true, force: true });
  });
  const rawNetwork = taskNetwork(primary, issuer);
  service.install(rawNetwork, policy('baseline', [BASE_RULE, GATED_RULE]));
  return {
    primary, issuer, rawNetwork, service,
    setTime(time) { reading = time; },
    record(overrides = {}) {
      return service.submit(signObservation({
        version: 1, site: SITE, collector: 'relay-observer', slot: SLOT,
        status: 'complete', flows: [flow()], ...overrides,
      }, primary.privateKey));
    },
    recordTask(overrides = {}) {
      return service.submitTask(signTaskRecord(taskDoc(overrides), issuer.privateKey));
    },
    gatedCandidate() {
      return policy('cold-alert-change', [BASE_RULE, GATED_REFRESH]);
    },
    routineCandidate() {
      return policy('routine-change', [BASE_RULE, GATED_RULE,
        { id: 'routine-extra', action: 'allow', path: path('relay', 'desk', [5200, 5201], 'udp') }]);
    },
  };
}

function approvalInput(digest, overrides = {}) {
  return { digest, expectedActive: 'baseline', operator: 'duty-lead',
    allowExpansion: true, ...overrides };
}

test('a task record binds approved occurrence facts to contract, zones and collection scope', (t) => {
  const y = harness(t);
  const network = loadNetwork(y.rawNetwork);
  const signed = signTaskRecord(taskDoc({ occurred: 'did-not-occur' }), y.issuer.privateKey);
  const parsed = verifyTaskRecord(network, signed);
  assert.equal(parsed.task, 'low-temperature-alert');
  assert.equal(parsed.contract, 'cold-alert-read');
  assert.equal(parsed.occurred, false);
  assert.deepEqual(parsed.zones, ['desk', 'relay']);
  assert.deepEqual(parsed.collectors, ['relay-observer']);
  assert.throws(() => verifyTaskRecord(network,
    signTaskRecord(taskDoc({ zones: ['admin', 'relay'] }), y.issuer.privateKey)),
  { code: 'task_zones' });
  assert.throws(() => verifyTaskRecord(network,
    signTaskRecord(taskDoc({ collectors: ['ghost-collector'] }), y.issuer.privateKey)),
  { code: 'task_collector' });
  assert.throws(() => verifyTaskRecord(network,
    signTaskRecord(taskDoc(), y.primary.privateKey)), { code: 'bad_signature' });
  assert.throws(() => y.service.submitTask(signTaskRecord(taskDoc({ task: 'unknown-task' }),
    y.issuer.privateKey)), { code: 'unknown_task' });
  const stored = y.recordTask({ occurred: 'did-not-occur' });
  assert.equal(stored.occurred, false);
  assert.equal(y.service.submitTask(signTaskRecord(taskDoc({ occurred: 'did-not-occur' }),
    y.issuer.privateKey)).duplicate, true);
  assert.throws(() => y.recordTask(), { code: 'task_fact_conflict' });
});

test('phase one: without an approved alert the gated change cannot be promised, routine scope stays open', (t) => {
  const y = harness(t);
  y.service.stage(y.gatedCandidate());
  y.record();
  const review = y.service.review(WINDOW);
  const finding = review.report.taskEvidence[0];
  assert.equal(finding.status, 'not-triggered');
  assert.equal(finding.occurred, null);
  assert.deepEqual(review.report.blockers, ['task-evidence-outstanding']);
  assert.equal(review.report.commitments.withheld[0].reason, 'task-evidence-outstanding');
  assert.deepEqual(review.report.commitments.verifiedScope.map((entry) => entry.contract).sort(),
    ['needed', 'never']);
  assert.throws(() => y.service.approve(approvalInput(review.digest)), { code: 'review_blocked' });
  assert.equal(y.service.status().active.id, 'baseline');

  y.service.stage(y.routineCandidate());
  const routine = y.service.review(WINDOW);
  assert.deepEqual(routine.report.blockers, []);
  assert.deepEqual(routine.report.commitments.withheld, []);
  assert.equal(routine.report.taskEvidence[0].status, 'not-triggered');
  const activated = y.service.approve(approvalInput(routine.digest));
  assert.equal(activated.policy, 'routine-change');
  const ticket = y.service.handover('routine-change');
  assert.equal(ticket.handover.decision.basis, 'review');
  assert.equal(ticket.handover.decision.taskEvidence[0].status, 'not-triggered');
});

test('phase two: an approved alert with broken collection is withheld even when ordinary minutes are complete', (t) => {
  const y = harness(t);
  y.service.stage(y.gatedCandidate());
  y.recordTask();
  y.record({ status: 'partial', flows: [flow()] });
  const review = y.service.review(WINDOW);
  const finding = review.report.taskEvidence[0];
  assert.equal(finding.status, 'collection-broken');
  assert.deepEqual(finding.missingSlots, [SLOT]);
  assert.deepEqual(finding.collectors, ['relay-observer']);
  assert.deepEqual(review.report.blockers.sort(),
    ['coverage-incomplete', 'task-coverage-incomplete']);
  assert.equal(review.report.commitments.withheld[0].reason, 'task-coverage-incomplete');
  assert.throws(() => y.service.approve(approvalInput(review.digest)), { code: 'review_blocked' });
});

test('phase three: a signed matching observation during the alert window proves the gated path', (t) => {
  const y = harness(t);
  y.service.stage(y.gatedCandidate());
  y.recordTask();
  y.record({ flows: [
    flow(),
    { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 7700,
      result: 'passed', count: 1 },
  ] });
  const review = y.service.review(WINDOW);
  const finding = review.report.taskEvidence[0];
  assert.equal(finding.status, 'proven');
  assert.equal(finding.seen, 1);
  assert.equal(finding.minimum, 1);
  assert.deepEqual(review.report.blockers, []);
  assert.deepEqual(review.report.commitments.withheld, []);
  assert.equal(review.report.taskInputs.length, 1);
  const activated = y.service.approve(approvalInput(review.digest));
  assert.equal(activated.policy, 'cold-alert-change');
  const audit = y.service.reconstruct(review.digest);
  assert.equal(audit.consistent, true);
  assert.equal(audit.blockers.length, 0);
  const ticket = y.service.handover('cold-alert-change');
  assert.equal(ticket.handover.decision.taskEvidence[0].status, 'proven');
  const packet = y.service.pack(review.digest);
  assert.equal(packet.version, 2);
  assert.equal(packet.taskRecords.length, 1);
});

test('traffic from an unrelated path cannot stand in for the gated special path', (t) => {
  const y = harness(t);
  y.service.stage(y.gatedCandidate());
  y.recordTask();
  y.record({ flows: [flow(), flow({ port: 8800, result: 'dropped', count: 4 })] });
  const review = y.service.review(WINDOW);
  assert.equal(review.report.taskEvidence[0].status, 'observation-missing');
  assert.equal(review.report.taskEvidence[0].seen, 0);
  assert.deepEqual(review.report.blockers, ['task-observation-missing']);
  assert.throws(() => y.service.approve(approvalInput(review.digest)), { code: 'review_blocked' });
});

test('a did-not-occur record honestly explains the evidence gap but never unlocks the gated change', (t) => {
  const y = harness(t);
  y.service.stage(y.gatedCandidate());
  y.recordTask({ occurred: 'did-not-occur' });
  y.record();
  const review = y.service.review(WINDOW);
  const finding = review.report.taskEvidence[0];
  assert.equal(finding.status, 'not-triggered');
  assert.equal(finding.records[0].occurred, false);
  assert.deepEqual(review.report.blockers, ['task-evidence-outstanding']);
  assert.throws(() => y.service.approve(approvalInput(review.digest)), { code: 'review_blocked' });
  const ledger = y.service.ledger();
  assert.equal(ledger.consistent, true);
});

test('task authorities and collector keys must be separate, and task contracts must exist', (t) => {
  const primary = keys();
  const issuer = authority();
  const valid = taskNetwork(primary, issuer);
  assert.throws(() => loadNetwork({
    ...valid, taskAuthorities: [{ id: 'duty-desk', publicKey: primary.encoded }],
  }), { code: 'task_authority' });
  assert.throws(() => loadNetwork({
    ...valid, tasks: [{ id: 'bad', contract: 'missing-contract', authority: 'duty-desk' }],
  }), { code: 'task_contract' });
  assert.throws(() => loadNetwork({
    ...valid, tasks: [{ id: 'bad', contract: 'never', authority: 'duty-desk' }],
  }), { code: 'task_contract' });
});

test('a previous heating cycle success record cannot unlock a current gated change', (t) => {
  const primary = keys();
  const issuer = authority();
  const root = mkdtempSync(join(tmpdir(), 'heat-stale-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const database = join(root, 'stale.sqlite');
  let reading = SLOT - 90 * 86_400_000 + 120_000;
  const service = boundaryService({ database, clock: () => reading });
  t.after(() => service.close());
  service.install(taskNetwork(primary, issuer), policy('baseline', [BASE_RULE, GATED_RULE]));
  service.stage(policy('cold-alert-change', [BASE_RULE, GATED_REFRESH]));
  const oldWindow = { from: SLOT - 90 * 86_400_000, through: SLOT - 90 * 86_400_000 + 60_000 };
  service.submitTask(signTaskRecord(taskDoc({ window: oldWindow }), issuer.privateKey));
  reading = NOW;
  service.submit(signObservation({
    version: 1, site: SITE, collector: 'relay-observer', slot: SLOT, status: 'complete',
    flows: [flow()],
  }, primary.privateKey));
  const review = service.review(WINDOW);
  const finding = review.report.taskEvidence[0];
  assert.equal(finding.status, 'not-triggered');
  assert.equal(finding.outsideReviewWindow, 1);
  assert.deepEqual(review.report.blockers, ['task-evidence-outstanding']);
  assert.throws(() => service.approve(approvalInput(review.digest)), { code: 'review_blocked' });
});

test('a network without task definitions keeps every required contract under ordinary presence checks', (t) => {
  const primary = keys();
  const root = mkdtempSync(join(tmpdir(), 'heat-plain-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const database = join(root, 'plain.sqlite');
  const service = boundaryService({ database, clock: () => NOW });
  t.after(() => service.close());
  const plain = {
    version: 1, site: SITE,
    zones: [
      { id: 'relay', networks: ['192.0.2.0/26'] },
      { id: 'desk', networks: ['198.51.100.0/24'] },
      { id: 'admin', networks: ['203.0.113.0/28'] },
    ],
    collectors: [{ id: 'relay-observer', zone: 'relay', publicKey: primary.encoded }],
    contracts: [
      { id: 'needed', kind: 'required', path: path('relay', 'desk', [4000, 4003]), minimum: 3 },
      { id: 'never', kind: 'forbidden', path: path('admin', 'relay', [4500, 6500]), minimum: 0 },
    ],
  };
  service.install(plain, policy('baseline', [BASE_RULE]));
  service.stage(policy('next'));
  const review = service.review(WINDOW);
  assert.deepEqual(review.report.taskEvidence, []);
  assert.deepEqual(review.report.taskInputs, []);
  assert.deepEqual(review.report.blockers,
    ['coverage-incomplete', 'mandatory-observation-missing']);
});
