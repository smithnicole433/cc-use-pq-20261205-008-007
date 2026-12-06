import { sign, verify } from 'node:crypto';
import { collectorKey } from '../config/network.js';
import {
  aligned, array, digest, encoded, ensure, lex, object, oneOf, token, unique,
} from '../config/values.js';

const DOMAIN = 'district-heat.task-record.v1';
const MAX_WINDOW_SLOTS = 120;

function windowShape(raw) {
  object(raw, ['from', 'through'], 'task window');
  const from = aligned(raw.from, 'task window from');
  const through = aligned(raw.through, 'task window through');
  ensure(through > from && through - from <= MAX_WINDOW_SLOTS * 60_000,
    'task_window', 'Task window must cover 1..120 aligned minutes');
  return { from, through };
}

function document(raw) {
  object(raw, ['version', 'site', 'task', 'occurred', 'window', 'zones', 'collectors'], 'task record');
  ensure(raw.version === 1, 'version', 'Expected task record version 1');
  const site = token(raw.site, 'site');
  const task = token(raw.task, 'task id');
  const occurred = oneOf(raw.occurred, ['did-occur', 'did-not-occur'], 'occurred');
  const window = windowShape(raw.window);
  const zones = unique(array(raw.zones, 2, 2, 'task zones').map((value) => token(value, 'task zone')),
    (value) => value, 'task zones').sort();
  const collectors = unique(array(raw.collectors, 1, 24, 'task collectors')
    .map((value) => token(value, 'task collector')), (value) => value, 'task collectors').sort();
  return { version: 1, site, task, occurred, window, zones, collectors };
}

function message(raw) {
  return Buffer.from(JSON.stringify([DOMAIN, raw]));
}

export function signTaskRecord(raw, privateKey) {
  ensure(privateKey?.asymmetricKeyType === 'ed25519' && privateKey.type === 'private',
    'task_key', 'Use an Ed25519 private key');
  const declared = document(raw);
  return { document: declared, signature: sign(null, message(declared), privateKey).toString('base64') };
}

export function verifyTaskRecord(network, envelope) {
  object(envelope, ['document', 'signature'], 'signed task record');
  const declared = document(envelope.document);
  ensure(declared.site === network.document.site, 'wrong_site', 'Task record belongs to a different site');
  const definition = network.tasks.get(declared.task);
  ensure(definition, 'unknown_task', 'Task is not registered');
  const authority = network.taskAuthorities.get(definition.authority);
  const bytes = message(declared);
  ensure(verify(null, bytes, collectorKey(authority.publicKey),
    encoded(envelope.signature, 64, 'signature')),
  'bad_signature', 'Task record signature does not match its approving authority');
  const contract = network.document.contracts.find((entry) => entry.id === definition.contract);
  const bound = [contract.path.source, contract.path.target].sort();
  ensure(lex(declared.zones[0], bound[0]) === 0 && lex(declared.zones[1], bound[1]) === 0,
    'task_zones', 'Task record zones must match the bound contract zone pair');
  const scoped = [];
  for (const id of declared.collectors) {
    const collector = network.collectors.get(id);
    ensure(collector, 'task_collector', 'Task record names an unregistered collector');
    ensure(collector.zone === contract.path.source, 'task_collector',
      'Task collection scope must cover the contract source zone');
    scoped.push(collector.id);
  }
  return {
    record: { document: declared, signature: envelope.signature },
    digest: digest(bytes),
    task: declared.task,
    contract: definition.contract,
    occurred: declared.occurred === 'did-occur',
    window: declared.window,
    zones: declared.zones,
    collectors: scoped,
  };
}

export function recordKey(item) {
  return JSON.stringify([item.task, item.window.from, item.window.through, item.occurred, item.digest]);
}
