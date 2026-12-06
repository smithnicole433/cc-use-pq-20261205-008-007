import { createPublicKey } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { array, byId, digest, encoded, ensure, integer, lex, object, oneOf, span, token, unique } from './values.js';

export const PROTOCOLS = ['tcp', 'udp'];

export function ipAddress(value) {
  ensure(typeof value === 'string' && isIPv4(value), 'ipv4', 'Use canonical IPv4 notation');
  return value;
}

function scalar(value) {
  return ipAddress(value).split('.').reduce((number, octet) => (number * 256) + Number(octet), 0);
}

export function cidr(value) {
  ensure(typeof value === 'string', 'cidr', 'Use canonical IPv4 CIDR notation');
  const match = /^([^/]+)\/(0|[1-9][0-9]*)$/.exec(value);
  ensure(match, 'cidr', 'Use canonical IPv4 CIDR notation');
  const bits = integer(Number(match[2]), 1, 32, 'prefix length');
  const start = scalar(match[1]);
  const size = 2 ** (32 - bits);
  ensure(start % size === 0, 'cidr_boundary', 'CIDR must start on its network boundary');
  return { notation: value, start, end: start + size - 1 };
}

export function collectorKey(raw) {
  const bytes = encoded(raw, 44, 'Ed25519 public key');
  let key;
  try {
    key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    ensure(false, 'collector_key', 'Invalid collector public key');
  }
  ensure(key.asymmetricKeyType === 'ed25519' && key.export({ format: 'der', type: 'spki' }).equals(bytes),
    'collector_key', 'Collector public key must be canonical Ed25519 SPKI');
  return key;
}

function zone(raw) {
  object(raw, ['id', 'networks'], 'zone');
  const networks = unique(array(raw.networks, 1, 16, 'networks').map((item) => cidr(item).notation),
    (entry) => entry, 'networks').sort();
  return { id: token(raw.id, 'zone id'), networks };
}

function binding(raw, zones) {
  object(raw, ['source', 'target', 'protocol', 'ports'], 'path');
  const source = token(raw.source, 'source zone');
  const target = token(raw.target, 'target zone');
  ensure(zones.has(source) && zones.has(target) && source !== target,
    'path_zones', 'Path requires distinct configured zones');
  return { source, target, protocol: oneOf(raw.protocol, PROTOCOLS, 'protocol'), ports: span(raw.ports) };
}

export function pathShape(raw, zones) {
  return binding(raw, zones);
}

function contract(raw, zones) {
  object(raw, ['id', 'kind', 'path', 'minimum'], 'contract');
  const kind = oneOf(raw.kind, ['required', 'forbidden'], 'kind');
  const minimum = kind === 'forbidden' ? integer(raw.minimum, 0, 0, 'minimum')
    : integer(raw.minimum, 0, 999_999_999, 'minimum');
  return { id: token(raw.id, 'contract id'), kind, path: binding(raw.path, zones), minimum };
}

function collector(raw, zones) {
  object(raw, ['id', 'zone', 'publicKey'], 'collector');
  const owner = token(raw.zone, 'collector zone');
  ensure(zones.has(owner), 'collector_zone', 'Collector must represent a configured zone');
  collectorKey(raw.publicKey);
  return { id: token(raw.id, 'collector id'), zone: owner, publicKey: raw.publicKey };
}

function taskAuthority(raw) {
  object(raw, ['id', 'publicKey'], 'task authority');
  collectorKey(raw.publicKey);
  return { id: token(raw.id, 'task authority id'), publicKey: raw.publicKey };
}

function taskDefinition(raw, contracts, authorities) {
  object(raw, ['id', 'contract', 'authority'], 'task');
  const id = token(raw.id, 'task id');
  const contract = token(raw.contract, 'task contract');
  const authority = token(raw.authority, 'task authority');
  const bound = contracts.find((entry) => entry.id === contract);
  ensure(bound && bound.kind === 'required' && bound.minimum > 0,
    'task_contract', 'Task must bind a required contract with a positive minimum');
  ensure(authorities.has(authority), 'task_authority', 'Task authority is not registered');
  return { id, contract, authority };
}

function sorted(rows, label) {
  return unique(rows, ({ id }) => id, label).sort((a, b) => lex(a.id, b.id));
}

function prefixes(zones) {
  const list = zones.flatMap((item) => item.networks.map((range) => ({ ...cidr(range), zone: item.id })));
  list.sort((left, right) => left.start - right.start);
  for (let i = 1; i < list.length; i++) {
    ensure(list[i - 1].end < list[i].start, 'network_overlap', 'Zone networks must not overlap');
  }
  return list;
}

function pairKey({ source, target, protocol }) {
  return `${source}/${target}/${protocol}`;
}

function contractsDoNotConflict(contracts) {
  for (const required of contracts.filter((entry) => entry.kind === 'required')) {
    const conflicts = contracts.some((entry) => entry.kind === 'forbidden' &&
      pairKey(entry.path) === pairKey(required.path) && entry.path.ports[0] <= required.path.ports[1] &&
      required.path.ports[0] <= entry.path.ports[1]);
    ensure(!conflicts, 'contract_conflict', `Required contract ${required.id} overlaps a forbidden path`);
  }
}

export function loadNetwork(raw) {
  ensure(raw && typeof raw === 'object' && !Array.isArray(raw) &&
    ['version', 'site', 'zones', 'collectors', 'contracts'].every((key) => Object.hasOwn(raw, key)) &&
    Object.keys(raw).every((key) =>
      ['version', 'site', 'zones', 'collectors', 'contracts', 'taskAuthorities', 'tasks'].includes(key)),
  'shape', 'network requires version, site, zones, collectors, contracts and optional task authorities/tasks');
  ensure(raw.version === 1, 'version', 'Expected network specification version 1');
  const zones = sorted(array(raw.zones, 2, 24, 'zones').map(zone), 'zone ids');
  const zoneIndex = byId(zones, ({ id }) => id);
  const routes = prefixes(zones);
  const collectors = sorted(array(raw.collectors, 1, 24, 'collectors').map((value) =>
    collector(value, zoneIndex)), 'collector ids');
  unique(collectors, ({ zone }) => zone, 'collector zones');
  unique(collectors, ({ publicKey }) => publicKey, 'collector public keys');
  const contracts = sorted(array(raw.contracts, 1, 128, 'contracts').map((value) =>
    contract(value, zoneIndex)), 'contract ids');
  contractsDoNotConflict(contracts);
  const authorityEntries = sorted(array(raw.taskAuthorities ?? [], 0, 24, 'task authorities')
    .map(taskAuthority), 'task authority ids');
  unique(authorityEntries, ({ publicKey }) => publicKey, 'task authority public keys');
  ensure(authorityEntries.every((entry) =>
    !collectors.some((collectorEntry) => collectorEntry.publicKey === entry.publicKey)),
  'task_authority', 'Task authority keys must be separate from collector signing keys');
  const authorities = byId(authorityEntries, ({ id }) => id);
  const taskEntries = sorted(array(raw.tasks ?? [], 0, 128, 'tasks')
    .map((value) => taskDefinition(value, contracts, authorities)), 'task ids');
  unique(taskEntries, ({ contract }) => contract, 'task contracts');
  const observed = new Set(collectors.map((entry) => entry.zone));
  ensure(contracts.some((entry) => entry.kind === 'required') &&
    contracts.filter((entry) => entry.minimum > 0).every((entry) => observed.has(entry.path.source)),
  'contract_source', 'Expected a required path and collectors for required observations');
  const document = {
    version: 1, site: token(raw.site, 'site'), zones, collectors, contracts,
    taskAuthorities: authorityEntries, tasks: taskEntries,
  };
  return {
    document, digest: digest(JSON.stringify(document)), zones: zoneIndex, ranges: routes,
    collectors: byId(collectors, ({ id }) => id),
    taskAuthorities: authorities,
    tasks: byId(taskEntries, ({ id }) => id),
  };
}

export function locate(network, address) {
  const value = scalar(address);
  let left = 0;
  let right = network.ranges.length - 1;
  while (left <= right) {
    const center = (left + right) >>> 1;
    const entry = network.ranges[center];
    if (value < entry.start) {
      right = center - 1;
    } else if (value > entry.end) {
      left = center + 1;
    } else {
      return entry.zone;
    }
  }
  return null;
}
