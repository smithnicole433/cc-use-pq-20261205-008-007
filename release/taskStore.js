import { ensure, SLOT_MS } from '../config/values.js';
import { appendEvent } from '../persistence/database.js';
import { recordKey, verifyTaskRecord } from '../observe/task.js';
import { ranges } from '../policy/intervals.js';

export function submitTask(q, network, raw, now) {
  const item = verifyTaskRecord(network, raw);
  ensure(item.window.through <= now, 'task_window_open', 'Task record window has not closed');
  const existing = q.get(`SELECT occurred, envelope FROM task_records
    WHERE task = ? AND window_from = ? AND window_through = ? AND digest = ?`,
  item.task, item.window.from, item.window.through, item.digest);
  if (existing) {
    return {
      task: item.task, window: item.window, digest: item.digest,
      occurred: existing.occurred === 1, duplicate: true,
    };
  }
  const facts = q.all(`SELECT digest, occurred, window_from, window_through FROM task_records
    WHERE task = ? AND window_from < ? AND window_through > ?`,
  item.task, item.window.through, item.window.from);
  ensure(facts.every((row) => (row.occurred === 1) === item.occurred),
    'task_fact_conflict', 'Approved task facts for overlapping task windows disagree');
  ensure(facts.length === 0 || item.occurred === false,
    'task_window_overlap', 'An occurred task record already covers part of this window');
  q.run('INSERT INTO task_records VALUES (?, ?, ?, ?, ?, ?, ?)',
    item.task, item.window.from, item.window.through, item.occurred ? 1 : 0,
    item.digest, JSON.stringify(item.record), now);
  appendEvent(q, now, item.occurred ? 'task-occurred' : 'task-did-not-occur', item.task, {
    window: item.window, digest: item.digest, contract: item.contract, collectors: item.collectors,
  });
  return {
    task: item.task, window: item.window, digest: item.digest, occurred: item.occurred, duplicate: false,
  };
}

export function taskWindowRows(q, network, window, taskId = null) {
  const rows = q.all(`SELECT * FROM task_records
    WHERE window_from < ? AND window_through > ? ORDER BY window_from, task, digest`,
  window.through, window.from);
  return rows.map((row) => {
    const item = verifyTaskRecord(network, JSON.parse(row.envelope));
    ensure(item.digest === row.digest && item.task === row.task &&
      item.window.from === row.window_from && item.window.through === row.window_through &&
      item.occurred === (row.occurred === 1),
    'task_integrity', 'Stored task record differs from its signed envelope');
    if (taskId !== null && item.task !== taskId) {
      return null;
    }
    return { ...item, recorded: row.recorded };
  }).filter((item) => item !== null);
}

export function taskPage(q, network, window, taskId) {
  const span = {
    from: window.from, through: window.through,
  };
  const filter = taskId === null ? null : (() => {
    ensure(network.tasks.has(taskId), 'unknown_task', 'Task is not registered');
    return taskId;
  })();
  const rows = taskWindowRows(q, network, span, filter);
  return {
    window: span,
    records: rows.map(({ task, window: recordWindow, digest, occurred, contract, zones, collectors, recorded }) =>
      ({ task, window: recordWindow, digest, occurred, contract, zones, collectors, recordedAt: recorded })),
  };
}

export function reviewTaskRows(q, network) {
  const rows = q.all(`SELECT * FROM task_records ORDER BY window_from, task, digest`);
  return rows.map((row) => {
    const item = verifyTaskRecord(network, JSON.parse(row.envelope));
    ensure(item.digest === row.digest && item.task === row.task &&
      item.window.from === row.window_from && item.window.through === row.window_through &&
      item.occurred === (row.occurred === 1),
    'task_integrity', 'Stored task record differs from its signed envelope');
    return { ...item, recorded: row.recorded };
  });
}

export function pinnedTaskRecords(q, network, bindings, window) {
  const used = new Set();
  return bindings.map((binding) => {
    const identity = [binding.task, binding.window.from, binding.window.through, binding.digest].join('/');
    ensure(!used.has(identity), 'review_task_scope', 'Saved task record is repeated');
    used.add(identity);
    ensure(binding.window.from >= window.from && binding.window.through <= window.through,
      'review_task_scope', 'Saved task record falls outside the review window');
    const row = q.get(`SELECT * FROM task_records
      WHERE task = ? AND window_from = ? AND window_through = ? AND digest = ?`,
    binding.task, binding.window.from, binding.window.through, binding.digest);
    ensure(row, 'review_task_missing', 'Saved review refers to a missing task record');
    const item = verifyTaskRecord(network, JSON.parse(row.envelope));
    ensure(item.digest === row.digest && item.occurred === (row.occurred === 1),
      'task_integrity', 'Stored task record no longer matches its signed content');
    return { ...item, recorded: row.recorded };
  });
}

function contains(outer, inner) {
  return outer.from <= inner.from && inner.through <= outer.through;
}

function overlaps(first, second) {
  return first.from < second.through && second.from < first.through;
}

function matchingFlow(flow, contract, collectorId) {
  const path = contract.path;
  return collectorId &&
    flow.sourceZone === path.source && flow.targetZone === path.target &&
    flow.protocol === path.protocol && flow.port >= path.ports[0] && flow.port <= path.ports[1];
}

export function evaluateTasks(network, window, observations, taskRecords) {
  const byContract = new Map();
  for (const definition of network.document.tasks) {
    const contract = network.document.contracts.find((entry) => entry.id === definition.contract);
    const sameTask = taskRecords
      .filter((item) => item.task === definition.id)
      .sort((left, right) => {
        if (left.window.from !== right.window.from) {
          return left.window.from - right.window.from;
        }
        return recordKey(left) < recordKey(right) ? -1 :
          recordKey(left) > recordKey(right) ? 1 : 0;
      });
    const overlapping = sameTask.filter((item) => overlaps(item.window, window));
    const contained = overlapping.filter((item) => contains(window, item.window));
    const outsideReviewWindow = sameTask.filter((item) => !overlaps(item.window, window)).length;
    const base = {
      task: definition.id,
      contract: definition.contract,
      zones: [contract.path.source, contract.path.target].sort(),
      window: null,
      occurred: null,
      collectors: [],
      status: 'not-triggered',
      seen: 0,
      minimum: contract.minimum,
      missingSlots: [],
      outsideReviewWindow,
      records: contained.map((item) => ({
        digest: item.digest, window: item.window, occurred: item.occurred, collectors: item.collectors,
      })),
    };
    if (!contained.length) {
      byContract.set(definition.contract, base);
      continue;
    }
    const triggered = contained.filter((item) => item.occurred);
    if (!triggered.length) {
      byContract.set(definition.contract, base);
      continue;
    }
    const record = triggered[0];
    const collectorIds = new Set(record.collectors);
    const slots = new Map();
    for (let slotTime = record.window.from; slotTime < record.window.through; slotTime += SLOT_MS) {
      for (const collectorId of record.collectors) {
        slots.set(`${collectorId}/${slotTime}`, false);
      }
    }
    let seen = 0;
    for (const observation of observations) {
      const minuteKey = `${observation.collector}/${observation.slot}`;
      if (slots.has(minuteKey) && observation.status === 'complete') {
        slots.set(minuteKey, true);
      }
      if (record.window.from <= observation.slot && observation.slot < record.window.through &&
        collectorIds.has(observation.collector)) {
        for (const flow of observation.flows) {
          if (flow.result === 'passed' && matchingFlow(flow, contract, observation.collector)) {
            seen += flow.count;
          }
        }
      }
    }
    const missingSlots = [...slots.entries()].filter(([, complete]) => !complete)
      .map(([key]) => Number(key.split('/')[1]))
      .filter((value, index, list) => list.indexOf(value) === index)
      .sort((left, right) => left - right);
    let status = 'proven';
    if (missingSlots.length) {
      status = 'collection-broken';
    } else if (seen < contract.minimum) {
      status = 'observation-missing';
    }
    byContract.set(definition.contract, {
      ...base,
      window: record.window,
      occurred: true,
      collectors: record.collectors,
      status,
      seen,
      missingSlots,
    });
  }
  return byContract;
}

export function touchesContractPath(active, candidate, contract) {
  const { path } = contract;
  for (const segment of ranges(path, [active, candidate], ...path.ports)) {
    const [before, after] = segment.decisions;
    if (before.rule !== after.rule || before.action !== after.action) {
      return true;
    }
  }
  return false;
}
