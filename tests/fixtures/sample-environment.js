// The sample environment of the task, built once as a fixture: internet
// uses load balancer, confluence, jenkins, postgres; load balancer uses
// nginx; nginx uses wordpress, tomcat, gitlab; wordpress uses php, mysql;
// tomcat uses log4j, postgres, redis; gitlab uses postgres, redis;
// confluence uses postgres; jenkins uses docker; docker uses linux.
//
// The kinds are the ids of the systems, as in the prototype's start code:
// "lb" is the role, the rest are products.
import { readFileSync } from 'node:fs';
import { addSystem, connect } from '../../site/env/graph.js';

export const SAMPLE_LINKS = {
  internet: ['lb', 'confluence', 'jenkins', 'postgres'],
  lb: ['nginx'],
  nginx: ['wordpress', 'tomcat', 'gitlab'],
  wordpress: ['php', 'mysql'],
  tomcat: ['log4j', 'postgres', 'redis'],
  gitlab: ['postgres', 'redis'],
  confluence: ['postgres'],
  jenkins: ['docker'],
  docker: ['linux'],
};

// The environment answer, read from the mock the backend will serve later.
export function loadEnvironment() {
  const url = new URL('../../mock/environment.json', import.meta.url);
  return JSON.parse(readFileSync(url, 'utf8'));
}

/**
 * The sample drawing. Gives the drawing and a map from the name of a
 * system to its id. Every name in SAMPLE_LINKS, as a source or as a
 * target, becomes a system.
 */
export function buildSample() {
  let drawing = { systems: [], seq: 0 };
  const ids = new Map();
  const names = [
    ...new Set(Object.keys(SAMPLE_LINKS).flatMap((key) => [key, ...SAMPLE_LINKS[key]])),
  ];
  for (const name of names) {
    const added = addSystem(drawing, name, { name });
    drawing = added;
    ids.set(name, added.systems[added.systems.length - 1].id);
  }
  for (const [key, targets] of Object.entries(SAMPLE_LINKS)) {
    for (const target of targets) {
      const linked = connect(drawing, ids.get(key), ids.get(target));
      if (!linked.drawing) throw new Error('sample link failed: ' + key + ' -> ' + target);
      drawing = linked.drawing;
    }
  }
  return { drawing, ids: Object.fromEntries(ids) };
}

/**
 * A hand-made finding with every field set, so a test changes only what it
 * cares about. The shape is the one of task 18b, plus the public exploit of
 * task 69: kev, sighted, automatable, impact, estimated, network, weakness,
 * account, exploit, epss. The defaults are a whole finding with nothing
 * estimated and the exploit unknown.
 */
export function makeFinding(system, over = {}) {
  return {
    system,
    cve: 'CVE-2024-0001',
    kev: false,
    sighted: null,
    automatable: false,
    impact: 'total',
    estimated: [],
    network: true,
    weakness: null,
    account: 'none',
    exploit: null,
    epss: 0.1,
    ...over,
  };
}

// Freeze every part of a value, so a function that changes its input throws.
export function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const inner of Object.values(value)) deepFreeze(inner);
  }
  return value;
}