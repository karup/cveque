// The common stacks: ready-made drawings a person can start from, in the
// field of the first page and in the empty environment. Pure data and one
// function; no DOM, no fetch. The kinds are the product ids of the environment
// data (mock/entities.json holds them all); the names are never typed here,
// the function takes them from the knowledge, so a name is said once, by the
// data, and a product the data does not know is left out of its stack.
//
// A stack is a name, the systems in the order they are added, and the links
// between them ("internet>apache>wordpress" is internet uses apache, apache
// uses wordpress). The links join only what fits the rules of the drawing
// (graph.js): the page connects them with connect(), and one that is refused
// is left out, nothing breaks.

import { search } from './search.js';
import { INTERNET } from './graph.js';

// The table, in the order the field offers them.
export const STACKS = [
  {
    id: 'wordpress_site',
    name: 'WordPress site',
    systems: ['apache', 'php', 'mysql', 'wordpress', 'ubuntu'],
    links: [
      [INTERNET, 'apache'],
      ['apache', 'wordpress'],
      ['wordpress', 'php'],
      ['wordpress', 'mysql'],
    ],
  },
  {
    id: 'python_web_app',
    name: 'Python web app',
    systems: ['nginx', 'python', 'django', 'postgres', 'redis', 'ubuntu'],
    links: [
      [INTERNET, 'nginx'],
      ['nginx', 'django'],
      ['django', 'python'],
      ['django', 'postgres'],
      ['django', 'redis'],
    ],
  },
  {
    id: 'javascript_web_app',
    name: 'JavaScript web app',
    systems: ['nginx', 'node', 'react', 'express', 'mongodb', 'ubuntu'],
    links: [
      [INTERNET, 'nginx'],
      ['nginx', 'express'],
      ['express', 'node'],
      ['express', 'mongodb'],
      ['express', 'react'],
    ],
  },
  {
    id: 'java_web_app',
    name: 'Java web app',
    systems: ['apache', 'tomcat', 'java', 'spring', 'postgres', 'rhel'],
    links: [
      [INTERNET, 'apache'],
      ['apache', 'tomcat'],
      ['tomcat', 'java'],
      ['tomcat', 'spring'],
      ['tomcat', 'postgres'],
    ],
  },
  {
    id: 'dotnet_windows',
    name: '.NET on Windows',
    systems: ['iis', 'dotnet', 'sql_server', 'windows_server_2022', 'active_directory'],
    links: [
      [INTERNET, 'iis'],
      ['iis', 'dotnet'],
      ['dotnet', 'sql_server'],
      ['dotnet', 'active_directory'],
    ],
  },
  {
    id: 'containers',
    name: 'Containers',
    systems: ['kubernetes', 'docker', 'alpine', 'nginx', 'postgres'],
    links: [
      [INTERNET, 'nginx'],
      ['nginx', 'kubernetes'],
      ['kubernetes', 'docker'],
      ['kubernetes', 'postgres'],
      ['docker', 'alpine'],
    ],
  },
  {
    id: 'office',
    name: 'Office',
    systems: ['windows_11_25h2', 'ms_office', 'chrome', 'sharepoint', 'active_directory'],
    links: [
      [INTERNET, 'windows_11_25h2'],
      ['windows_11_25h2', 'ms_office'],
      ['windows_11_25h2', 'chrome'],
      ['windows_11_25h2', 'active_directory'],
      [INTERNET, 'sharepoint'],
    ],
  },
];

/**
 * stacksFor(knowledge, text) gives the common stacks for one field's text.
 * An empty text gives all of them, in the order of the table; a text gives
 * the stacks it matches, with the library's own search over the stack's name
 * and the names of the systems it holds, so "django" offers "Python web app"
 * after the exact product. Each stack is {id, name, holds, systems, links}:
 * `holds` and the systems' names come from the knowledge, never from the
 * table; an id the data does not know is left out of the stack and of its
 * links, and a stack with no known system at all is left out. Without a
 * knowledge there is nothing to resolve, and no stack is offered.
 */
export function stacksFor(knowledge, text) {
  const resolved = [];
  for (const stack of STACKS) {
    const systems = [];
    const holds = [];
    for (const id of stack.systems) {
      const entry = knowledge ? knowledge.get(id) : null;
      if (!entry) continue;
      systems.push({ id, name: entry.name });
      holds.push(entry.name);
    }
    if (!systems.length) continue;
    const known = new Set(systems.map((s) => s.id));
    const links = stack.links.filter(([a, b]) => (a === INTERNET || known.has(a)) && known.has(b));
    resolved.push({ id: stack.id, name: stack.name, holds, systems, links });
  }
  const query = String(text ?? '').trim();
  if (!query) return resolved;
  // the stacks the text matches: the library search over their names and the
  // names they hold; the order of the table keeps on equal tiers
  const entries = resolved.map((stack, i) => ({
    id: 'stack:' + stack.id,
    name: stack.name,
    tags: stack.systems.map((s) => s.name),
    order: resolved.length - i,
  }));
  const found = search(entries, query);
  return found
    .map((hit) => resolved.find((stack) => 'stack:' + stack.id === hit.id))
    .filter(Boolean);
}