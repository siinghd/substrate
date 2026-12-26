import { get, readiness, writer } from './api.js';
import {
  announce, ask, button, bytes, count, exactly, field, h, id, link, mib, money, pages, plural, problem, secret,
  state, table, tag, when,
} from './ui.js';

const orgPath = (orgID) => `#/organisations/${encodeURIComponent(orgID)}`;
const orgLink = (orgID, name) => (orgID ? link(name || orgID, orgPath(orgID)) : '');
const head = (title, ...actions) => h('div', { class: 'head' }, h('h1', {}, title), h('div', { class: 'actions' }, actions));
const section = (title, content, ...actions) =>
  h('section', {}, h('div', { class: 'head' }, h('h2', {}, title), h('div', { class: 'actions' }, actions)), content);

// attempt keeps one part of a page that cannot be loaded from hiding the rest.
const attempt = (load) => load().catch((error) => (error.status === 401 ? Promise.reject(error) : problem(error)));

const page = (path, name, query = {}) => async (cursor) => {
  const answer = await get(path, { ...query, cursor });
  return { rows: answer[name], next: answer.next_cursor };
};

// all reads every page of a list, for what a form or a table must offer in full.
async function all(path, name, query = {}) {
  const rows = [];
  let cursor = '';
  do {
    const answer = await get(path, { ...query, limit: 500, cursor });
    rows.push(...answer[name]);
    cursor = answer.next_cursor;
  } while (cursor);
  return rows;
}

const orgNames = async () => new Map((await all('/v1/admin/orgs', 'orgs')).map((org) => [org.id, org.name]));

const facts = (pairs) => h('dl', { class: 'facts' }, pairs.filter(Boolean).map(([name, value]) =>
  h('div', {}, h('dt', {}, name), h('dd', {}, value))));

// ---- overview ----

const states = [
  ['running', 'running'], ['paused', 'paused'], ['creating', 'starting'], ['error', 'in error'],
  ['archived', 'stopped by a suspension'], ['destroying', 'being deleted'],
];

// strata shows whose sandboxes hold the memory that is promised, one layer per
// organisation, on the scale of the whole machine or fleet.
function strata(orgs, { promised, limit, free }) {
  const total = Math.max(limit, promised, 1);
  const named = orgs.reduce((sum, org) => sum + org.mem_mib, 0);
  const layer = (name, size, kind) => {
    const el = h('span', { class: kind, title: `${name}: ${mib(size)}` }, kind !== 'free' && h('b', {}, name));
    el.style.flexGrow = String(size / total);
    return el;
  };
  const rest = Math.max(promised - named, 0);
  return h('div', { class: 'strata', 'aria-hidden': 'true' },
    orgs.map((org) => layer(org.name || org.org_id, org.mem_mib, 'layer')),
    rest > 0 && layer('Others', rest, 'layer others'),
    free > 0 && layer('Free', free, 'free'));
}

function memory(server, nodes) {
  if (server.node) {
    const { mem_reserved_mib: promised, mem_schedulable_mib: limit } = server.node;
    return { promised, limit, free: Math.max(limit - promised, 0), closed: 0 };
  }
  const usable = nodes.filter((n) => n.status === 'active' && !n.down);
  const sum = (list, of) => list.reduce((total, n) => total + of(n), 0);
  const left = (n) => Math.max(n.mem_total_mib - n.mem_alloc_mib, 0);
  // The scheduler puts nobody on a draining machine, and only its owner on a customer's.
  const open = (n) => !n.draining && !n.org_id;
  return {
    promised: sum(usable, (n) => n.mem_alloc_mib),
    limit: sum(usable, (n) => n.mem_total_mib),
    free: sum(usable.filter(open), left),
    closed: sum(usable.filter((n) => !open(n)), left),
  };
}

export async function overview({ server }) {
  const cell = server.mode === 'cell';
  const [ready, recent, fleet] = await Promise.all([
    readiness(),
    get('/v1/admin/audit', { limit: 6 }),
    cell ? get('/v1/admin/nodes') : { nodes: [] },
  ]);
  const space = memory(server, fleet.nodes);
  const failing = Object.entries(ready.checks ?? {}).filter(([, v]) => v !== 'ok' && v !== 'not configured');
  const away = fleet.nodes.filter((n) => n.down || n.status !== 'active');

  const shown = states.filter(([key]) => server.sandboxes[key] > 0);
  const counts = shown.length === 0
    ? h('p', { class: 'lead' }, 'No sandboxes. They appear here as soon as a tenant creates one.')
    : h('p', { class: 'lead' }, shown.map(([key, text], i) => [i > 0 && ', ',
      h('a', { href: `#/sandboxes?state=${key}`, class: key === 'error' ? 'bad' : null }, `${count(server.sandboxes[key])} ${text}`)]));

  const trouble = [
    ...failing.map(([name, why]) => h('p', {}, `The check “${name}” fails: ${why}`)),
    away.length > 0 && h('p', {}, `${plural(away.length, 'machine')} cannot be reached: `, away.map((n, i) => [i > 0 && ', ', n.name || n.id]), '. ', link('See machines', '#/machines')),
  ].filter(Boolean);

  return [
    head(cell ? 'Overview of the fleet' : 'Overview', h('span', { class: 'fresh' }, `Updated ${new Date().toLocaleTimeString('en')}`)),
    server.mode === 'node' && h('p', { class: 'note' }, 'This machine belongs to a cell. Organisations, keys and plans are managed in the console of the cell.'),
    trouble.length > 0
      ? h('div', { class: 'problem' }, trouble)
      : h('p', { class: 'fine' }, tag('Working', 'good'), cell ? `${plural(fleet.nodes.length, 'machine')}, database and checks are fine.` : 'Database, runtime and checks are fine.'),
    counts,
    section('Memory promised to running sandboxes', [
      h('p', { class: 'figure' }, h('strong', {}, mib(space.promised)), space.limit > 0
        ? ` of ${mib(space.limit)}, which leaves ${mib(space.free)} for new ones`
        : ', and no limit is set'),
      strata(server.largest_orgs, space),
      space.closed > 0 && h('p', { class: 'note' }, `Another ${mib(space.closed)} is on machines that are draining or take the sandboxes of one customer only.`),
      table('Organisations by memory', [
        ['Organisation', (o) => (server.mode === 'node' ? o.name || id(o.org_id) : orgLink(o.org_id, o.name)), 'free-text'],
        ['Sandboxes', (o) => link(count(o.sandboxes), `#/sandboxes?org_id=${encodeURIComponent(o.org_id)}`), 'number'],
        ['Memory', (o) => mib(o.mem_mib), 'number'],
      ], server.largest_orgs, 'No sandbox is running, so all of it is free.').el,
    ]),
    section('Latest changes', auditTable(recent.entries, new Map()).el, link('Open the audit log', '#/audit')),
    server.node && section('This machine', facts([
      ['Name', server.node.name], server.node.id && ['Id', id(server.node.id)], ['Region', server.node.region],
      ['Driver', server.node.driver], ['Isolation', isolation(server.node.isolation)], ['Memory for sandboxes', mib(server.node.mem_total_mib)],
    ])),
  ];
}

const isolation = (tier) => ({
  hv: 'Virtual machine (hv)', kernel: 'gVisor (kernel)', process: 'None (process): for development only',
}[tier] ?? tier);

// ---- machines ----

function nodeState(n) {
  if (n.status === 'lost') return tag('Given up as lost', 'bad');
  if (n.down) return tag('Not answering', 'bad');
  return n.draining ? tag('Draining', 'warn') : tag('Active', 'good');
}

export async function machines({ reload }) {
  const [{ nodes }, { tokens }, names] = await Promise.all([get('/v1/admin/nodes'), get('/v1/admin/enroll-tokens'), orgNames()]);
  const nodePath = (n) => `/v1/admin/nodes/${encodeURIComponent(n.id)}`;

  const drain = (n) => {
    const send = writer('POST', `${nodePath(n)}/drain`);
    ask({
      title: `Drain ${n.name || n.id}?`, action: 'Drain machine',
      text: 'It gets no new sandboxes. Those it has stay and keep running, because their disks are on it.',
      send: async () => { await send({ draining: true }); announce('The machine is draining'); }, done: reload,
    });
  };
  const undrain = async (n) => {
    try {
      await writer('POST', `${nodePath(n)}/drain`)({ draining: false });
      announce('The machine takes new sandboxes again');
      reload();
    } catch (error) {
      announce(error.message, 'bad');
    }
  };
  const remove = (n) => ask({
    title: `Remove ${n.name || n.id}?`, action: 'Remove machine', danger: true,
    text: 'Its credentials end at once. To bring the machine back you have to enrol it again.',
    fields: [field('force', `Also if it still has sandboxes (${count(n.live_sandboxes)} running now), which are then lost`, { type: 'checkbox' })],
    send: async ({ force }) => {
      await writer('DELETE', nodePath(n) + (force ? '?force=true' : ''))();
      announce('Machine removed');
    },
    done: reload,
  });
  const invite = () => {
    const send = writer('POST', '/v1/admin/enroll-tokens');
    ask({
      title: 'Add a machine', action: 'Create token',
      text: 'A machine joins with a token that works once. Put it into the machine’s noded.env as SUBSTRATE_ENROLL_TOKEN.',
      fields: [
        field('org_id', 'Whose sandboxes may run on it?', {
          type: 'select', options: [['', 'Everyone’s: it joins your own fleet'], ...[...names].map(([v, name]) => [v, `Only those of ${name}`])],
        }),
        field('node_id', 'Id of the machine it replaces', { hint: 'Optional. The old machine is then locked out.', placeholder: 'nd_…' }),
        field('hours', 'Valid for how many hours', { type: 'number', min: 1, max: 168, value: '1', required: true }),
      ],
      send: async ({ org_id, node_id, hours }) => {
        const token = await send({
          ...(org_id ? { org_id } : { shared: true }), ...(node_id.trim() && { node_id: node_id.trim() }), ttl_secs: Math.round(Number(hours) * 3600),
        });
        return secret(token.token, 'This is the only time the token is shown.');
      },
      done: reload,
    });
  };
  const withdraw = (t) => ask({
    title: 'Withdraw this token?', action: 'Withdraw token', danger: true, text: 'No machine can join with it any more.',
    send: async () => { await writer('DELETE', `/v1/admin/enroll-tokens/${encodeURIComponent(t.id)}`)(); announce('Token withdrawn'); }, done: reload,
  });

  const unclaimed = nodes.filter((n) => n.unclaimed_sandboxes?.length);
  return [
    head('Machines', button('Add a machine', invite, { class: 'primary' })),
    unclaimed.map((n) => h('div', { class: 'problem' }, h('p', {}, `${n.name || n.id} has ${plural(n.unclaimed_sandboxes.length, 'sandbox', 'sandboxes')} from before an upgrade that no project owns: `, n.unclaimed_sandboxes.join(', ')))),
    table('Machines', [
      ['Machine', (n) => [n.name || 'Unnamed', ' ', id(n.id)], 'free-text'],
      ['State', nodeState],
      ['Last seen', (n) => when(n.last_heartbeat)],
      ['Belongs to', (n) => (n.org_id ? orgLink(n.org_id, names.get(n.org_id)) : 'Your fleet'), 'free-text'],
      ['Sandboxes', (n) => count(n.live_sandboxes), 'number'],
      ['Memory promised', (n) => `${mib(n.mem_alloc_mib)} of ${mib(n.mem_total_mib)}`, 'number'],
      ['Images', (n) => n.images?.join(', ') || 'None', 'free-text'],
      ['Runs', (n) => h('span', { class: 'detail' }, [n.tier, n.version, n.region && `in ${n.region}`].filter(Boolean).join(', '))],
      ['', (n) => [
        n.draining ? button('Stop draining', () => undrain(n)) : button('Drain', () => drain(n)),
        button('Remove', () => remove(n), { class: 'danger' })], 'row-actions'],
    ], nodes, 'No machine has joined yet. Add one to run sandboxes.').el,
    section('Tokens for new machines', table('Tokens', [
      ['Token', (t) => id(t.id)],
      ['For', (t) => (t.org_id ? orgLink(t.org_id, names.get(t.org_id)) : 'Your fleet')],
      ['Created', (t) => when(t.created_at)],
      ['State', (t) => {
        if (t.used_at) return ['Used by ', id(t.used_by), ' ', when(t.used_at)];
        return new Date(t.expires_at) < new Date() ? 'Expired' : ['Expires ', when(t.expires_at)];
      }],
      ['', (t) => !t.used_at && button('Withdraw', () => withdraw(t)), 'row-actions'],
    ], tokens, 'No tokens. “Add a machine” makes one.').el),
  ];
}

// ---- sandboxes ----

const noSandboxes = 'No sandbox matches. Destroyed ones are hidden unless you ask for them.';

function sandboxColumns(names, cell, linked) {
  return [
    ['Sandbox', (s) => id(s.id)],
    ['State', (s) => [state(s.state), s.error && h('p', { class: 'why' }, s.error)], 'free-text'],
    ['Organisation', (s) => (linked ? orgLink(s.org_id, names.get(s.org_id)) : names.get(s.org_id) || id(s.org_id)), 'free-text'],
    ['Project', (s) => id(s.project_id)],
    ['User', (s) => s.external_user_id || '', 'free-text'],
    cell && ['Machine', (s) => id(s.node_id)],
    ['CPUs', (s) => count(s.vcpus), 'number'],
    ['Memory', (s) => mib(s.mem_mib), 'number'],
    ['Created', (s) => when(s.created_at)],
  ].filter(Boolean);
}

export async function sandboxes({ server, at }) {
  const names = await orgNames();
  const query = Object.fromEntries(['org_id', 'project_id', 'state', 'include_destroyed'].map((k) => [k, at.query.get(k) || '']));
  const go = (event) => {
    const set = Object.entries(Object.fromEntries(new FormData(event.currentTarget.form ?? event.currentTarget))).filter(([, v]) => v);
    location.hash = `#/sandboxes?${new URLSearchParams(set)}`;
  };
  const known = query.org_id && !names.has(query.org_id) ? [[query.org_id, query.org_id]] : [];
  const filters = h('form', { class: 'filters', onsubmit: (e) => { e.preventDefault(); go(e); } },
    field('state', 'State', {
      type: 'select', value: query.state, onchange: go,
      options: [['', 'All that exist'], ...states.map(([v]) => [v, v]), ['destroyed', 'destroyed']],
    }),
    field('org_id', 'Organisation', { type: 'select', value: query.org_id, onchange: go, options: [['', 'All'], ...known, ...names] }),
    field('project_id', 'Project id', { value: query.project_id, placeholder: 'prj_…' }),
    field('include_destroyed', 'Include destroyed', { type: 'checkbox', value: 'true', checked: query.include_destroyed === 'true', onchange: go }),
    h('button', { type: 'submit' }, 'Filter'));
  return [
    head('Sandboxes'),
    filters,
    await attempt(() => pages('Sandboxes', sandboxColumns(names, server.mode === 'cell', server.mode !== 'node'), page('/v1/admin/sandboxes', 'sandboxes', query), noSandboxes)),
    h('p', { class: 'note' }, 'You see what a sandbox takes, not what is in it. To stop a tenant’s sandboxes, suspend the organisation.'),
  ];
}

// ---- organisations ----

const orgState = (org) => (org.suspended_at ? tag('Suspended', 'bad') : tag('Active', 'good'));

export async function organisations() {
  const create = () => {
    const send = writer('POST', '/v1/admin/orgs');
    ask({
      title: 'Add an organisation', action: 'Add organisation',
      fields: [field('name', 'Name', { required: true, maxlength: 128 })],
      send: async ({ name }) => {
        const org = await send({ name });
        announce('Organisation added. Next, give it a project and a key.');
        location.hash = orgPath(org.id);
      },
    });
  };
  return [
    head('Organisations', button('Add an organisation', create, { class: 'primary' })),
    await pages('Organisations', [
      ['Name', (o) => orgLink(o.id, o.name), 'free-text'],
      ['State', orgState],
      ['Id', (o) => id(o.id)],
      ['Created', (o) => when(o.created_at)],
    ], page('/v1/admin/orgs', 'orgs'), 'No organisations yet. Each customer gets one, with its own projects and keys.'),
  ];
}

const units = {
  sandbox_second: ['Time sandboxes existed', 'seconds'], cpu_second: ['CPU used', 'CPU seconds'],
  gib_hour: ['Memory', 'GiB hours'], egress_gb: ['Outbound traffic', 'GB'],
};

function invoiceView(invoice) {
  const adjustments = invoice.adjustments ?? [];
  // Late usage in another currency is not part of the total.
  const separate = adjustments.filter((a) => a.separate);
  const included = adjustments.filter((a) => !a.separate);
  const late = included.reduce((sum, a) => sum + a.amount_cents, 0);
  const raise = invoice.total_cents - late - (invoice.subtotal_cents - invoice.credit_cents);
  const amounts = [
    ['Usage', invoice.subtotal_cents],
    invoice.credit_cents > 0 && ['Credit of the plan', -invoice.credit_cents],
    raise > 0 && ['Up to the smallest monthly charge', raise],
    ...included.map((a) => [`Late usage from ${month(a.period_start)}`, a.amount_cents]),
    ['Total', invoice.total_cents],
  ].filter(Boolean);
  if (!invoice.lines?.length && invoice.total_cents === 0 && separate.length === 0) return h('p', { class: 'empty' }, 'Nothing was used.');
  return h('div', {},
    table('Usage', [
      ['What', (l) => units[l.unit]?.[0] ?? l.unit],
      ['Amount', (l) => `${new Intl.NumberFormat('en', { maximumFractionDigits: 2 }).format(l.quantity)} ${units[l.unit]?.[1] ?? ''}`, 'number'],
      ['Price', (l) => money(l.amount_nano_cents / 1e9, invoice.currency), 'number'],
    ], invoice.lines ?? [], 'Nothing was used.').el,
    h('dl', { class: 'sums' }, amounts.map(([name, cents]) => h('div', {}, h('dt', {}, name), h('dd', {}, money(cents, invoice.currency))))),
    separate.map((a) => h('p', { class: 'note' }, `Not in this total, because it is in another currency: late usage from ${month(a.period_start)}, ${money(a.amount_cents, a.currency)}.`)));
}

function monthSoFar() {
  const now = new Date();
  return { from: new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString(), to: now.toISOString() };
}

function quotaText(egress) {
  if (egress.quota_bytes < 0) return `${bytes(egress.tx_bytes)} sent, no limit`;
  const tone = { ok: 'good', warning: 'warn', exceeded: 'bad' }[egress.status];
  const word = { ok: 'Within the quota', warning: 'Nearly used up', exceeded: 'Used up: its sandboxes have no network and new ones are refused' }[egress.status];
  return [`${bytes(egress.tx_bytes)} of ${bytes(egress.quota_bytes)} sent `, tag(word, tone)];
}

const month = (iso) => new Date(iso).toLocaleDateString('en', { month: 'long', year: 'numeric', timeZone: 'UTC' });

// find looks an organisation up in the list, because the API has no route for one.
async function find(orgID) {
  let cursor = '';
  do {
    const answer = await get('/v1/admin/orgs', { limit: 500, cursor });
    const org = answer.orgs.find((o) => o.id === orgID);
    if (org) return org;
    cursor = answer.next_cursor;
  } while (cursor);
  return null;
}

export async function organisation({ at, reload }) {
  const org = await find(at.item);
  if (!org) return [h('h1', {}, 'Organisation not found'), h('p', {}, 'There is none with the id ', id(at.item), '. ', link('All organisations', '#/organisations'))];
  const base = `/v1/admin/orgs/${encodeURIComponent(org.id)}`;
  const [egress, plan, invoice, invoices, planList, projectList] = await Promise.all([
    get(`${base}/quota`), get(`${base}/plan`),
    attempt(async () => invoiceView(await get(`${base}/invoice`, monthSoFar()))),
    get(`${base}/invoices`), get('/v1/admin/plans'),
    all('/v1/admin/projects', 'projects', { org_id: org.id }),
  ]);
  const projectNames = new Map(projectList.map((p) => [p.id, p.name]));

  const suspend = () => {
    const send = writer('POST', `${base}/suspend`);
    ask({
      title: `Suspend ${org.name}?`, action: 'Suspend organisation', danger: true,
      text: ['Its keys stop working and its running sandboxes are stopped now. Their disks are kept for a while, so you can lift the suspension later.'],
      fields: [field('reason', 'Reason', { maxlength: 512, hint: 'Kept with the organisation and in the audit log.' })],
      send: async ({ reason }) => { await send({ suspended: true, reason }); announce('Organisation suspended'); }, done: reload,
    });
  };
  const restore = () => {
    const send = writer('POST', `${base}/suspend`);
    ask({
      title: `Lift the suspension of ${org.name}?`, action: 'Lift suspension',
      text: 'Its keys work again, and sandboxes that were stopped can start again.',
      send: async () => { await send({ suspended: false }); announce('Suspension lifted'); }, done: reload,
    });
  };
  const setQuota = () => {
    const send = writer('PUT', `${base}/quota`);
    const own = org.egress_quota_bytes;
    ask({
      title: 'Change the traffic quota', action: 'Save quota',
      text: 'Outbound traffic per calendar month. Once it is used up, running sandboxes lose their network and new ones are refused, until the next month or a higher quota.',
      fields: [
        field('kind', 'Quota', {
          type: 'select', value: own > 0 ? 'own' : String(own),
          options: [['0', 'The quota of the plan'], ['own', 'A quota of its own, below'], ['-1', 'No limit']],
        }),
        field('gb', 'Quota of its own, in GB', { type: 'number', min: 0.001, step: 'any', value: own > 0 ? String(own / 1e9) : '' }),
      ],
      send: async ({ kind, gb }) => {
        if (kind === 'own' && !(Number(gb) > 0)) throw new Error('Enter how many GB the quota is.');
        await send({ egress_quota_bytes: kind === 'own' ? Math.round(Number(gb) * 1e9) : Number(kind) });
        announce('Quota saved');
      },
      done: reload,
    });
  };
  const assign = () => {
    const send = writer('PUT', `${base}/plan`);
    ask({
      title: 'Change the plan', action: 'Change plan',
      fields: [
        field('plan', 'Plan', {
          type: 'select', required: true, value: `${plan.id} ${plan.version}`,
          options: planList.plans.map((p) => [`${p.id} ${p.version}`, `${p.name}, version ${p.version} (${p.currency.toUpperCase()})`]),
        }),
        field('from', 'From', { type: 'date', hint: 'Starts at 00:00 UTC. Leave it empty to change the plan now.' }),
      ],
      send: async ({ plan: chosen, from }) => {
        const [plan_id, version] = chosen.split(' ');
        await send({ plan_id, plan_version: Number(version), ...(from && { effective_from: `${from}T00:00:00Z` }) });
        announce(from ? 'The plan changes on that day' : 'Plan changed');
      },
      done: reload,
    });
  };
  const addProject = () => {
    const send = writer('POST', '/v1/admin/projects');
    ask({
      title: 'Add a project', action: 'Add project',
      fields: [
        field('name', 'Name', { required: true, maxlength: 128 }),
        field('max', 'Limit of sandboxes', { type: 'number', min: 1, hint: 'Leave it empty for the limit of this server.' }),
      ],
      send: async ({ name, max }) => {
        await send({ org_id: org.id, name, ...(max && { max_sandboxes: Number(max) }) });
        announce('Project added');
      },
      done: reload,
    });
  };
  const addKey = () => {
    const send = writer('POST', '/v1/admin/keys');
    ask({
      title: 'Create an API key', action: 'Create key',
      fields: [
        field('project_id', 'What may it reach?', {
          type: 'select', options: [['', 'The whole organisation'], ...projectList.map((p) => [p.id, `Only the project ${p.name}`])],
        }),
        field('label', 'Label', { maxlength: 128, hint: 'Says later what the key is for.' }),
        field('expires', 'Expires on', { type: 'date', hint: 'At 00:00 UTC. Leave it empty for a key that does not expire.' }),
      ],
      send: async ({ project_id, label, expires }) => {
        const made = await send({ org_id: org.id, label, ...(project_id && { project_id }), ...(expires && { expires_at: `${expires}T00:00:00Z` }) });
        return secret(made.key, 'This is the only time the key is shown. Give it to the customer over a safe channel.');
      },
      done: reload,
    });
  };
  const revoke = (key) => ask({
    title: `Revoke ${key.label || key.id}?`, action: 'Revoke key', danger: true,
    text: 'Requests with this key are refused from now on. This cannot be undone.',
    send: async () => { await writer('DELETE', `/v1/admin/keys/${encodeURIComponent(key.id)}`)(); announce('Key revoked'); }, done: reload,
  });
  const keyState = (key) => {
    if (key.revoked_at) return ['Revoked ', when(key.revoked_at)];
    if (key.expires_at) return new Date(key.expires_at) < new Date() ? 'Expired' : [tag('Active', 'good'), ' until ', exactly(key.expires_at)];
    return tag('Active', 'good');
  };

  return [
    h('p', { class: 'back' }, link('All organisations', '#/organisations')),
    head(org.name, org.suspended_at ? button('Lift suspension', restore, { class: 'primary' }) : button('Suspend', suspend, { class: 'danger' })),
    org.suspended_at && h('div', { class: 'problem' }, h('p', {}, 'Suspended ', when(org.suspended_at), org.suspend_reason ? `: ${org.suspend_reason}` : '. No reason was given.')),
    facts([
      ['Id', id(org.id)], ['Created', when(org.created_at)],
      ['Plan', [plan.name, plan.version > 0 && `, version ${plan.version} `, ' ', planList.plans.length > 0 && button('Change', assign, { 'aria-label': 'Change the plan' })]],
      ['Traffic this month', [quotaText(egress), ' ', button('Change', setQuota, { 'aria-label': 'Change the traffic quota' })]],
      ['See also', [link('Sandboxes', `#/sandboxes?org_id=${encodeURIComponent(org.id)}`), ', ', link('changes', `#/audit?org_id=${encodeURIComponent(org.id)}`)]],
    ]),
    section('Projects', table('Projects', [
      ['Name', (p) => p.name, 'free-text'], ['Id', (p) => id(p.id)],
      ['Sandbox limit', (p) => (p.max_sandboxes > 0 ? count(p.max_sandboxes) : 'No limit'), 'number'],
      ['Created', (p) => when(p.created_at)],
      ['', (p) => link('Sandboxes', `#/sandboxes?project_id=${encodeURIComponent(p.id)}`), 'row-actions'],
    ], projectList, 'No projects yet. Sandboxes belong to a project, so add one first.').el, button('Add a project', addProject)),
    section('API keys', await attempt(() => pages('API keys', [
      ['Key', (k) => [k.label || 'No label', ' ', id(k.id)], 'free-text'],
      ['Reaches', (k) => (k.project_id ? `Project ${projectNames.get(k.project_id) ?? k.project_id}` : 'The whole organisation'), 'free-text'],
      ['State', keyState],
      ['Last used', (k) => when(k.last_used_at)],
      ['Created', (k) => when(k.created_at)],
      ['', (k) => !k.revoked_at && button('Revoke', () => revoke(k), { class: 'danger', 'aria-label': `Revoke ${k.label || k.id}` }), 'row-actions'],
    ], page('/v1/admin/keys', 'keys', { org_id: org.id }), 'No keys yet. The customer needs one to use the API.')), button('Create a key', addKey)),
    section('Usage this month', invoice),
    section('Final invoices', table('Final invoices', [
      ['Month', (i) => month(i.period_start)],
      ['Total', (i) => money(i.body.total_cents, i.body.currency), 'number'],
      ['State', (i) => ({ finalized: 'Final', charged: tag('Charged', 'good'), failed: tag('Charge failed', 'bad') }[i.status] ?? i.status)],
      ['', (i) => button('Show', () => ask({ title: `Invoice for ${month(i.period_start)}`, fields: [invoiceView(i.body)], close: true }), { 'aria-label': `Show the invoice for ${month(i.period_start)}` }), 'row-actions'],
    ], invoices.invoices, 'None yet. The invoice of a month is made once the month is over.').el),
  ];
}

// ---- images ----

export async function images({ reload }) {
  const { images: list } = await get('/v1/admin/images');
  const add = () => {
    const send = writer('POST', '/v1/admin/images');
    ask({
      title: 'Register an image', action: 'Register image',
      text: 'An image is files that are already on this machine, for example from templates-build. Tenants refer to it by its name.',
      fields: [
        field('name', 'Name', { required: true, maxlength: 128, pattern: '[a-z0-9][a-z0-9._\\-]*', hint: 'Lower-case letters, digits, dots, dashes and underscores.' }),
        field('rootfs_path', 'Path of the root file system', { required: true, placeholder: '/var/lib/substrate/artifacts/templates/…', hint: 'It must be below driver.template_roots.' }),
        field('kernel_path', 'Path of the kernel', { hint: 'Only for virtual machines (hv).' }),
      ],
      send: async ({ name, rootfs_path, kernel_path }) => {
        await send({ name, rootfs_path, ...(kernel_path && { kernel_path }) });
        announce('Image registered');
      },
      done: reload,
    });
  };
  const remove = (image) => ask({
    title: `Remove ${image.name}?`, action: 'Remove image', danger: true,
    text: 'Tenants can no longer make templates from it. The files stay on the machine.',
    send: async () => { await writer('DELETE', `/v1/admin/images/${encodeURIComponent(image.id)}`)(); announce('Image removed'); }, done: reload,
  });
  return [
    head('Images', button('Register an image', add, { class: 'primary' })),
    table('Images', [
      ['Name', (i) => i.name],
      ['Files', (i) => [h('code', {}, i.rootfs_path), i.kernel_path && h('code', {}, i.kernel_path)], 'free-text'],
      ['Registered', (i) => when(i.created_at)],
      ['', (i) => button('Remove', () => remove(i), { class: 'danger', 'aria-label': `Remove ${i.name}` }), 'row-actions'],
    ], list, 'No images yet. Tenants need one before they can create a sandbox.').el,
  ];
}

// ---- plans ----

const prices = {
  sandbox_second: 'One second of a sandbox', cpu_second: 'One second of CPU', gib_hour: 'One GiB of memory for an hour', egress_gb: 'One GB of outbound traffic',
};

export async function plans({ reload }) {
  const { plans: list } = await get('/v1/admin/plans');
  const priceOf = (plan, unit) => plan.prices.find((p) => p.unit === unit)?.nano_cents ?? 0;
  const edit = (plan) => {
    const send = writer('POST', '/v1/admin/plans');
    const amount = (cents) => (cents ? String(cents / 100) : '0');
    ask({
      title: plan ? `New version of ${plan.name}` : 'Add a plan', action: plan ? 'Save new version' : 'Add plan',
      text: plan ? 'Organisations stay on the version they have until you move them.' : 'Amounts are in the currency of the plan.',
      fields: [
        field('id', 'Id', { required: true, maxlength: 64, pattern: '[a-z0-9][a-z0-9._\\-]*', value: plan?.id ?? '', readonly: !!plan, hint: 'Lower-case letters, digits, dots, dashes and underscores.' }),
        field('name', 'Name', { maxlength: 128, value: plan?.name ?? '' }),
        field('currency', 'Currency', { required: true, pattern: '[A-Za-z]{3}', value: plan?.currency ?? 'usd', hint: 'Three letters, for example usd.' }),
        Object.entries(prices).map(([unit, label]) => field(unit, label, { type: 'number', min: 0, step: 'any', required: true, value: plan ? String(priceOf(plan, unit) / 1e11) : '0' })),
        field('included', 'Usage included every month', { type: 'number', min: 0, step: '0.01', value: amount(plan?.included_cents) }),
        field('minimum', 'Smallest monthly charge', { type: 'number', min: 0, step: '0.01', value: amount(plan?.minimum_cents) }),
        field('quota', 'Outbound traffic per month, in GB', { type: 'number', min: 0.001, step: 'any', value: plan?.egress_quota_bytes > 0 ? String(plan.egress_quota_bytes / 1e9) : '', hint: 'Leave it empty for no limit.' }),
      ],
      send: async (v) => {
        await send({
          id: v.id, name: v.name, currency: v.currency.toLowerCase(),
          prices: Object.keys(prices).map((unit) => ({ unit, nano_cents: Math.round(Number(v[unit]) * 1e11) })),
          included_cents: Math.round(Number(v.included) * 100), minimum_cents: Math.round(Number(v.minimum) * 100),
          egress_quota_bytes: v.quota === '' ? -1 : Math.round(Number(v.quota) * 1e9),
        });
        announce(plan ? 'New version saved' : 'Plan added');
      },
      done: reload,
    });
  };
  const exact = { maximumFractionDigits: 11 };
  const newest = new Map();
  for (const p of list) if (!(newest.get(p.id)?.version > p.version)) newest.set(p.id, p);
  return [
    head('Plans', button('Add a plan', () => edit(null), { class: 'primary' })),
    h('p', { class: 'note' }, 'An organisation without a plan pays the prices in the configuration file. A version never changes, so old invoices stay as they are.'),
    table('Plans', [
      ['Plan', (p) => [p.name, ' ', id(p.id)]],
      ['Version', (p) => count(p.version), 'number'],
      ...Object.entries({ sandbox_second: 'Sandbox second', cpu_second: 'CPU second', gib_hour: 'GiB hour', egress_gb: 'GB sent' })
        .map(([unit, label]) => [label, (p) => money(priceOf(p, unit) / 1e9, p.currency, exact), 'number']),
      ['Every month', (p) => h('span', { class: 'detail' }, [
        p.included_cents > 0 && `${money(p.included_cents, p.currency)} included`,
        p.minimum_cents > 0 && `at least ${money(p.minimum_cents, p.currency)}`,
        p.egress_quota_bytes > 0 ? `up to ${bytes(p.egress_quota_bytes)} sent` : 'no traffic limit',
      ].filter(Boolean).join(', '))],
      ['Created', (p) => when(p.created_at)],
      ['', (p) => newest.get(p.id) === p && button('New version', () => edit(p), { 'aria-label': `New version of ${p.name}` }), 'row-actions'],
    ], list, 'No plans. Every organisation pays the prices in the configuration file.').el,
  ];
}

// ---- audit log ----

const actions = {
  'org.create': 'Added the organisation', 'org.suspend': 'Suspended the organisation', 'org.unsuspend': 'Lifted the suspension',
  'org.set_egress_quota': 'Changed the traffic quota', 'org.assign_plan': 'Changed the plan',
  'project.create': 'Added the project', 'key.create': 'Created the key', 'key.revoke': 'Revoked the key',
  'plan.create_version': 'Added a version of the plan', 'image.create': 'Registered the image', 'image.delete': 'Removed the image',
  'enroll_token.create': 'Created the token', 'enroll_token.delete': 'Withdrew the token',
  'node.drain': 'Changed draining of the machine', 'node.remove': 'Removed the machine',
};

const detail = (value) => Object.entries(value ?? {}).filter(([, v]) => v !== '' && v !== null)
  .map(([name, v]) => `${name.replaceAll('_', ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ');

const auditColumns = (names) => [
  ['When', (e) => when(e.ts)],
  ['What', (e) => [actions[e.action] ?? e.action, ' ', id(e.target_id)]],
  ['Details', (e) => h('span', { class: 'detail' }, detail(e.detail)), 'free-text'],
  names.size > 0 && ['Organisation', (e) => orgLink(e.org_id, names.get(e.org_id)), 'free-text'],
  ['By', (e) => [e.actor.startsWith('admin') ? 'Operator' : 'Tenant', ' ', id(e.actor.split(':')[1])]],
  ['From', (e) => e.remote_ip || ''],
].filter(Boolean);

const auditTable = (entries, names) => table('Changes', auditColumns(names), entries, 'Nothing has been changed yet.');

export async function audit({ server, at }) {
  const names = server.mode === 'node' ? new Map() : await orgNames();
  const orgID = at.query.get('org_id') || '';
  const known = orgID && !names.has(orgID) ? [[orgID, orgID]] : [];
  return [
    head('Audit log'),
    names.size > 0 && h('form', { class: 'filters', onsubmit: (e) => e.preventDefault() },
      field('org_id', 'Organisation', {
        type: 'select', value: orgID, options: [['', 'All'], ...known, ...names],
        onchange: (e) => { location.hash = e.target.value ? `#/audit?org_id=${encodeURIComponent(e.target.value)}` : '#/audit'; },
      })),
    await attempt(() => pages('Changes', auditColumns(names), page('/v1/admin/audit', 'entries', { org_id: orgID }), 'Nothing has been changed yet.')),
    h('p', { class: 'note' }, 'Every change made with the admin key or a tenant’s key. The log tells keys apart, not people.'),
  ];
}
