import { get, signedIn, signIn, signOut } from './api.js';
import { h, button, field, link, problem } from './ui.js';
import { audit, images, machines, organisation, organisations, overview, plans, sandboxes } from './views.js';

const app = document.getElementById('app');

// A view gets the server's overview and the address, and returns its content.
const routes = [
  { path: '', name: 'Overview', view: overview, live: true },
  { path: 'machines', name: 'Machines', view: machines, on: (server) => server.mode === 'cell' },
  { path: 'sandboxes', name: 'Sandboxes', view: sandboxes },
  { path: 'organisations', name: 'Organisations', view: organisations, one: organisation, on: (server) => server.mode !== 'node' },
  { path: 'images', name: 'Images', view: images, on: (server) => server.mode !== 'cell' },
  { path: 'plans', name: 'Plans', view: plans, on: (server) => server.mode !== 'node' },
  { path: 'audit', name: 'Audit log', view: audit },
];

let shell = null; // { nav, main } while signed in
let turn = 0; // which navigation is the latest; answers to older ones are dropped
const refreshEvery = 15000;

function address() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [section, ...rest] = path.split('/');
  let item = rest.join('/');
  try {
    item = decodeURIComponent(item);
  } catch {
    // Not one of our links. The page then finds nothing by that name and says so.
  }
  return { section, item, query: new URLSearchParams(query) };
}

function signInPage(message) {
  shell = null;
  turn++;
  document.title = 'Substrate console';
  const errors = h('div', {}, message && problem({ message }));
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Sign in');
  const form = h('form', {
    onsubmit: async (event) => {
      event.preventDefault();
      submit.disabled = true;
      errors.replaceChildren();
      signIn(new FormData(form).get('key').trim());
      try {
        await get('/v1/admin/overview');
        await show();
        return;
      } catch (error) {
        signOut();
        const refused = error.status === 401 || error.status === 404;
        errors.replaceChildren(problem(refused ? {
          message: 'The server does not accept this key.',
          fix: 'use the value of SUBSTRATE_ADMIN_KEY from this server’s environment file. If it is empty there, the admin API is off.',
        } : error));
      }
      submit.disabled = false;
    },
  }, field('key', 'Admin key', { type: 'password', required: true, autofocus: true, hint: 'Starts with ak_. It stays in this browser tab until you sign out.' }), errors, submit);
  app.replaceChildren(h('main', { class: 'sign-in' }, h('h1', {}, 'Substrate console'), form));
  form.querySelector('input').focus();
}

function openShell(server) {
  const offered = routes.filter((r) => !r.on || r.on(server));
  const nav = h('nav', { 'aria-label': 'Sections' }, offered.map((r) => link(r.name, `#/${r.path}`)));
  const main = h('main', { id: 'main', tabindex: '-1' });
  app.replaceChildren(
    h('header', {},
      h('div', { class: 'server' }, h('strong', {}, server.node ? server.node.name : 'Cell'), h('span', {}, `Substrate ${server.version}`)),
      nav, button('Sign out', () => { signOut(); signInPage(); }, { class: 'sign-out' })),
    main);
  shell = { nav, main, offered };
}

async function show({ quiet = false } = {}) {
  if (!signedIn()) return signInPage();
  const mine = ++turn;
  const at = address();
  if (!quiet && shell) shell.main.setAttribute('aria-busy', 'true');
  let server;
  let content;
  let route;
  try {
    server = await get('/v1/admin/overview');
    if (mine !== turn) return;
    if (!shell) openShell(server);
    route = shell.offered.find((r) => r.path === at.section);
    if (!route) {
      content = [h('h1', {}, 'Page not found'), h('p', {}, link('Go to the overview', '#/'))];
    } else {
      const view = at.item && route.one ? route.one : route.view;
      content = await view({ server, at, reload: () => show() });
    }
  } catch (error) {
    if (mine !== turn || !signedIn()) return;
    if (quiet) return; // the next refresh may succeed, and the page says how old it is
    content = [h('h1', {}, route ? route.name : 'Substrate console'), problem(error), button('Try again', () => show())];
    if (!shell) return app.replaceChildren(h('main', { class: 'sign-in' }, content, button('Sign out', () => { signOut(); signInPage(); })));
  }
  if (mine !== turn || !signedIn()) return;
  const { main, nav, offered } = shell;
  main.removeAttribute('aria-busy');
  main.replaceChildren(...[content].flat().filter(Boolean));
  [...nav.children].forEach((a, i) => (offered[i] === route ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  nav.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  const title = main.querySelector('h1')?.textContent;
  document.title = `${title}, ${server?.node?.name ?? 'cell'}`;
}

window.addEventListener('hashchange', async () => {
  await show();
  // Without this a screen reader stays on the link that was followed.
  shell?.main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
});
window.addEventListener('key-refused', () => {
  if (!shell) return; // the sign-in form reports it itself
  signOut();
  document.querySelectorAll('dialog').forEach((d) => d.close());
  signInPage('The server no longer accepts this key. Sign in again.');
});

setInterval(() => {
  const live = shell && routes.find((r) => r.path === address().section)?.live;
  const inUse = document.querySelector('dialog') || shell?.main.contains(document.activeElement) && document.activeElement !== shell.main;
  if (live && !document.hidden && !inUse) show({ quiet: true });
}, refreshEvery);

show();
