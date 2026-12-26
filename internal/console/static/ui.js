// Building blocks of the page. Every text goes in as a text node, never as
// markup: names, labels and error messages come from tenants.

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
    else if (name === 'class') el.className = value;
    else if (name === 'value') el.value = value;
    else el.setAttribute(name, value === true ? '' : value);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return el;
}

// ---- numbers and dates ----

const whole = new Intl.NumberFormat('en');
const short = new Intl.NumberFormat('en', { maximumFractionDigits: 2 });
export const count = (n) => whole.format(n);
export const plural = (n, one, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`;

export function mib(n) {
  return n >= 1024 ? `${short.format(n / 1024)} GiB` : `${count(n)} MiB`;
}

export function bytes(n) {
  const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return `${short.format(n)} ${units[i]}`;
}

function currencyFormat(currency, digits) {
  try {
    return new Intl.NumberFormat('en', { style: 'currency', currency, ...digits });
  } catch {
    return null;
  }
}

// money takes hundredths of the currency's unit, which is how the API counts.
export function money(cents, currency, digits) {
  const format = currencyFormat(currency, digits);
  return format ? format.format(cents / 100) : `${short.format(cents / 100)} ${currency}`;
}

const dateTime = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'medium' });
const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

export function age(iso) {
  const seconds = (new Date(iso) - Date.now()) / 1000;
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]]) {
    if (Math.abs(seconds) >= size) return relative.format(Math.trunc(seconds / size), unit);
  }
  return seconds > 0 ? 'in a moment' : 'just now';
}

export function when(iso) {
  if (!iso) return 'Never';
  return h('time', { datetime: iso, title: dateTime.format(new Date(iso)) }, age(iso));
}

export const exactly = (iso) => h('time', { datetime: iso }, dateTime.format(new Date(iso)));
export const id = (value) => (value ? h('code', { class: 'id' }, value) : '');

// ---- pieces ----

// tone is good, warn, bad or quiet. The word carries the meaning, not the colour.
export const tag = (text, tone = 'quiet') => h('span', { class: `tag ${tone}` }, text);

const stateTones = { running: 'good', creating: 'warn', destroying: 'warn', error: 'bad' };
export const state = (value) => tag(value, stateTones[value]);

export const button = (text, onclick, props = {}) => h('button', { type: 'button', onclick, ...props }, text);
export const link = (text, href) => h('a', { href }, text);

export function problem(error) {
  return h('div', { class: 'problem', role: 'alert' }, h('p', {}, error.message),
    error.fix && h('p', {}, `To fix it: ${error.fix}`));
}

// table takes columns of [heading, cell(row), class]. On a narrow screen each
// row becomes a block, in which the headings label the values.
export function table(caption, columns, rows, empty) {
  const body = h('tbody');
  const add = (more) => body.append(...more.map((row) => h('tr', {},
    columns.map(([name, cell, kind]) => {
      const value = cell(row);
      return h('td', { 'data-label': name, class: kind }, value && h('div', {}, value));
    }))));
  add(rows);
  const el = h('table', {}, h('caption', { class: 'hidden' }, caption),
    h('thead', {}, h('tr', {}, columns.map(([name, , kind]) =>
      h('th', { scope: 'col', class: kind }, name || h('span', { class: 'hidden' }, 'Actions'))))), body);
  if (rows.length === 0) return { el: h('p', { class: 'empty' }, empty), add };
  return { el, add };
}

// pages is a table that is loaded page by page.
export async function pages(caption, columns, load, empty) {
  const first = await load('');
  const { el, add } = table(caption, columns, first.rows, empty);
  const box = h('div', {}, el);
  let next = first.next;
  const more = button('Load more', async () => {
    more.disabled = true;
    try {
      const page = await load(next);
      add(page.rows);
      next = page.next;
      if (!next) more.remove();
      announce(`${plural(page.rows.length, 'more row')} loaded`);
    } catch (error) {
      announce(error.message, 'bad');
    }
    more.disabled = false;
  }, { class: 'more' });
  if (next) box.append(more);
  return box;
}

let hide;
export function announce(text, tone = 'good') {
  const el = document.getElementById('status');
  clearTimeout(hide);
  el.replaceChildren(h('p', { class: tone }, text));
  hide = setTimeout(() => el.replaceChildren(), 6000);
}

// ---- forms ----

let serial = 0;

// field returns a labelled input. type may also be select, with options of
// [value, text], or checkbox.
export function field(name, label, { type = 'text', hint, options, ...props } = {}) {
  const key = `f${++serial}`;
  const common = { id: key, name, 'aria-describedby': hint ? `${key}h` : null, ...props };
  let input;
  if (type === 'select') {
    const { value, ...rest } = common;
    input = h('select', rest, options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)));
  } else {
    input = h('input', { type, autocomplete: 'off', ...common });
  }
  const note = hint && h('small', { id: `${key}h` }, hint);
  return type === 'checkbox'
    ? h('div', { class: 'field check' }, input, h('label', { for: key }, label), note)
    : h('div', { class: 'field' }, h('label', { for: key }, label), input, note);
}

// ask opens a dialog with a form. send gets the form's values and may throw; its
// error is then shown and the input stays. It returns what replaces the form, or
// nothing to close the dialog. close makes it a dialog that only shows something.
// done runs once the dialog is closed after a success.
export function ask({ title, text, fields = [], action, danger, send, done = () => {}, close = false }) {
  let sent = false;
  let stay = false; // while a request runs or a new credential is on the screen
  // Escape must not throw away a credential that is shown only once, nor hide a
  // change that the server is making. Browsers close a dialog on the second Escape whatever its cancel event says, and the
  // key press goes to the page if nothing in the dialog has the focus.
  const keep = (event) => { if (stay && event.key === 'Escape') event.preventDefault(); };
  const errors = h('div');
  const cancel = button('Cancel', () => dialog.close());
  const submit = h('button', { type: 'submit', class: danger ? 'danger' : 'primary' }, action);
  const form = h('form', {
    onsubmit: async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      stay = submit.disabled = cancel.disabled = true;
      errors.replaceChildren();
      try {
        const result = await send(Object.fromEntries(new FormData(form)));
        sent = true;
        if (result) {
          form.replaceWith(h('div', { class: 'result' }, result, h('div', { class: 'actions' }, button('Done', () => dialog.close(), { class: 'primary' }))));
          dialog.querySelector('.result input, .result button').focus();
        } else {
          dialog.close();
        }
      } catch (error) {
        errors.replaceChildren(problem(error));
        stay = submit.disabled = cancel.disabled = false;
      }
    },
  }, text && [text].flat().map((t) => h('p', {}, t)), fields, errors, h('div', { class: 'actions' }, close ? button('Close', () => dialog.close()) : [cancel, submit]));
  const heading = `d${++serial}`;
  const dialog = h('dialog', { 'aria-labelledby': heading, onclose: () => { window.removeEventListener('keydown', keep, true); dialog.remove(); if (sent) done(); },
    oncancel: (event) => { if (stay) event.preventDefault(); },
  }, h('h2', { id: heading }, title), form);
  document.body.append(dialog);
  window.addEventListener('keydown', keep, true);
  dialog.showModal();
}

// secret shows a credential that the server will not show again.
export function secret(value, note) {
  const input = h('input', { value, readonly: true, 'aria-label': 'The new credential', class: 'secret', onfocus: (e) => e.target.select() });
  const copy = button('Copy', async () => {
    input.select();
    try {
      await navigator.clipboard.writeText(value);
      copy.textContent = 'Copied';
    } catch {
      copy.textContent = 'Selected: press Ctrl+C'; // no clipboard access without https
    }
  });
  return h('div', {}, h('p', {}, note), h('div', { class: 'copy' }, input, copy));
}
