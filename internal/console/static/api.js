// Requests to the admin API. The key lives in this tab only: other tabs do not
// see sessionStorage, and nothing sends the key anywhere but here.

const patience = 60_000; // a dialog stays closed to input until its request ends
const slot = 'substrate-admin-key';
let key = sessionStorage.getItem(slot) || '';

export const signedIn = () => key !== '';

export function signIn(value) {
  key = value;
  sessionStorage.setItem(slot, value);
}

export function signOut() {
  key = '';
  sessionStorage.removeItem(slot);
}

export class ApiError extends Error {
  constructor(status, body) {
    super(body.message || `The server answered with status ${status}.`);
    this.status = status;
    this.code = body.code || '';
    this.fix = body.fix || '';
  }
}

async function request(method, path, { body, idempotencyKey } = {}) {
  const headers = { Authorization: `Bearer ${key}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  let response;
  let text;
  try {
    response = await fetch(path, {
      method, headers, cache: 'no-store', credentials: 'omit', redirect: 'error',
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(patience),
    });
    text = await response.text();
  } catch (error) {
    if (error.name === 'TimeoutError') {
      throw new ApiError(0, { message: 'The server did not answer within a minute.', fix: method === 'GET' ? 'Try again.' : 'The change may still happen. Sending it again from here does not do it twice.' });
    }
    throw new ApiError(0, { message: 'The server cannot be reached.', fix: 'Check that it runs and that your SSH tunnel is open.' });
  }
  let answer = {};
  try {
    answer = text ? JSON.parse(text) : {};
  } catch {
    if (response.ok) throw new ApiError(response.status, { message: 'The server sent an answer that is not JSON.' });
  }
  return { response, answer };
}

export async function call(method, path, options) {
  const { response, answer } = await request(method, path, options);
  if (response.ok) return answer;
  const error = new ApiError(response.status, answer);
  if (response.status === 401) window.dispatchEvent(new CustomEvent('key-refused'));
  throw error;
}

export const get = (path, query = {}) => {
  const set = Object.entries(query).filter(([, v]) => v !== '' && v !== undefined && v !== null && v !== false);
  const text = new URLSearchParams(set).toString();
  return call('GET', text ? `${path}?${text}` : path);
};

// readyz answers 503 when something is wrong, and says what in the same shape.
export async function readiness() {
  const { answer } = await request('GET', '/readyz');
  return answer;
}

// Not crypto.randomUUID: browsers offer that only over https and on localhost.
function randomKey() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
}

// writer returns a function that sends one change. While the outcome of an
// attempt is unknown, sending the same change again uses the same key, so that
// a second click cannot do it twice.
export function writer(method, path) {
  let open = null;
  return async (body) => {
    const sent = JSON.stringify(body ?? null);
    if (!open || open.sent !== sent) open = { sent, key: randomKey() };
    try {
      const answer = await call(method, path, { body, idempotencyKey: open.key });
      open = null;
      return answer;
    } catch (error) {
      if (error.status >= 400 && error.status < 500 && error.code !== 'idempotency_in_progress') open = null;
      throw error;
    }
  };
}
