/**
 * PromptShield AI — API client
 *
 * Paths here are checked against the backend's routes by tests/test_frontend_contract.py.
 */

const DEPLOYED_BACKEND_URL = 'https://promptshield-ai-h8d2.onrender.com';
const URL_STORAGE = 'PROMPTSHIELD_BACKEND_URL';
const KEY_STORAGE = 'PROMPTSHIELD_API_KEY';

// The free-tier backend sleeps when idle and can take over a minute to answer the first request.
const TIMEOUT_MS = 100_000;

const isLocalHost = (hostname) => ['localhost', '127.0.0.1', '[::1]'].includes(hostname);

export const DEFAULT_BACKEND_URL =
  import.meta.env.VITE_BACKEND_URL ||
  (isLocalHost(window.location.hostname) ? 'http://localhost:8000' : DEPLOYED_BACKEND_URL);

export class ApiError extends Error {
  constructor(message, status = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status; // null when no usable response was received
  }
}

export function normalizeUrl(url) {
  return (url || '').trim().replace(/\/+$/, '');
}

export function getBackendUrl() {
  return normalizeUrl(localStorage.getItem(URL_STORAGE)) || normalizeUrl(DEFAULT_BACKEND_URL);
}

export function setBackendUrl(url) {
  const clean = normalizeUrl(url);
  if (!clean || clean === normalizeUrl(DEFAULT_BACKEND_URL)) {
    localStorage.removeItem(URL_STORAGE);
  } else {
    localStorage.setItem(URL_STORAGE, clean);
  }
}

/** Keys may only travel over HTTPS, or to this machine. */
export function canSendKeyTo(url) {
  try {
    const { protocol, hostname } = new URL(url);
    return protocol === 'https:' || isLocalHost(hostname);
  } catch {
    return false;
  }
}

// The key lives in sessionStorage, so it goes away with the tab. It is stored with the backend
// it was issued for and is never sent to a different one.
export function getApiKey() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(KEY_STORAGE));
    return saved?.url === getBackendUrl() ? saved.key : null;
  } catch {
    return null;
  }
}

export function setApiKey(key) {
  if (key) {
    sessionStorage.setItem(KEY_STORAGE, JSON.stringify({ key, url: getBackendUrl() }));
  } else {
    sessionStorage.removeItem(KEY_STORAGE);
  }
}

function describeError(data, status) {
  const detail = data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    // FastAPI validation errors
    return detail
      .map((d) => `${(d.loc || []).filter((part) => part !== 'body').join('.')}: ${d.msg}`)
      .join('; ');
  }
  return `The gateway returned HTTP ${status}`;
}

async function request(path, { method = 'GET', body, type = 'application/json', baseUrl = getBackendUrl(), apiKey = getApiKey() } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let res;
  let data = null;
  try {
    res = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    const received = res.headers.get('content-type') || '';
    if (received.includes('application/json')) {
      data = await res.json();
    } else if (res.ok && received.includes(type)) {
      data = await res.text();
    }
  } catch {
    throw new ApiError(
      controller.signal.aborted ? 'The gateway did not respond in time' : `Cannot reach the gateway at ${baseUrl}`
    );
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) throw new ApiError(describeError(data, res.status), res.status);
  // Static hosts answer unknown paths with index.html and status 200
  if (data === null) throw new ApiError(`${baseUrl} is not a PromptShield gateway`);
  return data;
}

function withQuery(path, params) {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '' && value !== 'ALL') query.set(name, value);
  }
  const text = query.toString();
  return text ? `${path}?${text}` : path;
}

export const api = {
  getHealth: (options) => request('/health', options),
  whoami: (options) => request('/api/v1/auth/whoami', options),
  getOverview: () => request('/api/v1/dashboard/overview'),
  getEvents: (params = {}) => request(withQuery('/api/v1/dashboard/events', params)),
  exportEvents: (params = {}) => request(withQuery('/api/v1/dashboard/events/export', params), { type: 'text/csv' }),
  getPolicies: () => request('/api/v1/security/policies'),
  getApprovals: (params = {}) => request(withQuery('/api/v1/dashboard/approvals', params)),
  getTools: () => request('/api/v1/tools/registry'),
  getBenchmarks: () => request('/api/v1/benchmarks'),

  submitApprovalDecision: (approvalId, body) =>
    request(`/api/v1/tools/approvals/${encodeURIComponent(approvalId)}/decision`, { method: 'POST', body }),

  analyzePrompt: (prompt, requesterId) =>
    request('/api/v1/analyze', { method: 'POST', body: { prompt, requester_id: requesterId } }),

  scanDocument: (documentId, content, source) =>
    request('/api/v1/scan-document', { method: 'POST', body: { document_id: documentId, content, source } }),

  scanOutput: (output, protectedTexts) =>
    request('/api/v1/scan-output', { method: 'POST', body: { output, protected_texts: protectedTexts } }),

  authorizeTool: (body) => request('/api/v1/tools/authorize', { method: 'POST', body }),
  executeTool: (body) => request('/api/v1/tools/execute', { method: 'POST', body }),
};
