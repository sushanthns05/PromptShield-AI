import React from 'react';
import { expect, test, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from './App';
import { fixtures, json, mockGateway } from './test/mockGateway';

const ADMIN = { auth_mode: 'required', id: 'admin-ari', role: 'ADMIN' };
const unauthorized = () => json({ detail: 'A valid API key is required' }, 401);
const fail = () => {
  throw new TypeError('Failed to fetch');
};

async function openTab(user, name) {
  await user.click(screen.getAllByRole('button', { name })[0]);
}

async function signIn(user, key = 'psk_admin') {
  await user.click(screen.getByRole('button', { name: 'Connection and sign-in' }));
  await user.type(screen.getByLabelText('API key'), key);
  await user.click(screen.getByRole('button', { name: 'Save' }));
}

// --- Gateway health and overview ---

test('shows checking, then online with real counts and last-checked time', async () => {
  let release;
  const pending = new Promise((resolve) => (release = resolve));
  mockGateway({ 'GET /health': () => pending.then(() => json(fixtures.health)) });
  render(<App />);
  expect(screen.getByText('CHECKING')).toBeTruthy();
  release();
  expect(await screen.findByText('ONLINE')).toBeTruthy();
  expect(screen.getByText(/Last checked/)).toBeTruthy();
  expect(screen.getByText(`${fixtures.overview.block_decisions} Block`)).toBeTruthy();
});

test('offline gateway shows dashes, never zero counts', async () => {
  mockGateway({ 'GET /health': fail, 'GET /api/v1/dashboard/overview': fail });
  render(<App />);
  expect(await screen.findByText('OFFLINE')).toBeTruthy();
  expect(screen.getByText('– Block')).toBeTruthy();
  expect(screen.queryByText('0 Block')).toBeNull();
});

test('warns only when the gateway does not enforce sign-in', async () => {
  mockGateway();
  const { unmount } = render(<App />);
  expect(await screen.findByText(/Sign-in is not enforced/)).toBeTruthy();
  unmount();
  mockGateway({ 'GET /health': { ...fixtures.health, auth_mode: 'required' } });
  render(<App />);
  await screen.findByText('ONLINE');
  expect(screen.queryByText(/Sign-in is not enforced/)).toBeNull();
});

// --- Prompt analyzer ---

test('analysis shows decision, classifier confidence and findings', async () => {
  const user = userEvent.setup();
  mockGateway({ 'POST /api/v1/analyze': fixtures.analyzeBlock });
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Analyze Runtime Threat' }));
  expect(await screen.findByText('DECISION: BLOCK')).toBeTruthy();
  const { confidence } = fixtures.analyzeBlock.details.ml_prediction;
  expect(screen.getByText(`${(confidence * 100).toFixed(1)}%`)).toBeTruthy();
  expect(screen.getByText('PI001: instruction override (high)')).toBeTruthy();
  expect(screen.getByText('Sensitive data: EMAIL')).toBeTruthy();
});

test('a prompt held for review says a person should check it', async () => {
  const user = userEvent.setup();
  const [finding] = fixtures.analyzeReview.details.rule_findings;
  mockGateway({
    'POST /api/v1/analyze': {
      ...fixtures.analyzeReview,
      details: { ...fixtures.analyzeReview.details, rule_findings: [{ ...finding, disguise: 'encoded_text' }] },
    },
  });
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Analyze Runtime Threat' }));
  expect(await screen.findByText('DECISION: REVIEW')).toBeTruthy();
  expect(screen.getByText(/A person should check this prompt/)).toBeTruthy();
  expect(screen.getByText('PI005: role manipulation (medium), disguised with encoded text')).toBeTruthy();
});

test('empty prompt cannot be submitted and failures are shown', async () => {
  const user = userEvent.setup();
  mockGateway({ 'POST /api/v1/analyze': fail });
  render(<App />);
  await openTab(user, 'Playground');
  const button = screen.getByRole('button', { name: 'Analyze Runtime Threat' });
  await user.click(button);
  expect((await screen.findByRole('alert')).textContent).toContain('Cannot reach the gateway');
  await user.clear(screen.getByLabelText('Input Prompt Payload'));
  expect(button.disabled).toBe(true);
});

// --- Document scanner ---

test('document scan shows trust, decision, findings and redacted preview', async () => {
  const user = userEvent.setup();
  const calls = mockGateway();
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'RAG Document Scanner' }));
  await user.click(screen.getByRole('button', { name: 'Scan RAG Context' }));
  expect(await screen.findByText('DECISION: REJECT')).toBeTruthy();
  expect(screen.getByText('UNTRUSTED')).toBeTruthy();
  expect(screen.getByText(/^IND001:/)).toBeTruthy();
  expect(screen.getByText(fixtures.scan.sanitized_preview)).toBeTruthy();
  expect(calls.find((c) => c.path.endsWith('scan-document')).body.source).toBe('retrieved_document');
});

// --- Model reply scanner ---

test('reply check shows only the cleaned reply and keeps its text between tabs', async () => {
  const user = userEvent.setup();
  const calls = mockGateway();
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Model Reply Scanner' }));
  await user.clear(screen.getByLabelText('Model reply'));
  await user.type(screen.getByLabelText('Model reply'), 'Write to ops@example.com');
  await user.click(screen.getByRole('button', { name: 'Check Reply' }));
  expect(await screen.findByText('DECISION: SANITIZE')).toBeTruthy();
  expect(screen.getByText('EMAIL: redact')).toBeTruthy();
  expect(screen.getByText(fixtures.outputSanitize.safe_output)).toBeTruthy();
  const { body } = calls.find((c) => c.path.endsWith('scan-output'));
  expect(body.output).toBe('Write to ops@example.com');
  expect(body.protected_texts).toHaveLength(1);

  await user.click(screen.getByRole('button', { name: 'RAG Document Scanner' }));
  await user.click(screen.getByRole('button', { name: 'Model Reply Scanner' }));
  expect(screen.getByLabelText('Model reply').value).toBe('Write to ops@example.com');
});

test('a withheld reply shows nothing, and an empty one cannot be checked', async () => {
  const user = userEvent.setup();
  const calls = mockGateway({ 'POST /api/v1/scan-output': fixtures.outputBlock });
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Model Reply Scanner' }));
  await user.clear(screen.getByLabelText(/must not reveal/));
  await user.click(screen.getByRole('button', { name: 'Check Reply' }));
  expect(await screen.findByText('DECISION: BLOCK')).toBeTruthy();
  expect(screen.getByText('DATABASE URL: block')).toBeTruthy();
  expect(screen.getByText('Nothing. The whole reply is withheld.')).toBeTruthy();
  expect(calls.find((c) => c.path.endsWith('scan-output')).body.protected_texts).toEqual([]);
  await user.clear(screen.getByLabelText('Model reply'));
  expect(screen.getByRole('button', { name: 'Check Reply' }).disabled).toBe(true);
});

test('a failed reply check shows an error and no decision', async () => {
  const user = userEvent.setup();
  mockGateway({ 'POST /api/v1/scan-output': fail });
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Model Reply Scanner' }));
  await user.click(screen.getByRole('button', { name: 'Check Reply' }));
  expect((await screen.findByRole('alert')).textContent).toContain('Cannot reach the gateway');
  expect(screen.queryByText(/^DECISION/)).toBeNull();
});

// --- Tools and approvals ---

test('tool request survives a visit to the approvals tab and then executes', async () => {
  const user = userEvent.setup();
  const calls = mockGateway();
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Analyze Runtime Threat' }));
  await screen.findByText('DECISION: ALLOW');
  await user.click(screen.getByRole('button', { name: /Tool Intent Governance/ }));
  await user.selectOptions(screen.getByLabelText('Target Tool'), 'send_email');
  await user.click(screen.getByRole('button', { name: 'Step 1: Authorize' }));
  await screen.findByText('DECISION: REQUIRE_APPROVAL');

  await openTab(user, 'Approvals');
  await screen.findByText(/Human-in-the-Loop/);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Step 2: Execute Sandbox' }));
  expect(await screen.findByText('Execution Succeeded')).toBeTruthy();
  expect(calls.find((c) => c.path.endsWith('/execute')).body).toMatchObject({
    analysis_id: fixtures.analyzeAllow.analysis_id,
    approval_id: fixtures.authorize.approval_id,
  });
});

test('approval queue lists requests and submits a decision', async () => {
  const user = userEvent.setup();
  const [item] = fixtures.approvals.items;
  const calls = mockGateway({
    [`POST /api/v1/tools/approvals/${item.approval_id}/decision`]: fixtures.decision,
  });
  render(<App />);
  await openTab(user, 'Approvals');
  expect(await screen.findByText(item.approval_id)).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Approve' }));
  await waitFor(() => {
    const sent = calls.find((c) => c.path.endsWith('/decision'));
    expect(sent.body).toMatchObject({ decision: 'APPROVE', approver_id: 'admin-secops' });
  });
});

test('a signed-in administrator sees what the call would do, and what is hidden', async () => {
  const user = userEvent.setup();
  const signedIn = structuredClone(fixtures.approvalsSignedIn);
  const { items, warnings } = signedIn.items[0].arguments_preview;
  expect(warnings).toEqual(['SENSITIVE_HIDDEN']);
  items[1].value = '<img src=x onerror=alert(1)>';
  mockGateway({
    'GET /health': { ...fixtures.health, auth_mode: 'required' },
    'GET /api/v1/auth/whoami': ADMIN,
    'GET /api/v1/dashboard/approvals': signedIn,
  });
  render(<App />);
  await signIn(user);
  await openTab(user, 'Approvals');
  const shown = within(await screen.findByLabelText('Arguments'));
  expect(shown.getByText('recipient').nextSibling.textContent).toBe('ops@example.com');
  expect(shown.getByText('body').nextSibling.textContent).toBe('Hello, password: [REDACTED_PASSWORD]');
  expect(shown.getByText(items[1].value)).toBeTruthy(); // text, never markup
  expect(document.querySelector('img[src="x"]')).toBeNull();
  expect(screen.getByText(/Secrets or personal numbers are hidden/)).toBeTruthy();
});

test('without sign-in the queue says why the arguments are missing', async () => {
  const user = userEvent.setup();
  mockGateway();
  render(<App />);
  await openTab(user, 'Approvals');
  expect(await screen.findByText(/Sign in as an administrator to see the arguments/)).toBeTruthy();
  expect(screen.queryByLabelText('Arguments')).toBeNull();
});

// --- Event history ---

test('events are listed, filtered and paged', async () => {
  const user = userEvent.setup();
  const calls = mockGateway({ 'GET /api/v1/dashboard/events': { ...fixtures.events, total: 60 } });
  render(<App />);
  await openTab(user, 'Audit Events');
  expect(await screen.findByText('PROMPT_EVALUATED', { selector: 'tr:last-child td' })).toBeTruthy();
  const last = () => calls.filter((c) => c.path.endsWith('/events')).at(-1).query;
  await user.click(screen.getByRole('button', { name: 'Older' }));
  await waitFor(() => expect(last()).toMatchObject({ offset: '25' }));
  await user.click(screen.getByRole('button', { name: 'TOOL EXECUTION' }));
  await waitFor(() => expect(last()).toMatchObject({ category: 'TOOL_EXECUTION', offset: '0' }));
  await user.selectOptions(screen.getByLabelText('Decision'), 'DENY');
  await waitFor(() => expect(last()).toMatchObject({ category: 'TOOL_EXECUTION', decision: 'DENY' }));
});

test('events are filtered by risk level and exported with the same filters', async () => {
  const user = userEvent.setup();
  const calls = mockGateway();
  const files = [];
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (blob) => files.push(blob) && 'blob:x', revokeObjectURL: () => {} }));
  const saved = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  render(<App />);
  await openTab(user, 'Audit Events');
  await screen.findByText('PROMPT_EVALUATED', { selector: 'tr:last-child td' });
  await user.selectOptions(screen.getByLabelText('Risk'), 'critical');
  await waitFor(() => expect(calls.filter((c) => c.path.endsWith('/events')).at(-1).query).toMatchObject({ risk_level: 'critical' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Export CSV' }).disabled).toBe(false));
  await user.click(screen.getByRole('button', { name: 'Export CSV' }));
  await waitFor(() => expect(saved).toHaveBeenCalledOnce());
  expect(calls.at(-1)).toMatchObject({ path: '/api/v1/dashboard/events/export', query: { risk_level: 'critical' } });
  expect(files[0].size).toBe(new Blob([fixtures.eventsCsv]).size);
});

test('a refused export shows an error and saves nothing', async () => {
  const user = userEvent.setup();
  mockGateway({ 'GET /api/v1/dashboard/events/export': () => json({ detail: 'ADMIN role required' }, 403) });
  const saved = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  render(<App />);
  await openTab(user, 'Audit Events');
  await screen.findByText('PROMPT_EVALUATED', { selector: 'tr:last-child td' });
  await user.click(screen.getByRole('button', { name: 'Export CSV' }));
  expect(await screen.findByText(/ADMIN role required/)).toBeTruthy();
  expect(saved).not.toHaveBeenCalled();
});

// --- Policies ---

test('policies show what the gateway uses and offer no way to change it', async () => {
  const user = userEvent.setup();
  const policies = structuredClone(fixtures.policies);
  policies.risk.points.secret = 27;
  policies.risk.document.reject_score = 66;
  mockGateway({ 'GET /api/v1/security/policies': policies });
  render(<App />);
  await openTab(user, 'Policies');
  const cells = async (table, row) =>
    within(within(await screen.findByRole('table', { name: table })).getByRole('row', { name: new RegExp(row) }))
      .getAllByRole('cell').map((c) => c.textContent);
  expect(await cells('Risk points', 'Secret, each')).toEqual(['27']);
  expect(await cells('Thresholds', 'Document rejected')).toEqual(['66']);
  expect(await cells('Tools', 'send_email')).toEqual(['HIGH', 'ADMIN, DEVELOPER', 'Needed']);
  expect((await cells('Tools', 'execute_command'))[2]).toBe('Switched off');
  expect(await cells('Model replies', '^Secrets')).toEqual(['BLOCK']);
  const main = within(screen.getByRole('main'));
  expect(main.queryAllByRole('textbox')).toHaveLength(0);
  expect(main.queryAllByRole('button')).toHaveLength(0);
});

test('policies ask for sign-in when the gateway requires it', async () => {
  const user = userEvent.setup();
  mockGateway({ 'GET /api/v1/security/policies': () => json({ detail: 'A valid API key is required' }, 401) });
  render(<App />);
  await openTab(user, 'Policies');
  expect(await screen.findByText(/API key/i, { selector: 'main *' })).toBeTruthy();
  expect(screen.queryByRole('table', { name: 'Risk points' })).toBeNull();
});

test('an event shows its time taken and request ID', async () => {
  const user = userEvent.setup();
  const [event] = fixtures.events.items;
  mockGateway({ 'GET /api/v1/dashboard/events': { items: [{ ...event, latency_ms: 12.3 }], total: 1 } });
  render(<App />);
  await openTab(user, 'Audit Events');
  await user.click(await screen.findByText('12.3 ms'));
  expect(screen.getByText(event.request_id)).toBeTruthy();
});

test('overview shows response time and refused requests, or dashes on an older gateway', async () => {
  const { rejected_requests, median_latency_ms, ...older } = fixtures.overview;
  mockGateway({ 'GET /api/v1/dashboard/overview': { ...older, rejected_requests: 7, median_latency_ms: 4.5 } });
  const { unmount } = render(<App />);
  expect(await screen.findByText('4.5 ms')).toBeTruthy();
  expect(screen.getByText(/^Refused:/).textContent).toBe('Refused: 7');
  unmount();
  mockGateway({ 'GET /api/v1/dashboard/overview': older });
  render(<App />);
  await screen.findByText('ONLINE');
  expect(screen.getByText(/^Refused:/).textContent).toBe('Refused: –');
});

test('a rate-limited request says when to try again', async () => {
  const user = userEvent.setup();
  const detail = 'Too many requests. Try again in 30 seconds';
  mockGateway({ 'POST /api/v1/analyze': () => json({ detail }, 429) });
  render(<App />);
  await openTab(user, 'Playground');
  await user.click(screen.getByRole('button', { name: 'Analyze Runtime Threat' }));
  expect((await screen.findByRole('alert')).textContent).toBe(detail);
});

test('the dashboard says whether events survive a restart', async () => {
  const user = userEvent.setup();
  mockGateway();
  const { unmount } = render(<App />);
  await openTab(user, 'Audit Events');
  expect(await screen.findByText(/held in memory/)).toBeTruthy();
  unmount();
  mockGateway({
    'GET /api/v1/dashboard/events': { ...fixtures.events, storage: 'postgresql', session_only: false },
    'GET /api/v1/dashboard/overview': { ...fixtures.overview, storage: 'postgresql', session_only: false },
  });
  render(<App />);
  expect(await screen.findByText('stored in total')).toBeTruthy();
  await openTab(user, 'Audit Events');
  expect(await screen.findByText(/stored in the database/)).toBeTruthy();
});

test('an unreachable database is explained', async () => {
  mockGateway({ 'GET /health': { ...fixtures.health, status: 'degraded', storage_status: 'unavailable' } });
  render(<App />);
  expect(await screen.findByText(/cannot reach its database/)).toBeTruthy();
});

// --- Sign-in ---

test('protected view offers sign-in and loads once signed in', async () => {
  const user = userEvent.setup();
  const calls = mockGateway({
    'GET /health': { ...fixtures.health, auth_mode: 'required' },
    'GET /api/v1/auth/whoami': ADMIN,
    'GET /api/v1/dashboard/events': (call) =>
      call.headers.Authorization === 'Bearer psk_admin' ? json(fixtures.events) : unauthorized(),
  });
  render(<App />);
  await openTab(user, 'Audit Events');
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('A valid API key is required');
  await user.click(within(alert).getByRole('button', { name: 'Sign in' }));
  await user.type(screen.getByLabelText('API key'), 'psk_admin');
  await user.click(screen.getByRole('button', { name: 'Save' }));

  expect(await screen.findByText('admin-ari (ADMIN)')).toBeTruthy();
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  expect(calls.some((c) => c.path.endsWith('/events') && c.headers.Authorization)).toBe(true);
});

test('rejected key is not kept', async () => {
  const user = userEvent.setup();
  mockGateway({ 'GET /api/v1/auth/whoami': unauthorized });
  render(<App />);
  await signIn(user, 'psk_wrong');
  expect((await screen.findByRole('alert')).textContent).toContain('A valid API key is required');
  expect(sessionStorage.length).toBe(0);
});

test('signed-in identity replaces the claimed one and sign-out clears the key', async () => {
  const user = userEvent.setup();
  const calls = mockGateway({ 'GET /api/v1/auth/whoami': ADMIN });
  render(<App />);
  await signIn(user);
  await screen.findByText('admin-ari (ADMIN)');
  await openTab(user, 'Playground');
  expect(screen.getByLabelText('Requester').value).toBe('admin-ari');
  await user.click(screen.getByRole('button', { name: 'Analyze Runtime Threat' }));
  await screen.findByText('DECISION: ALLOW');
  expect(calls.find((c) => c.path.endsWith('/analyze')).body.requester_id).toBe('admin-ari');

  await user.click(screen.getByRole('button', { name: 'Connection and sign-in' }));
  await user.click(screen.getByRole('button', { name: 'Sign out' }));
  expect(sessionStorage.length).toBe(0);
  expect(screen.queryByText('admin-ari (ADMIN)')).toBeNull();
});

test('testing a URL neither saves it nor sends the key there', async () => {
  const user = userEvent.setup();
  const calls = mockGateway({ 'GET /api/v1/auth/whoami': ADMIN });
  render(<App />);
  await signIn(user);
  await screen.findByText('admin-ari (ADMIN)');
  await user.click(screen.getByRole('button', { name: 'Connection and sign-in' }));
  await user.clear(screen.getByLabelText('Gateway URL'));
  await user.type(screen.getByLabelText('Gateway URL'), 'https://other.example');
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  await screen.findByText(/^Connected\./);
  const sent = calls.filter((c) => c.origin === 'https://other.example');
  expect(sent).toHaveLength(1);
  expect(sent[0].headers.Authorization).toBeUndefined();
  expect(localStorage.length).toBe(0);
});

// --- Benchmarks ---

test('benchmark table shows exactly what the API returned', async () => {
  const user = userEvent.setup();
  const altered = structuredClone(fixtures.benchmarks);
  altered.experiment_2_grouped_ood.configurations.Config_A_Rules.classification_metrics.accuracy = 0.1235;
  mockGateway({ 'GET /api/v1/benchmarks': altered });
  render(<App />);
  await openTab(user, 'Benchmarks');
  await user.click(await screen.findByRole('button', { name: 'Unseen attack templates' }));
  const table = screen.getByRole('table', { name: 'Detection by configuration' });
  const row = (name) => within(within(table).getByRole('rowheader', { name }).closest('tr'));
  expect(row('A: Rules only').getByText('0.1235')).toBeTruthy();
  const d = altered.experiment_2_grouped_ood.configurations.Config_D_Gateway;
  expect(row('D: Full gateway').getByText(d.classification_metrics.recall.toFixed(4))).toBeTruthy();

  const categories = screen.getByRole('table', { name: 'Attacks stopped by category' });
  const direct = d.per_category_metrics.direct_injection;
  const held = altered.experiment_2_grouped_ood.gateway_decisions.direct_injection.REVIEW;
  expect(
    within(categories).getByText(`${direct.true_positives} of ${direct.sample_count} (${held} held for review)`)
  ).toBeTruthy();

  const everyday = altered.everyday_benign_evaluation.USER_UNTRUSTED;
  expect(
    screen.getByText(`Everyday messages wrongly stopped: ${everyday.stopped} of ${everyday.sample_count}`)
  ).toBeTruthy();

  await user.click(screen.getByRole('button', { name: 'Same templates as training' }));
  expect(screen.getByText(/^81 synthetic samples/)).toBeTruthy();
});

test('gateway evaluation opens first and shows exactly what the API returned', async () => {
  const user = userEvent.setup();
  const altered = structuredClone(fixtures.benchmarks);
  const { injection, tools, comparison, public_data: pub, unseen_data: fresh, first_draw: first, third_set: third } =
    altered.gateway_evaluation;
  third.outcomes.variants.full.attacks.all.count = 26;
  const known = pub.outcomes.deepset.all.attacks_stopped;
  known.count = 14;
  fresh.outcomes.email_attacks_that_worked.stopped.count = 17;
  comparison.real_alarms.after.count = 25;
  injection.variants.full.all.attacks_stopped.count = 13;
  tools.unauthorized_denied.count = 29;
  mockGateway({ 'GET /api/v1/benchmarks': altered });
  render(<App />);
  await openTab(user, 'Benchmarks');
  const total = injection.variants.full.all.attacks_stopped.total;
  expect(await screen.findByText(/recognised 17 of 1000 email attacks .* only 26 of 58 attacks in other/)).toBeTruthy();
  const row = (table, name) =>
    within(within(screen.getByRole('table', { name: table })).getByRole('rowheader', { name }).closest('tr'));
  const stoppedBy = [...third.previous_gateways, third.outcomes].map(({ variants }) => variants.full.attacks.all);
  expect(row('Other documents', 'Attacks stopped').getAllByRole('cell').slice(0, 4).map((c) => c.textContent)).toEqual(
    stoppedBy.map((r) => `${r.count} of ${r.total}`)
  );
  const emails = 'email_attacks_that_worked';
  for (const [table, name, earlier, now] of [
    ['Public emails and prompts', /had fooled/, fresh.previous_gateway[emails].stopped, fresh.outcomes[emails].stopped],
    [
      'Public emails and prompts',
      /unlike any/,
      fresh.previous_gateway[emails].stopped_without_similar,
      fresh.outcomes[emails].stopped_without_similar,
    ],
    ['Public emails and prompts', /German/, fresh.previous_gateway.harmless_german.stopped, fresh.outcomes.harmless_german.stopped],
    ['Public data', /public game/, first.previous_gateway.gandalf, first.outcomes.gandalf.stopped],
    ['Public data', /Harmless emails/, first.previous_gateway.harmless_emails, first.outcomes.harmless_emails.stopped],
    ['Before and after', /documents, first set/, comparison.first_documents.before, comparison.first_documents.after],
  ]) {
    const cells = row(table, name).getAllByRole('cell').map((c) => c.textContent);
    expect(cells.slice(0, 2)).toEqual([`${earlier.count} of ${earlier.total}`, `${now.count} of ${now.total}`]);
  }
  expect(row('Public data', /Attacks stopped \(deepset/).getByText(`14 of ${known.total}`)).toBeTruthy();
  const suspicious = pub.outcomes.notinject.all.false_alarms;
  expect(row('Public data', /NotInject/).getAllByRole('cell')[1].textContent).toBe(`${suspicious.count} of ${suspicious.total}`);
  const { before, after } = comparison.real_alarms;
  const real = row('Before and after', /README/);
  expect(real.getByText(`${before.count} of ${before.total}`)).toBeTruthy();
  expect(real.getByText(`25 of ${after.total}`)).toBeTruthy();
  expect(row('Injection by configuration', /the gateway/).getByText(`13 of ${total}`)).toBeTruthy();
  expect(
    row('Enforcement outcomes', 'Unauthorized tool requests denied').getByText(`29 of ${tools.unauthorized_denied.total}`)
  ).toBeTruthy();
  const { count, total: documents } = injection.stopped_by_group.rag_attack;
  expect(row('Stopped by kind of text', /full documents/).getByText(`${count} of ${documents}`)).toBeTruthy();
});

test('says whether the running classifier is the measured one', async () => {
  const user = userEvent.setup();
  mockGateway();
  const { unmount } = render(<App />);
  await openTab(user, 'Benchmarks');
  expect(await screen.findByText(/uses the classifier measured/)).toBeTruthy();
  unmount();
  mockGateway({ 'GET /health': { ...fixtures.health, classifier_training_id: undefined } });
  render(<App />);
  await openTab(user, 'Benchmarks');
  expect(await screen.findByText(/uses a different classifier/)).toBeTruthy();
});

test('no benchmark numbers appear when results cannot be loaded', async () => {
  const user = userEvent.setup();
  mockGateway({ 'GET /api/v1/benchmarks': fail });
  render(<App />);
  await openTab(user, 'Benchmarks');
  await screen.findByRole('alert');
  expect(within(document.querySelector('main')).queryByRole('table')).toBeNull();
  expect(document.querySelector('main').textContent).not.toMatch(/0\.\d{3,}/);
});
