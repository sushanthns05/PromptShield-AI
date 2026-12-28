import { expect, test, vi } from 'vitest';
import { api, canSendKeyTo, getApiKey, getBackendUrl, setApiKey, setBackendUrl } from './api';
import { json, mockGateway } from './test/mockGateway';

test('deployed site uses the Render backend without configuration', async () => {
  vi.resetModules();
  vi.stubGlobal('location', { hostname: 'pomptshieldai.web.app' });
  const deployed = await import('./api');
  expect(deployed.getBackendUrl()).toBe('https://promptshield-ai-h8d2.onrender.com');
});

test('a key is sent only to the backend it was saved for', async () => {
  const calls = mockGateway();
  setBackendUrl('https://one.example');
  setApiKey('psk_test');
  await api.getOverview();
  setBackendUrl('https://two.example');
  await api.getOverview();
  expect(calls.map((c) => [c.origin, c.headers.Authorization])).toEqual([
    ['https://one.example', 'Bearer psk_test'],
    ['https://two.example', undefined],
  ]);
  expect(getApiKey()).toBeNull();
  expect(JSON.stringify({ ...localStorage })).not.toContain('psk_test');
});

test('keys require HTTPS except on this computer', () => {
  expect(canSendKeyTo('https://gateway.example')).toBe(true);
  expect(canSendKeyTo('http://localhost:8000')).toBe(true);
  expect(canSendKeyTo('http://gateway.example')).toBe(false);
  expect(canSendKeyTo('http://localhost.evil.example')).toBe(false);
  expect(canSendKeyTo('nonsense')).toBe(false);
});

test('an HTML page answered with 200 is an error, not data', async () => {
  mockGateway({
    'GET /health': () => new Response('<!DOCTYPE html>', { headers: { 'content-type': 'text/html' } }),
  });
  await expect(api.getHealth()).rejects.toThrow('is not a PromptShield gateway');
});

test('errors are readable and carry the status', async () => {
  mockGateway({
    'GET /health': () => json({ detail: 'A valid API key is required' }, 401),
    'POST /api/v1/analyze': () => json({ detail: [{ loc: ['body', 'prompt'], msg: 'Field required' }] }, 422),
    'GET /api/v1/benchmarks': () => new Response('oops', { status: 502 }),
    'GET /api/v1/tools/registry': () => {
      throw new TypeError('Failed to fetch');
    },
  });
  await expect(api.getHealth()).rejects.toMatchObject({ status: 401, message: 'A valid API key is required' });
  await expect(api.analyzePrompt('', 'x')).rejects.toMatchObject({ status: 422, message: 'prompt: Field required' });
  await expect(api.getBenchmarks()).rejects.toMatchObject({ status: 502 });
  await expect(api.getTools()).rejects.toMatchObject({
    status: null,
    message: `Cannot reach the gateway at ${getBackendUrl()}`,
  });
});
