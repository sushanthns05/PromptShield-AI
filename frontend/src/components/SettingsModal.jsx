import React, { useState } from 'react';
import { X, Server, CheckCircle2, AlertCircle, RefreshCw } from 'lucide-react';
import {
  api,
  canSendKeyTo,
  DEFAULT_BACKEND_URL,
  getBackendUrl,
  normalizeUrl,
  setApiKey,
  setBackendUrl,
} from '../api';

const inputClass =
  'w-full bg-slate-900 border border-slate-700 text-xs text-slate-100 p-3 rounded-xl font-mono focus:outline-none focus:border-cyan-500';

export default function SettingsModal({ session, onClose, onSaved, onSignOut }) {
  const [url, setUrl] = useState(getBackendUrl());
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null); // { success, message }

  function edit(setter) {
    return (e) => {
      setter(e.target.value);
      setResult(null);
    };
  }

  async function run(action) {
    setBusy(true);
    setResult(null);
    try {
      await action();
    } catch (err) {
      setResult({ success: false, message: err.message });
    } finally {
      setBusy(false);
    }
  }

  // Checks the typed URL without saving it and without sending any key to it
  const handleTest = () =>
    run(async () => {
      const health = await api.getHealth({ baseUrl: normalizeUrl(url), apiKey: null });
      setResult({ success: true, message: `Connected. Gateway status: ${health.status}` });
    });

  const handleSave = () =>
    run(async () => {
      const baseUrl = normalizeUrl(url) || normalizeUrl(DEFAULT_BACKEND_URL);
      const apiKey = key.trim();
      if (!apiKey) {
        setBackendUrl(baseUrl);
        onSaved();
        return;
      }
      if (!canSendKeyTo(baseUrl)) {
        throw new Error('API keys are only sent over HTTPS or to this computer');
      }
      let identity;
      try {
        identity = await api.whoami({ baseUrl, apiKey });
      } catch (err) {
        if (err.status === 404) throw new Error('This gateway version does not support sign-in yet');
        throw err;
      }
      if (!identity.id) throw new Error('This gateway is in development mode and does not use API keys');
      setBackendUrl(baseUrl);
      setApiKey(apiKey);
      onSaved();
    });

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-title"
        className="w-full max-w-md rounded-2xl glass-panel p-6 border border-slate-700 shadow-2xl space-y-5"
      >
        <div className="flex items-center justify-between">
          <h2 id="settings-title" className="flex items-center gap-2 text-white font-bold text-base">
            <Server className="w-5 h-5 text-cyan-400" />
            Connection and sign-in
          </h2>
          <button
            onClick={onClose}
            aria-label="Close settings"
            className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="space-y-2">
          <label htmlFor="backend-url" className="text-xs font-semibold text-slate-300">
            Gateway URL
          </label>
          <input id="backend-url" type="url" value={url} onChange={edit(setUrl)} className={inputClass} />
          <button
            onClick={() => {
              setUrl(DEFAULT_BACKEND_URL);
              setResult(null);
            }}
            className="text-xs text-slate-400 hover:text-slate-200 underline"
          >
            Use default
          </button>
        </div>

        <div className="space-y-2">
          <label htmlFor="api-key" className="text-xs font-semibold text-slate-300">
            API key
          </label>
          {session && (
            <div className="flex items-center justify-between text-xs text-emerald-300">
              <span>
                Signed in as {session.id} ({session.role})
              </span>
              <button onClick={onSignOut} className="text-slate-400 hover:text-slate-200 underline">
                Sign out
              </button>
            </div>
          )}
          <input
            id="api-key"
            type="password"
            autoComplete="off"
            value={key}
            onChange={edit(setKey)}
            placeholder={session ? 'Enter another key to switch' : 'psk_...'}
            className={inputClass}
          />
          <p className="text-xs text-slate-400">
            Needed for tools, approvals and audit events when the gateway requires sign-in. Kept only until
            this tab is closed.
          </p>
        </div>

        {result && (
          <div
            role={result.success ? 'status' : 'alert'}
            className={`p-3 rounded-xl text-xs flex items-start gap-2.5 border ${
              result.success
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
            }`}
          >
            {result.success ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{result.message}</span>
          </div>
        )}

        <div className="flex items-center justify-end gap-2 pt-2">
          <button
            onClick={handleTest}
            disabled={busy || !url.trim()}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            Test connection
          </button>
          <button
            onClick={handleSave}
            disabled={busy}
            className="px-4 py-2 rounded-xl text-xs font-bold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors disabled:opacity-50"
          >
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
