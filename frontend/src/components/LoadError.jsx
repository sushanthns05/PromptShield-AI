import React from 'react';
import { AlertCircle, KeyRound } from 'lucide-react';

/** Explains a failed request. For 401/403 it offers sign-in, since retrying cannot help. */
export default function LoadError({ error, onOpenSettings }) {
  if (!error) return null;
  const needsKey = error.status === 401 || error.status === 403;
  return (
    <div
      role="alert"
      className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center gap-3"
    >
      {needsKey ? <KeyRound className="w-4 h-4 shrink-0" /> : <AlertCircle className="w-4 h-4 shrink-0" />}
      <span>{error.message}</span>
      {needsKey && onOpenSettings && (
        <button
          onClick={onOpenSettings}
          className="ml-auto px-3 py-1.5 rounded-lg font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
        >
          {error.status === 401 ? 'Sign in' : 'Use another key'}
        </button>
      )}
    </div>
  );
}
