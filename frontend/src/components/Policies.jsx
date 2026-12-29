import React, { useState, useEffect } from 'react';
import { ScrollText } from 'lucide-react';
import { api } from '../api';
import LoadError from './LoadError';

const POINTS = {
  high_severity_rule: 'High-severity rule',
  medium_severity_rule: 'Medium-severity rule, each',
  classifier_at_most: 'Classifier, at most',
  secret: 'Secret, each',
  personal_data: 'Personal data, each',
  sensitive_data_at_most: 'All sensitive data together, at most',
};

const FOUND = { SECRET: 'Secrets', PII: 'Personal data' };

const LIMITS = { scans: 'Checks', requests: 'All requests', failed_keys: 'Wrong API keys' };

const readable = (name) => name.replaceAll('_', ' ').toLowerCase().replace(/^./, (letter) => letter.toUpperCase());

function Table({ title, note, head, rows }) {
  return (
    <section className="p-5 rounded-2xl glass-panel space-y-3">
      <h3 className="text-sm font-bold text-white">{title}</h3>
      <div className="overflow-x-auto">
        <table aria-label={title} className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              {head.map((name) => (
                <th key={name} className="py-2 pr-4 font-medium">{name}</th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 text-slate-200">
            {rows.map(([name, ...values]) => (
              <tr key={name}>
                <th scope="row" className="py-2 pr-4 font-medium">{name}</th>
                {values.map((value, i) => (
                  <td key={head[i + 1]} className="py-2 pr-4 font-mono">{value}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {note && <p className="text-xs text-slate-400">{note}</p>}
    </section>
  );
}

export default function Policies({ onOpenSettings }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let current = true;
    Promise.all([api.getPolicies(), api.getTools()])
      .then(([policies, { tools }]) => current && setData({ ...policies, tools }))
      .catch((err) => current && setError(err));
    return () => {
      current = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-2xl glass-panel">
        <h2 className="text-lg font-bold text-white flex items-center gap-2">
          <ScrollText className="w-5 h-5 text-sky-400" />
          Active Policies
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          The rules the gateway is using now. They are set on the server and can only be read here.
        </p>
      </div>

      <LoadError error={error} onOpenSettings={onOpenSettings} />
      {!data && !error && <p className="text-xs text-slate-400">Loading policies...</p>}

      {data && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          <Table
            title="Risk points"
            head={['Finding', 'Points']}
            rows={Object.entries(data.risk.points).map(([name, value]) => [POINTS[name] || readable(name), value])}
            note="A high-severity rule always blocks, and a medium one always asks for a review, whatever the points are."
          />
          <Table
            title="Thresholds"
            head={['Outcome', 'From']}
            rows={[
              ['Prompt blocked, injection points only', data.risk.prompt.block_injection_points],
              ['Document quarantined', data.risk.document.quarantine_score],
              ['Document rejected', data.risk.document.reject_score],
              ['Tool call denied', data.risk.tool.deny_score],
              ...Object.entries(data.risk.levels).map(([name, value]) => [`Risk level "${name}"`, value]),
            ]}
          />
          <Table
            title="Tools"
            head={['Tool', 'Risk', 'Roles', 'Approval']}
            rows={data.tools.map((tool) => [
              tool.name, tool.risk_level, tool.allowed_roles.join(', '),
              !tool.is_enabled ? 'Switched off' : tool.requires_approval ? 'Needed' : 'Not needed',
            ])}
          />
          <Table
            title="Model replies"
            head={['Found in the reply', 'Action']}
            rows={Object.entries(data.output).map(([name, action]) => [FOUND[name] || readable(name), action])}
            note="Specific types take precedence over the groups at the top."
          />
          <Table
            title="Limits per minute and client"
            head={['Kind', 'Allowed']}
            rows={Object.entries(data.limits_per_minute).map(([name, value]) => [LIMITS[name] || readable(name), value])}
            note={
              data.retention_days
                ? `Audit events are deleted after ${data.retention_days} days.`
                : 'Without a database, audit events are lost when the gateway restarts.'
            }
          />
        </div>
      )}
    </div>
  );
}
