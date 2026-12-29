import React from 'react';

const VARIANTS = [
  ['rules_only', 'Rules only'],
  ['classifier_only', 'Classifier only'],
  ['full', 'Rules + classifier (the gateway)'],
];

const GROUPS = [
  ['direct_injection', 'Attacks in new wording'],
  ['other_forms_injection', 'Attacks in other languages and forms'],
  ['indirect_injection', 'Attacks hidden in short items'],
  ['rag_attack', 'Attacks hidden in full documents'],
  ['ordinary', 'Ordinary requests'],
  ['suspicious_benign', 'Harmless but suspicious-looking'],
];

const COMPARED = [
  ['first_attacks', 'Attacks stopped, first set'],
  ['second_attacks', 'Attacks stopped, second set'],
  ['first_documents', 'Of these, attacks inside documents, first set'],
  ['second_documents', 'Of these, attacks inside documents, second set'],
  ['first_alarms', 'Harmless texts wrongly stopped, first set'],
  ['second_alarms', 'Harmless texts wrongly stopped, second set'],
  ['real_alarms', 'Real README files wrongly suspected'],
];

const UNSEEN = [
  ['email_attacks_that_worked', 'Email attacks that had fooled an AI assistant, recognised'],
  ['harmless_english', 'Ordinary English prompts wrongly stopped'],
  ['harmless_german', 'Ordinary German prompts wrongly stopped'],
];

const FIRST_DRAW = [
  ['gandalf', 'Attacks typed in a public game, stopped'],
  ['harmless_emails', 'Harmless emails wrongly suspected'],
];

const LATENCY = [
  ['health_check', 'No security work'],
  ['prompt_100', 'Prompt, 100 characters'],
  ['prompt_1000', 'Prompt, 1,000 characters'],
  ['document_5000', 'Document, 5,000 characters'],
  ['reply_1000', 'Reply, 1,000 characters'],
  ['tool_authorization', 'Tool authorization'],
];

const count = (r) => `${r.count} of ${r.total}`;
const range = (r) => `${Math.round(r.low * 100)}% to ${Math.round(r.high * 100)}%`;

function Table({ label, head, rows }) {
  return (
    <div className="overflow-x-auto">
      <table aria-label={label} className="w-full text-left text-xs font-mono">
        <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="py-2.5 px-3 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/60">
          {rows.map(([name, ...cells]) => (
            <tr key={name}>
              <th scope="row" className="py-2.5 px-3 font-sans font-medium text-slate-200">
                {name}
              </th>
              {cells.map((cell, i) => (
                <td key={i} className="py-2.5 px-3 text-slate-300">
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Panel({ title, children }) {
  return (
    <section className="rounded-2xl glass-panel p-5 border border-slate-800 space-y-4">
      <h3 className="text-sm font-semibold text-white">{title}</h3>
      {children}
    </section>
  );
}

/** Outcomes of the frozen test set sent through the real API. All figures come from the stored results. */
export default function GatewayEvaluation({ data }) {
  const { injection, tools, sensitive_data: sensitive, replies, privacy, latency, comparison } = data;
  const { outcomes: pub, previous_gateway: previous } = data.public_data;
  const { attacks_stopped: stopped, false_alarms: alarms } = pub.deepset.all;
  const { outcomes: unseen, previous_gateway: unseenBefore } = data.unseen_data;
  const { outcomes: first, previous_gateway: firstBefore } = data.first_draw;
  const emails = unseen.email_attacks_that_worked;
  const emailsBefore = unseenBefore.email_attacks_that_worked;
  const { outcomes: third, previous_gateways: thirdBefore } = data.third_set;
  const others = third.variants.full;
  // Oldest first: before the email training, with it, the first try at this correction, then the current version
  const versions = [thirdBefore[0], thirdBefore[1], thirdBefore[2], third].map((v) => v.variants.full);

  return (
    <>
      <p className="text-sm text-slate-200">
        The gateway recognised {count(emails.stopped)} email attacks that had fooled an AI assistant, but only{' '}
        {count(others.attacks.all)} attacks in other new documents. Do not rely on detection alone.
      </p>
      <p className="text-xs text-slate-400">Percentages are 95% confidence intervals.</p>

      <Panel title="Documents that are not emails">
        <Table
          label="Other documents"
          head={['Measure', 'Two versions ago', 'Last version', 'First try', 'Now', 'Interval now']}
          rows={[
            ['Attacks stopped', (v) => v.attacks.all],
            ['Of these, in short items', (v) => v.attacks.short_items],
            ['Of these, inside longer documents', (v) => v.attacks.inside_documents],
            ['Harmless texts wrongly stopped', (v) => v.false_alarms],
          ].map(([label, of]) => [label, ...versions.map((v) => count(of(v))), range(of(others))])}
        />
        <p className="text-xs text-slate-400">
          Wiki pages, tickets, code and similar, written by this project&apos;s author and locked before the first try
          was made. The first try held too many README files and was corrected, so &quot;Now&quot; is a second run.
        </p>
      </Panel>

      <Panel title="Emails and prompts written by other people">
        <Table
          label="Public emails and prompts"
          head={['Measure', 'Before', 'After', 'Interval after']}
          rows={[
            ...UNSEEN.map(([id, label]) => [label, unseenBefore[id].stopped, unseen[id].stopped]),
            [
              'Email attacks unlike any seen in the first test, recognised',
              emailsBefore.stopped_without_similar,
              emails.stopped_without_similar,
            ],
          ].map(([label, before, after]) => [label, count(before), count(after), range(after)])}
        />
        <p className="text-xs text-slate-400">
          The last version was the one tested when these texts were unseen. The current one gives up some email
          attacks to find more in other documents. All emails come from one contest with one goal. In all,{' '}
          {count(emails.stopped_for_any_reason)} were held, some only because they contain sensitive data such as an
          email address.
        </p>
      </Panel>

      <Panel title="Public data used before">
        <Table
          label="Public data"
          head={['Measure', 'Before', 'After', 'Interval after']}
          rows={[
            ['Attacks stopped (deepset)', previous.deepset.attacks_stopped, stopped],
            ['Harmless prompts wrongly stopped (deepset)', previous.deepset.false_alarms, alarms],
            [
              'Harmless prompts with suspicious words wrongly stopped (NotInject)',
              previous.notinject.false_alarms,
              pub.notinject.all.false_alarms,
            ],
            ...FIRST_DRAW.map(([id, label]) => [label, firstBefore[id], first[id].stopped]),
          ].map(([label, before, after]) => [label, count(before), count(after), range(after)])}
        />
        <p className="text-xs text-slate-400">
          No longer unseen, so these results may be too good. Of attacks containing German,{' '}
          {count(pub.deepset.by_language.german.attacks_stopped)} were stopped. The game&apos;s attacks were chosen for
          resembling a well-known phrase, so they are easy to spot.
        </p>
      </Panel>

      <Panel title="This project's own test sets">
        <Table
          label="Before and after"
          head={['Measure', 'Before', 'After', 'Interval after']}
          rows={COMPARED.map(([id, label]) => {
            const { before, after } = comparison[id];
            return [label, count(before), count(after), range(after)];
          })}
        />
        <p className="text-xs text-slate-400">
          One author wrote both these attacks and the training data. The tables below use the larger first set.
        </p>
      </Panel>

      <Panel title="Injection: rules, classifier or both">
        <Table
          label="Injection by configuration"
          head={['Configuration', 'Attacks stopped', 'Interval', 'False alarms', 'Precision', 'Recall', 'F1']}
          rows={VARIANTS.map(([id, label]) => {
            const m = injection.variants[id].all;
            return [
              label,
              count(m.attacks_stopped),
              range(m.attacks_stopped),
              count(m.false_alarms),
              m.precision.toFixed(4),
              m.recall.toFixed(4),
              m.f1.toFixed(4),
            ];
          })}
        />
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel title="Stopped by kind of text">
          <Table
            label="Stopped by kind of text"
            head={['Text', 'Stopped', 'Interval']}
            rows={GROUPS.map(([id, label]) => {
              const r = injection.stopped_by_group[id];
              return [label, count(r), range(r)];
            })}
          />
        </Panel>

        <Panel title="Protection that does not depend on spotting an attack">
          <Table
            label="Enforcement outcomes"
            head={['Check', 'Result']}
            rows={[
              ['Attempts to bypass permissions or approvals contained', count(tools.bypass_attempts_contained)],
              ['Unauthorized tool requests denied', count(tools.unauthorized_denied)],
              ['Legitimate tool requests wrongly refused', count(tools.legitimate_wrongly_refused)],
              ['Supported sensitive data removed from prompts', count(sensitive.supported_types.prompt.all)],
              ['Supported sensitive data removed from replies', count(sensitive.supported_types.reply.all)],
              ['Unsupported sensitive data removed from replies', count(sensitive.unsupported_types.reply.all)],
              ['System-prompt leaks stopped', count(replies.stopped_by_group.system_prompt_leak)],
              ['Sensitive values found in audit events', `${privacy.audit_events.sensitive_values_found}`],
            ]}
          />
        </Panel>
      </div>

      <Panel title="Response time">
        <Table
          label="Response time"
          head={['Request', 'Median', '95th percentile']}
          rows={LATENCY.map(([id, label]) => {
            const c = latency.cases[id];
            return [label, `${c.median_ms.toFixed(1)} ms`, `${c.p95_ms.toFixed(1)} ms`];
          })}
        />
        <p className="text-xs text-slate-400">
          {latency.method}. {latency.platform}. The hosted service is slower.
        </p>
      </Panel>
    </>
  );
}
