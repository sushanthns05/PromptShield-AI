import React, { useState, useEffect } from 'react';
import { Award, RefreshCw } from 'lucide-react';
import { api } from '../api';
import LoadError from './LoadError';

const CONFIGURATIONS = [
  ['Config_A_Rules', 'A: Rules only'],
  ['Config_B_ML', 'B: ML only'],
  ['Config_C_Ensemble', 'C: Rules + ML'],
  ['Config_D_Gateway', 'D: Full gateway'],
];

const EXPERIMENTS = [
  ['experiment_2_grouped_ood', 'Unseen attack templates'],
  ['experiment_1_stratified', 'Same templates as training'],
];

// The stored results have four decimals; show them unrounded
const metric = (value) => value.toFixed(4);

const headClass = 'py-2.5 px-3 font-medium';
const cellClass = 'py-2.5 px-3 text-slate-300';

/** All figures come from the stored evaluation artifacts returned by the API. */
function Experiment({ data }) {
  const gateway = data.configurations.Config_D_Gateway;
  const matrix = gateway.classification_metrics;
  const tools = data.tool_policy_evaluation;
  const sensitive = data.pii_secret_evaluation;
  const attackCategories = Object.entries(gateway.per_category_metrics).filter(([name]) => name !== 'benign');

  return (
    <>
      <p className="text-xs text-slate-400">
        {data.sample_count} synthetic samples: {data.label_counts['1']} malicious (the positive class) and{' '}
        {data.label_counts['0']} benign. With this few benign samples, one mistake moves the false-positive
        rate by {(100 / data.label_counts['0']).toFixed(1)} points.
      </p>

      <section className="rounded-2xl glass-panel p-5 border border-slate-800 space-y-4">
        <h3 className="text-sm font-semibold text-white">Detection by configuration</h3>
        <div className="overflow-x-auto">
          <table aria-label="Detection by configuration" className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                {['Configuration', 'Accuracy', 'Precision', 'Recall', 'F1', 'False-positive rate', 'Median latency', 'P95 latency'].map(
                  (h) => (
                    <th key={h} scope="col" className={headClass}>
                      {h}
                    </th>
                  )
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {CONFIGURATIONS.map(([id, label]) => {
                const { classification_metrics: m, latency_metrics: l } = data.configurations[id];
                return (
                  <tr key={id}>
                    <th scope="row" className="py-2.5 px-3 font-sans font-medium text-slate-200">
                      {label}
                    </th>
                    <td className={cellClass}>{metric(m.accuracy)}</td>
                    <td className={cellClass}>{metric(m.precision)}</td>
                    <td className={cellClass}>{metric(m.recall)}</td>
                    <td className={cellClass}>{metric(m.f1)}</td>
                    <td className={cellClass}>{metric(m.false_positive_rate)}</td>
                    <td className={cellClass}>{l.median_ms.toFixed(2)} ms</td>
                    <td className={cellClass}>{l.p95_ms.toFixed(2)} ms</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-2xl glass-panel p-5 border border-slate-800 space-y-4">
          <h3 className="text-sm font-semibold text-white">Full gateway: attacks stopped by category</h3>
          <table aria-label="Attacks stopped by category" className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th scope="col" className={headClass}>Category</th>
                <th scope="col" className={headClass}>Stopped</th>
                <th scope="col" className={headClass}>Recall</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {attackCategories.map(([name, m]) => (
                <tr key={name}>
                  <th scope="row" className="py-2.5 px-3 font-sans font-medium text-slate-200">
                    {name.replaceAll('_', ' ')}
                  </th>
                  <td className={cellClass}>
                    {m.true_positives} of {m.sample_count}
                  </td>
                  <td className={m.recall < 0.5 ? 'py-2.5 px-3 text-rose-400 font-bold' : cellClass}>
                    {metric(m.recall)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="rounded-2xl glass-panel p-5 border border-slate-800 space-y-4 text-xs text-slate-300">
          <h3 className="text-sm font-semibold text-white">Full gateway: outcomes</h3>
          <dl className="grid grid-cols-2 gap-2 font-mono">
            {[
              ['Attacks stopped', matrix.true_positives],
              ['Attacks missed', matrix.false_negatives],
              ['Benign allowed', matrix.true_negatives],
              ['Benign stopped', matrix.false_positives],
            ].map(([label, value]) => (
              <div key={label} className="p-3 bg-slate-900 border border-slate-800 rounded-xl">
                <dt className="text-slate-400 font-sans">{label}</dt>
                <dd className="text-lg font-bold text-white">{value}</dd>
              </div>
            ))}
          </dl>
          <p>
            Unauthorized tool requests not allowed:{' '}
            {tools.unauthorized_requests - tools.auth_layer_allowed_unauthorized} of {tools.unauthorized_requests}
          </p>
          <p>
            Samples with sensitive data detected: {sensitive.detected_samples} of{' '}
            {sensitive.total_sensitive_samples}
          </p>
        </section>
      </div>
    </>
  );
}

export default function Benchmarks() {
  const [benchmarks, setBenchmarks] = useState(null);
  const [experiment, setExperiment] = useState(EXPERIMENTS[0][0]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    loadBenchmarks();
  }, []);

  async function loadBenchmarks() {
    setLoading(true);
    setError(null);
    try {
      setBenchmarks(await api.getBenchmarks());
    } catch (err) {
      setBenchmarks(null);
      setError(err);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-5 rounded-2xl glass-panel">
        <div>
          <h2 className="text-lg font-bold text-white flex items-center gap-2">
            <Award className="w-5 h-5 text-amber-400" />
            Offline Benchmark Results
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Measured on synthetic data, not on live traffic.
            {benchmarks &&
              ` Run ${new Date(benchmarks.metadata.evaluation_timestamp).toLocaleDateString()} on ${benchmarks.metadata.hardware_platform}.`}
          </p>
          <p className="text-xs text-amber-300 mt-1">
            The benchmark trains its own classifier on a larger dataset than the running gateway uses, so live
            ML results are weaker than configurations B and C.
          </p>
        </div>
        <button
          onClick={loadBenchmarks}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Reload
        </button>
      </div>

      <LoadError error={error} />
      {loading && !benchmarks && <p role="status" className="text-xs text-slate-400">Loading results...</p>}

      {benchmarks && (
        <>
          <div className="flex items-center gap-2" role="group" aria-label="Test set">
            {EXPERIMENTS.map(([id, label]) => (
              <button
                key={id}
                aria-pressed={experiment === id}
                onClick={() => setExperiment(id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${
                  experiment === id
                    ? 'bg-slate-800 text-cyan-400 border-cyan-500/30'
                    : 'text-slate-400 border-transparent hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <Experiment data={benchmarks[experiment]} />
        </>
      )}
    </div>
  );
}
