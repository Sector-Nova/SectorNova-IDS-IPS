import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import client from "../api/client";

const num = (value, digits = 4) => (value == null || Number.isNaN(Number(value)) ? "-" : Number(value).toFixed(digits));
const pct = (value, digits = 2) => (value == null || Number.isNaN(Number(value)) ? "-" : `${(Number(value) * 100).toFixed(digits)}%`);

function artifactUrl(version, filename) {
  if (!version || !filename) return "";
  return `/api/admin/models/versions/${encodeURIComponent(version)}/artifacts/${encodeURIComponent(filename)}`;
}

function MetricCard({ label, value, note, tone = "" }) {
  return (
    <div className={`stat-card ${tone}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      <div className="stat-note">{note}</div>
    </div>
  );
}

function ChartPanel({ title, eyebrow = "EVALUATION", filename, version, note }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => { setFailed(false); }, [filename, version]);
  if (!filename) {
    return (
      <section className="panel">
        <div className="eyebrow">{eyebrow}</div>
        <h2>{title}</h2>
        <p className="muted">This artifact has not been generated for the selected version yet. Run <code>python -m ml.ids2025.evaluate</code>.</p>
      </section>
    );
  }
  return (
    <section className="panel model-chart-panel">
      <div className="eyebrow">{eyebrow}</div>
      <h2>{title}</h2>
      {note && <p className="muted shap-note">{note}</p>}
      {failed ? (
        <p className="error-box">The image could not be loaded for this version. Re-run evaluation to regenerate it.</p>
      ) : (
        <div className="model-chart">
          <img src={artifactUrl(version, filename)} alt={`${title} for version ${version}`} loading="lazy" onError={() => setFailed(true)} />
        </div>
      )}
    </section>
  );
}

function PerClassTable({ metrics, title = "Per-class metrics (held-out test)" }) {
  if (!metrics || !metrics.per_class) return null;
  const classes = metrics.classes || Object.keys(metrics.per_class);
  return (
    <section className="panel">
      <div className="eyebrow">CLASSIFICATION QUALITY</div>
      <h2>{title}</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr>
          </thead>
          <tbody>
            {classes.map((name) => {
              const row = metrics.per_class[name] || {};
              return (
                <tr key={name}>
                  <td>{name}</td>
                  <td className="mono">{num(row.precision)}</td>
                  <td className="mono">{num(row.recall)}</td>
                  <td className="mono">{num(row.f1)}</td>
                  <td className="mono">{row.support ?? "-"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function ThresholdPolicy({ detail }) {
  const thresholds = detail.thresholds || {};
  const policy = detail.policy || {};
  const policyClasses = policy.classes || {};
  const classNames = Array.from(new Set([
    ...Object.keys(thresholds),
    ...Object.keys(policyClasses),
  ]));
  if (classNames.length === 0) return null;
  return (
    <section className="panel">
      <div className="eyebrow">DECISION POLICY</div>
      <h2>Thresholds, severity and prevention actions</h2>
      <p className="muted shap-note">
        Probabilities are calibrated on the validation calibration block; per-class thresholds were tuned on the
        validation tuning block for Normal FPR &le; {pct(policy.target_normal_fpr ?? 0.01, 1)}.
        Dry-run default: <b>{String(policy.dry_run_default ?? true)}</b>; low-confidence fallback: <b>{policy.low_confidence_action || "alert_only"}</b>.
      </p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Class</th><th>Threshold</th><th>Severity</th><th>High-confidence action</th><th>Recommended action</th></tr>
          </thead>
          <tbody>
            {classNames.map((name) => {
              const item = policyClasses[name] || {};
              return (
                <tr key={name}>
                  <td>{name}</td>
                  <td className="mono">{thresholds[name] != null ? num(thresholds[name]) : "-"}</td>
                  <td>{item.severity || "-"}</td>
                  <td className="mono">{item.high_confidence_action || "-"}</td>
                  <td className="mono">{item.recommended_action || "-"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="fine-print">
        BruteForce / DDoS / DoS at high confidence &rarr; temporary automatic block through the existing prevention engine
        (dry-run by default). WebAttack, Botnet, Infiltration &rarr; block + alert. Low confidence or Normal &rarr; alert only
        or allow. Protected/whitelisted IPs are never blocked and no host firewall rule is ever changed.
      </p>
    </section>
  );
}

export default function ModelCenter() {
  const [overview, setOverview] = useState(null);
  const [selectedVersion, setSelectedVersion] = useState("");
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState("");
  const [actionMessage, setActionMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const pollRef = useRef(null);

  const loadOverview = useCallback(async (keepSelection = true) => {
    try {
      const { data } = await client.get("/api/admin/models");
      setOverview(data);
      setError("");
      setSelectedVersion((current) => {
        if (keepSelection && current) return current;
        return data.active_version || data.versions?.[0]?.version || "";
      });
    } catch (reason) {
      setOverview({ trained: false, versions: [] });
      setError(reason.response?.data?.detail || "Could not load the model registry.");
    }
  }, []);

  const loadDetail = useCallback(async (version) => {
    if (!version) { setDetail(null); return; }
    setDetailLoading(true);
    try {
      const [{ data }, metricsResult, errorResult] = await Promise.all([
        client.get(`/api/admin/models/versions/${encodeURIComponent(version)}`),
        client.get(`/api/admin/models/versions/${encodeURIComponent(version)}/artifacts/metrics.json`).catch(() => ({ data: null })),
        client.get(`/api/admin/models/versions/${encodeURIComponent(version)}/artifacts/error_analysis.json`).catch(() => ({ data: null })),
      ]);
      data.test_detail = metricsResult.data;
      data.error_analysis = errorResult.data;
      data.raw_metrics = metricsResult.data;
      setDetail(data);
    } catch (reason) {
      setDetail(null);
      setError(reason.response?.data?.detail || `Could not load version ${version}.`);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => { loadOverview(false); }, [loadOverview]);
  useEffect(() => { loadDetail(selectedVersion); }, [selectedVersion, loadDetail]);

  const retrainState = overview?.retrain?.state;
  useEffect(() => {
    if (retrainState !== "running") return undefined;
    pollRef.current = window.setInterval(async () => {
      try {
        const { data } = await client.get("/api/admin/models/retrain/status");
        setOverview((current) => (current ? { ...current, retrain: data } : current));
        if (data.state !== "running") {
          window.clearInterval(pollRef.current);
          pollRef.current = null;
          setActionMessage(data.state === "succeeded" ? `Retrain finished: active version ${data.version || "updated"}.` : `Retrain failed: ${data.last_error || "see logs/ids2025_retrain.log"}.`);
          await loadOverview(false);
        }
      } catch {
        // Keep polling until the server responds again.
      }
    }, 4000);
    return () => { if (pollRef.current) { window.clearInterval(pollRef.current); pollRef.current = null; } };
  }, [retrainState, loadOverview]);

  async function startRetrain(mode) {
    setBusy(true); setActionMessage("");
    try {
      const { data } = await client.post("/api/admin/models/retrain", { mode });
      setOverview((current) => (current ? { ...current, retrain: data } : current));
      setActionMessage(`Retrain (${mode}) started in the background. Progress is written to ${data.log_file || "logs/ids2025_retrain.log"}.`);
    } catch (reason) {
      setActionMessage(reason.response?.data?.detail || "Could not start retraining.");
    } finally { setBusy(false); }
  }

  async function activate(version) {
    setBusy(true); setActionMessage("");
    try {
      const { data } = await client.post("/api/admin/models/activate", { version });
      setActionMessage(`Activated version ${data.active_version}. Detector now serves ${data.detector?.loaded_version || data.active_version}.`);
      await loadOverview(false);
      if (selectedVersion === version) await loadDetail(version);
    } catch (reason) {
      setActionMessage(reason.response?.data?.detail || "Activation failed.");
    } finally { setBusy(false); }
  }

  async function rollback() {
    setBusy(true); setActionMessage("");
    try {
      const { data } = await client.post("/api/admin/models/rollback");
      setActionMessage(`Rolled back: active version is now ${data.active_version}; previous version is ${data.previous_version || "none"}.`);
      await loadOverview(false);
      setSelectedVersion(data.active_version || "");
    } catch (reason) {
      setActionMessage(reason.response?.data?.detail || "Rollback failed (no previous version available).");
    } finally { setBusy(false); }
  }

  const detailMetrics = detail?.metrics || {};
  const rawMetrics = detail?.raw_metrics || {};
  const test = detail?.test_detail?.test || rawMetrics.test || detailMetrics.test || {};
  const testSummary = metricSummary(detail?.test_detail?.test_summary ? detail.test_detail : test);
  const latency = rawMetrics.latency || detailMetrics.latency || {};
  const explanation = latency.explanation || {};
  const replay = detail?.replay || null;
  const confusedPairs = useMemo(
    () => (detail?.error_analysis?.confused_pairs || []).slice(0, 10),
    [detail],
  );
  const activeVersion = overview?.active_version;
  const versions = overview?.versions || [];
  const plots = detail?.plots || detailMetrics.plots || {};
  const shap = detail?.shap || detailMetrics.shap || {};
  const versionIsActive = detail?.is_active ?? (selectedVersion && selectedVersion === activeVersion);

  if (!overview) {
    return <><div className="page-intro"><div><div className="eyebrow">MACHINE LEARNING</div><h1>Model center</h1><p>Loading model registry...</p></div></div><section className="panel"><p className="muted">Loading...</p></section></>;
  }

  return (
    <div className="model-center">
      <div className="page-intro">
        <div>
          <div className="eyebrow">MACHINE LEARNING</div>
          <h1>Model center</h1>
          <p>IDS2025 multi-class flow detection: registry versions, held-out metrics, SHAP insights, thresholds and prevention policy.</p>
        </div>
        <div className="model-actions">
          <button className="secondary-button" onClick={() => loadOverview(false)} disabled={busy}>Refresh</button>
          <button className="secondary-button" onClick={rollback} disabled={busy || !overview.previous_version} title={overview.previous_version ? `Roll back to ${overview.previous_version}` : "No previous version"}>Rollback</button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}
      {actionMessage && <div className="notice-box">{actionMessage}</div>}

      {!overview.trained && (
        <section className="panel">
          <div className="eyebrow">ACTIVE MODEL</div>
          <h2>No active IDS2025 model</h2>
          <p className="muted">{overview.message || "Train a model from the command line or start the background worker below."}</p>
        </section>
      )}

      <section className="panel">
        <div className="section-heading">
          <div>
            <div className="eyebrow">REGISTRY</div>
            <h2>Versions and activation</h2>
          </div>
          <span className={`version-pill ${overview.trained ? "active" : ""}`}>{overview.trained ? "ACTIVE" : "NO ACTIVE MODEL"}</span>
        </div>
        <p className="muted shap-note">
          Active: <b className="mono">{overview.active_version || "none"}</b> &middot; Previous: <b className="mono">{overview.previous_version || "none"}</b> &middot; Registry updated: {overview.updated_at || "-"}
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Version</th><th>Model / design</th><th>Status</th><th>Test macro F1</th><th>Test Normal FPR</th><th>Created</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {versions.length === 0 && <tr><td colSpan={7} className="empty">No versions registered yet.</td></tr>}
              {versions.map((item) => {
                const summary = metricSummary(item.metrics?.test || {});
                const isSelected = item.version === selectedVersion;
                return (
                  <tr key={item.version} className={isSelected ? "selected-row" : ""}>
                    <td className="mono">
                      <button className="link-button" onClick={() => setSelectedVersion(item.version)}>{item.version}</button>
                    </td>
                    <td>{item.model_name || "-"} / {item.design || "-"}</td>
                    <td><span className={`version-pill ${item.is_active ? "active" : ""}`}>{item.is_active ? "ACTIVE" : "INACTIVE"}</span></td>
                    <td className="mono">{num(summary.macro_f1)}</td>
                    <td className="mono">{pct(summary.normal_fpr)}</td>
                    <td className="mono">{String(item.created_at || "").replace("T", " ").slice(0, 19)}</td>
                    <td>
                      <div className="row-actions">
                        <button className="secondary-button small-button" onClick={() => setSelectedVersion(item.version)}>View</button>
                        <button className="primary-button small-button" disabled={busy || item.is_active} onClick={() => activate(item.version)}>{item.is_active ? "Active" : "Activate"}</button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="section-heading">
          <div>
            <div className="eyebrow">RETRAIN WORKER</div>
            <h2>Background training</h2>
          </div>
          <span className={`version-pill ${overview.retrain?.state === "running" ? "warning" : ""}`}>{(overview.retrain?.state || "idle").toUpperCase()}</span>
        </div>
        <div className="model-action-row">
          <button className="primary-button" disabled={busy || overview.retrain?.state === "running"} onClick={() => startRetrain("quick")}>Retrain quick</button>
          <button className="secondary-button" disabled={busy || overview.retrain?.state === "running"} onClick={() => startRetrain("full")}>Retrain full</button>
          <span className="muted">Mode: {overview.retrain?.mode || "-"} &middot; Started: {String(overview.retrain?.started_at || "-").replace("T", " ").slice(0, 19)} &middot; Log: <code>{overview.retrain?.log_file || "logs/ids2025_retrain.log"}</code></span>
        </div>
        {overview.retrain?.state === "running" && <p className="muted shap-note">Training runs in a background process; progress is polled every few seconds and appended to the retrain log.</p>}
        {overview.retrain?.last_error && <div className="error-box">{overview.retrain.last_error}</div>}
        {Array.isArray(overview.retrain?.log_tail) && overview.retrain.log_tail.length > 0 && (
          <pre className="log-tail">{overview.retrain.log_tail.join("\n")}</pre>
        )}
      </section>

      <section className="panel">
        <div className="section-heading">
          <div>
            <div className="eyebrow">SELECTED VERSION</div>
            <h2>Detail: <span className="mono">{selectedVersion || "-"}</span></h2>
          </div>
          <span className={`version-pill ${versionIsActive ? "active" : ""}`}>{versionIsActive ? "ACTIVE" : "INACTIVE"}</span>
        </div>
        {detailLoading && <p className="muted">Loading version detail...</p>}
        {!detailLoading && detail && (
          <>
            <div className="detail-list model-facts">
              <div><span>Model</span><b>{detail.model_name} / {detail.design}</b></div>
              <div><span>Dataset</span><b>{detail.dataset}</b></div>
              <div><span>Features</span><b>{detail.feature_count}</b></div>
              <div><span>Classes</span><b>{(detail.classes || []).join(", ")}</b></div>
              <div><span>Selected model / seed</span><b>{detail.comparison?.selected_model || detail.model_name} / {detail.comparison?.selected_design || detail.design} / s{detail.training?.selected_seed ?? detail.comparison?.selected_seed ?? "-"}</b></div>
              <div><span>Calibration</span><b>{detail.calibration?.method || "none"}</b></div>
              <div><span>Evaluated</span><b>{detail.evaluated_at || "not evaluated"}</b></div>
              <div><span>Model size</span><b>{rawMetrics.model_size_mb != null ? `${num(rawMetrics.model_size_mb, 2)} MB` : detailMetrics.model_size_mb != null ? `${num(detailMetrics.model_size_mb, 2)} MB` : "-"}</b></div>
              <div><span>Detector loaded</span><b className="mono">{overview.detector?.loaded_version || "not loaded"}{overview.detector?.fallback ? " (fallback)" : ""}</b></div>
            </div>
            <div className="model-action-row">
              <button className="primary-button" disabled={busy || versionIsActive} onClick={() => activate(selectedVersion)}>{versionIsActive ? "Active version" : "Activate this version"}</button>
              <button className="secondary-button" onClick={() => loadDetail(selectedVersion)}>Reload detail</button>
            </div>
          </>
        )}
      </section>

      {detail && (
        <>
          <div className="stats-grid">
            <MetricCard label="TEST MACRO F1" value={num(testSummary.macro_f1)} note="leak-free held-out days/runs" />
            <MetricCard label="NORMAL FPR" value={pct(testSummary.normal_fpr)} note="false alarms on held-out Normal" tone="green" />
            <MetricCard label="ATTACK MACRO RECALL" value={pct(testSummary.attack_macro_recall)} note={`overall attack recall ${pct(testSummary.attack_recall_overall)}`} tone="orange" />
            <MetricCard label="INFERENCE LATENCY" value={latency.latency_ms_per_flow != null ? `${num(latency.latency_ms_per_flow, 3)} ms` : "-"} note={`per flow (batch); SHAP ${explanation.mean_ms != null ? `${num(explanation.mean_ms, 1)} ms` : "-"}`} tone="purple" />
          </div>

          <div className="detail-grid">
            <section className="panel">
              <div className="eyebrow">HELD-OUT TEST SUMMARY</div>
              <h2>Overall metrics</h2>
              <div className="detail-list">
                <div><span>Accuracy</span><b>{num(testSummary.accuracy)}</b></div>
                <div><span>Balanced accuracy</span><b>{num(testSummary.balanced_accuracy)}</b></div>
                <div><span>Weighted F1</span><b>{num(testSummary.weighted_f1)}</b></div>
                <div><span>MCC</span><b>{num(testSummary.mcc)}</b></div>
                <div><span>ROC-AUC (OvR macro)</span><b>{num(testSummary.roc_auc_ovr_macro)}</b></div>
                <div><span>PR-AUC (macro)</span><b>{num(testSummary.pr_auc_macro)}</b></div>
                <div><span>Normal recall</span><b>{num(testSummary.normal_recall)}</b></div>
                <div><span>Support rows</span><b>{testSummary.support_total ?? "-"}</b></div>
              </div>
            </section>
            <section className="panel">
              <div className="eyebrow">VALIDATION</div>
              <h2>Calibration and threshold selection</h2>
              <div className="detail-list">
                <div><span>Val macro F1 (raw argmax)</span><b>{num(detailMetrics.val?.macro_f1)}</b></div>
                <div><span>Val macro F1 (calibrated)</span><b>{num(detailMetrics.val_thresholded?.macro_f1)}</b></div>
                <div><span>Val Normal FPR (thresholded)</span><b>{pct(detailMetrics.val_thresholded?.normal_fpr)}</b></div>
                <div><span>Val attack macro recall</span><b>{pct(detailMetrics.val_thresholded?.attack_macro_recall)}</b></div>
                <div><span>Single-row p50 / p95</span><b>{latency.single_row_median_ms != null ? `${num(latency.single_row_median_ms, 1)} / ${num(latency.single_row_p95_ms, 1)} ms` : "-"}</b></div>
                <div><span>TreeExplainer warm-up</span><b>{explanation.warmup_ms != null ? `${num(explanation.warmup_ms, 1)} ms` : "-"}</b></div>
                <div><span>SHAP mean / p95 / max</span><b>{explanation.mean_ms != null ? `${num(explanation.mean_ms, 1)} / ${num(explanation.p95_ms, 1)} / ${num(explanation.max_ms, 1)} ms` : "-"}</b></div>
                <div><span>Explanation target</span><b>&le; {explanation.target_ms ?? 200} ms</b></div>
              </div>
            </section>
          </div>

          <PerClassTable metrics={test} />

          <div className="detail-grid">
            <ChartPanel title="Confusion matrix" version={selectedVersion} filename={plots.confusion_matrix || "confusion_matrix.png"} note="Rows are true classes, columns are predicted classes (thresholded test predictions)." />
            <ChartPanel title="ROC curves (one-vs-rest)" version={selectedVersion} filename={plots.roc_curve || "roc_curve.png"} />
          </div>
          <div className="detail-grid">
            <ChartPanel title="Precision-recall curves" version={selectedVersion} filename={plots.pr_curve || "pr_curve.png"} />
            <ChartPanel title="Threshold diagnostics" version={selectedVersion} filename={plots.threshold_diagnostics || "threshold_diagnostics.png"} note="Validation macro F1 / Normal FPR as per-class thresholds vary under the FPR constraint." />
          </div>

          <ThresholdPolicy detail={detail} />

          <div className="detail-grid">
            <ChartPanel title="SHAP global summary" eyebrow="EXPLAINABLE AI" version={selectedVersion} filename={plots.shap_summary || shap.summary_plot || "shap_summary.png"} note={`Top global features: ${(shap.top_features || []).slice(0, 5).map((item) => (typeof item === "string" ? item : item.feature)).join(", ") || "see chart"}`} />
            <ChartPanel title="SHAP per-class importance" eyebrow="EXPLAINABLE AI" version={selectedVersion} filename={plots.shap_per_class || shap.per_class_plot || "shap_per_class.png"} note="Feature attribution per attack class using shap.TreeExplainer." />
          </div>

          {confusedPairs.length > 0 && (
            <section className="panel">
              <div className="eyebrow">ERROR ANALYSIS</div>
              <h2>Most confused attack classes</h2>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>True class</th><th>Predicted class</th><th>Count</th><th>Share of true support</th></tr></thead>
                  <tbody>
                    {confusedPairs.map((pair, index) => (
                      <tr key={`${pair.true_class}-${pair.predicted_class}-${index}`}>
                        <td>{pair.true_class}</td><td>{pair.predicted_class}</td>
                        <td className="mono">{pair.count}</td><td className="mono">{pct(pair.share_of_true_support)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className="panel">
            <div className="eyebrow">RUNTIME REPLAY</div>
            <h2>Stratified replay on held-out test flows</h2>
            {!replay ? (
              <p className="muted">No replay has been run for this version yet. Run <code>python -m ml.ids2025.replay --version {selectedVersion}</code>.</p>
            ) : (
              <>
                <p className="muted shap-note">
                  Generated {String(replay.generated_at || "").replace("T", " ").slice(0, 19)} &middot; {replay.selected_total} replayed flows &middot;
                  offline/live parity: <b>{replay.parity_identical ? "identical" : `${replay.parity_mismatches} mismatches`}</b> &middot;
                  dry-run prevention: <b>{String(replay.prevention_dry_run)}</b> &middot; alerts: <b>{replay.alerts_created}</b>. Report: <code>{replay.report_file}</code>
                </p>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Class</th><th>Replayed</th><th>Exact recall</th><th>Attack detection rate</th><th>Alerts</th></tr></thead>
                    <tbody>
                      {(replay.per_class || []).map((row) => (
                        <tr key={row.class}>
                          <td>{row.class}</td><td className="mono">{row.selected}</td>
                          <td className="mono">{pct(row.exact_recall)}</td><td className="mono">{pct(row.attack_recall)}</td>
                          <td className="mono">{row.alerts_created}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {Array.isArray(replay.exceptions) && replay.exceptions.length > 0 && (
                  <div className="error-box">
                    <b>Replay acceptance exceptions ({replay.exceptions.length}):</b>{" "}
                    {replay.exceptions.map((item) => `${item.class} (${pct(item.replay_recall)})`).join(", ")}. Reasons are documented in {replay.report_file}.
                  </div>
                )}
              </>
            )}
          </section>

          <section className="panel">
            <div className="eyebrow">MODEL SELECTION</div>
            <h2>Candidate comparison and design check</h2>
            {detail.comparison?.models ? (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Candidate</th><th>Design</th><th>Best seed</th><th>Val macro F1 (best seed)</th></tr></thead>
                  <tbody>
                    {Object.entries(detail.comparison.models).map(([name, info]) => (
                      <tr key={name}>
                        <td>{name}{name === detail.comparison.selected_model ? " (selected)" : ""}</td>
                        <td>{info.design}</td>
                        <td className="mono">{info.best_seed}</td>
                        <td className="mono">{num(info.best_seed_val_macro_f1)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <p className="muted">No comparison payload is attached to this version.</p>}
            {detail.comparison?.isolation_forest && (
              <p className="muted shap-note">
                IsolationForest (Normal-only zero-day check): attack macro recall {pct(detail.comparison.isolation_forest.attack_macro_recall?.mean)} &plusmn; {num(detail.comparison.isolation_forest.attack_macro_recall?.std)}, Normal FPR {pct(detail.comparison.isolation_forest.normal_fpr?.mean)}. It is not registered as a multiclass classifier.
              </p>
            )}
          </section>
        </>
      )}

      {overview.activation_history?.length > 0 && (
        <section className="panel">
          <div className="eyebrow">AUDIT TRAIL</div>
          <h2>Activation history</h2>
          <div className="table-wrap">
            <table>
              <thead><tr><th>When</th><th>Version</th><th>Previous</th><th>Reason</th></tr></thead>
              <tbody>
                {overview.activation_history.slice().reverse().map((item, index) => (
                  <tr key={`${item.activated_at || index}-${index}`}>
                    <td className="mono">{String(item.activated_at || item.at || item.timestamp || "").replace("T", " ").slice(0, 19)}</td>
                    <td className="mono">{item.version || "-"}</td>
                    <td className="mono">{item.previous_version || "-"}</td>
                    <td>{item.reason || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

function metricSummary(metrics) {
  if (!metrics) return {};
  return metrics.summary || metrics;
}
