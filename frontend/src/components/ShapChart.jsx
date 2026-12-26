function normalise(explanation) {
  if (Array.isArray(explanation)) return explanation;
  if (explanation && Array.isArray(explanation.terms)) return explanation.terms;
  if (explanation && Array.isArray(explanation.items)) return explanation.items;
  return [];
}

export default function ShapChart({
  explanation = [],
  title = "Feature importance",
  eyebrow = "MODEL INSIGHT",
  period = "GLOBAL",
  description = "SHAP contribution of each feature to the model decision.",
}) {
  const terms = normalise(explanation);
  // Global importance uses {feature, importance}; local explanations use
  // {feature, friendly_name, shap, share, text}.
  const rows = terms.slice(0, 8).map((item) => {
    const share = item.share != null ? Number(item.share) : Number(item.importance ?? 0);
    const magnitude = Math.max(0, Math.min(1, Number.isFinite(share) ? share : 0));
    const signed = item.shap != null ? Number(item.shap) : null;
    return {
      key: `${item.feature}-${item.friendly_name || ""}`,
      label: item.friendly_name ? `${item.friendly_name} (${item.feature})` : item.feature,
      share: magnitude,
      signed,
      text: item.text || "",
    };
  });
  const maxSigned = rows.reduce((max, row) => (row.signed != null ? Math.max(max, Math.abs(row.signed)) : max), 0);
  return (
    <section className="panel shap-panel">
      <div className="section-heading">
        <div>
          <div className="eyebrow">{eyebrow}</div>
          <h2>{title}</h2>
        </div>
        <span className="chart-period">{period}</span>
      </div>
      <p className="muted shap-note">{description}</p>
      {rows.length === 0 ? (
        <p className="empty">No SHAP explanation is attached to this record.</p>
      ) : (
        <div className="importance-list shap-list">
          {rows.map((row) => {
            const width = maxSigned > 0 && row.signed != null
              ? Math.max(4, Math.min(100, (Math.abs(row.signed) / maxSigned) * 100))
              : Math.max(2, row.share * 100);
            const negative = row.signed != null && row.signed < 0;
            return (
              <div className="shap-row" key={row.key}>
                <div className="importance-row">
                  <span className="shap-feature">{row.label}</span>
                  <div className="importance-track">
                    <i className={negative ? "shap-bar negative" : "shap-bar"} style={{ width: `${width}%` }} />
                  </div>
                  <b>{row.signed != null ? `${row.signed >= 0 ? "+" : ""}${row.signed.toFixed(3)}` : `${(row.share * 100).toFixed(1)}%`}</b>
                </div>
                {row.text && <p className="shap-text">{row.text}</p>}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
