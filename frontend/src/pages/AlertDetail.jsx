import { Link, useParams } from "react-router-dom";
import { useEffect, useState } from "react";
import client from "../api/client";
import ShapChart from "../components/ShapChart";

const SUMMARY_FIELDS = [
  ["label", "Classification"],
  ["severity", "Severity"],
  ["confidence", "Confidence"],
  ["recommended_action", "Recommended action"],
  ["client_ip", "Client IP"],
  ["destination_port", "Destination port"],
  ["protocol", "Protocol"],
  ["flow_duration", "Flow duration (us)"],
  ["version", "Model version"],
  ["threshold", "Decision threshold"],
  ["timestamp", "Timestamp"],
  ["source", "Source"],
];

function displayValue(value) {
  if (value == null || value === "") return "-";
  if (typeof value === "number") return Number.isInteger(value) ? String(value) : value.toFixed(4);
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export default function AlertDetail() {
  const { id } = useParams();
  const [alert, setAlert] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setAlert(null);
    setError("");
    client.get(`/api/admin/alerts/${id}`)
      .then(({ data }) => setAlert(data))
      .catch((reason) => {
        setAlert(null);
        setError(reason.response?.status === 404 ? "No alert matches that identifier." : "Could not load the alert record.");
      });
  }, [id]);

  if (!alert) {
    return (
      <div className="panel">
        <Link to="/admin/alerts" className="text-link">{"<-"} Back to alerts</Link>
        <p>{error || "Loading alert..."}</p>
      </div>
    );
  }

  const explanation = alert.explanation || (alert.details && alert.details.explanation) || null;
  const probabilities = alert.probabilities || (alert.details && alert.details.probabilities) || null;
  const probabilityRows = probabilities && typeof probabilities === "object"
    ? Object.entries(probabilities).sort((a, b) => Number(b[1]) - Number(a[1]))
    : [];
  const summary = SUMMARY_FIELDS.filter(([key]) => alert[key] != null && alert[key] !== "");

  return (
    <>
      <div className="page-intro">
        <div>
          <div className="eyebrow">ALERT / ALT-{String(alert.id).padStart(4, "0")}</div>
          <h1>{alert.label}</h1>
          <p>Detection details, class probabilities and the SHAP-based reason for this alert.</p>
        </div>
        <Link to="/admin/alerts" className="secondary-button">All alerts</Link>
      </div>
      <div className="detail-grid alert-detail-grid">
        <section className="panel">
          <div className="eyebrow">EVENT SUMMARY</div>
          {summary.length === 0 ? (
            <div className="detail-list"><div><span>No structured fields</span><b>-</b></div></div>
          ) : (
            <div className="detail-list">
              {summary.map(([key, label]) => (
                <div key={key}><span>{label}</span><b>{displayValue(alert[key])}</b></div>
              ))}
            </div>
          )}
        </section>
        <div className="alert-side-stack">
          <section className="panel">
            <div className="eyebrow">CLASS PROBABILITIES</div>
            {probabilityRows.length === 0 ? (
              <p className="muted">This alert has no calibrated probability vector (demo fixture or legacy record).</p>
            ) : (
              <div className="importance-list">
                {probabilityRows.map(([name, value]) => (
                  <div className="importance-row" key={name}>
                    <span>{name}</span>
                    <div className="importance-track"><i style={{ width: `${Math.max(1, Math.min(100, Number(value) * 100))}%` }} /></div>
                    <b>{(Number(value) * 100).toFixed(2)}%</b>
                  </div>
                ))}
              </div>
            )}
          </section>
          <ShapChart
            explanation={explanation}
            title="Why this alert fired"
            eyebrow="LOCAL EXPLANATION"
            period="SHAP"
            description={explanation?.method
              ? `Local explanation computed with ${explanation.method}; positive SHAP values pushed the predicted class score up.`
              : "Local SHAP explanation for the predicted class."}
          />
        </div>
      </div>
    </>
  );
}
