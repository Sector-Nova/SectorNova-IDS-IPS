import { Link } from "react-router-dom";

export default function AlertTable({ alerts = [] }) {
  return <div className="table-wrap"><table><thead><tr><th>EVENT</th><th>CLASSIFICATION</th><th>SEVERITY</th><th>DEST. PORT</th><th>PROTOCOL</th><th /></tr></thead>
    <tbody>{alerts.map((alert) => <tr key={alert.id}><td><Link to={`/admin/alerts/${alert.id}`} className="mono">ALT-{String(alert.id).padStart(4, "0")}</Link></td><td>{alert.label}</td><td><span className={`severity ${alert.severity}`}>{alert.severity}</span></td><td className="mono">{alert.destination_port ?? "—"}</td><td className="mono">{alert.protocol ?? alert.source ?? "—"}</td><td><Link to={`/admin/alerts/${alert.id}`} className="row-link">Details →</Link></td></tr>)}</tbody>
  </table>{!alerts.length && <div className="empty">No alerts match this filter.</div>}</div>;
}
