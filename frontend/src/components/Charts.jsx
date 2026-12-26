import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export default function Charts({ data = [] }) {
  const chartData = Object.entries(data).map(([name, count]) => ({ name, count }));
  return <div className="chart-card"><div className="section-heading"><div><div className="eyebrow">NETWORK ACTIVITY</div><h2>Protocol distribution</h2></div><span className="chart-period">DEMO SAMPLE</span></div>
    <div className="chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={chartData}><CartesianGrid stroke="#253044" vertical={false} /><XAxis dataKey="name" stroke="#718096" tickLine={false} axisLine={false} /><YAxis stroke="#718096" tickLine={false} axisLine={false} allowDecimals={false} /><Tooltip contentStyle={{ background: "#111b2b", border: "1px solid #29364a", borderRadius: 8 }} /><Bar dataKey="count" fill="#42d6b3" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div>
  </div>;
}
