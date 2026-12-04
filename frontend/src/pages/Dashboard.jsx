
import { useEffect, useState } from "react";

import {
  ShieldCheck,
  ScanSearch,
  Mail,
  Activity,
} from "lucide-react";

import { getHistory } from "../services/api";

export default function Dashboard() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const fetchDashboardData = async () => {
      try {
        setLoading(true);
        setError("");

        const data = await getHistory();

        if (data.status === "success") {
          setScans(data.history || []);
        } else {
          throw new Error("Unable to retrieve scan statistics.");
        }
      } catch (err) {
        console.error("Dashboard error:", err);
        setError("Unable to load dashboard statistics.");
      } finally {
        setLoading(false);
      }
    };

    fetchDashboardData();
  }, []);

  const urlCount = scans.filter(
    (scan) => scan.scan_type === "URL"
  ).length;

  const emailCount = scans.filter(
    (scan) => scan.scan_type === "EMAIL"
  ).length;

  // Count scans classified as HIGH risk.
  const threatsDetected = scans.filter(
    (scan) => scan.risk_level === "HIGH"
  ).length;

  const stats = [
    {
      label: "URLs Analyzed",
      value: urlCount,
      icon: ScanSearch,
      color: "blue",
    },
    {
      label: "Emails Analyzed",
      value: emailCount,
      icon: Mail,
      color: "purple",
    },
    {
      label: "Threats Detected",
      value: threatsDetected,
      icon: ShieldCheck,
      color: "red",
    },
    {
      label: "System Status",
      value: loading ? "Checking..." : error ? "Offline" : "Online",
      icon: Activity,
      color: "green",
    },
  ];

  return (
    <div className="dashboard">
      <div className="page-heading">
        <div>
          <p className="eyebrow">SECURITY OVERVIEW</p>
          <h1>Dashboard</h1>
          <p className="subtitle">
            Monitor phishing threats and analyze suspicious content.
          </p>
        </div>

        <div className="system-status">
          <span className="status-dot"></span>
          {error ? "Connection Error" : "Protection Active"}
        </div>
      </div>

      {error && (
        <p className="error-message">{error}</p>
      )}

      <div className="stats-grid">
        {stats.map((stat) => {
          const Icon = stat.icon;

          return (
            <div className="stat-card" key={stat.label}>
              <div className={`stat-icon ${stat.color}`}>
                <Icon size={22} />
              </div>

              <p>{stat.label}</p>
              <h2>
                {loading ? "..." : stat.value}
              </h2>
            </div>
          );
        })}
      </div>

      <div className="welcome-card">
        <div>
          <p className="eyebrow">
            PHISHGUARD SECURITY ENGINE
          </p>

          <h2>Stay ahead of phishing attacks.</h2>

          <p>
            Analyze suspicious URLs and email messages using
            intelligent security indicators and risk scoring.
          </p>
        </div>

        <ShieldCheck size={76} strokeWidth={1.2} />
      </div>
    </div>
  );
}
