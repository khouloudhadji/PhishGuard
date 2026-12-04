
import { useEffect, useState } from "react";
import { RefreshCw, Trash2, ShieldCheck } from "lucide-react";
import { getHistory, deleteHistoryItem } from "../services/api";

function History() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("ALL");

  const loadHistory = async () => {
    try {
      setLoading(true);
      setError("");

      const data = await getHistory();
      setScans(data.history || []);
    } catch (err) {
      setError("Unable to load scan history.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleDelete = async (id) => {
    if (!window.confirm("Delete this scan from history?")) return;

    try {
      await deleteHistoryItem(id);
      setScans((previous) =>
        previous.filter((scan) => scan.id !== id)
      );
    } catch (err) {
      setError("Unable to delete this scan.");
    }
  };

  const filteredScans = scans.filter((scan) =>
    filter === "ALL" ? true : scan.scan_type === filter
  );

  const getRiskClass = (level) => {
    if (level === "HIGH") return "risk-high";
    if (level === "MEDIUM") return "risk-medium";
    return "risk-low";
  };

  return (
    <div className="page-container">
      <div className="page-header">
        <div>
          <h1>Scan History</h1>
          <p>Review your previous phishing analyses.</p>
        </div>

        <button className="scan-button" onClick={loadHistory}>
          <RefreshCw size={17} />
          Refresh
        </button>
      </div>

      <div className="history-summary">
        <div className="history-card">
          <span>Total scans</span>
          <h2>{scans.length}</h2>
        </div>
        <div className="history-card">
          <span>High risk</span>
          <h2>
            {scans.filter((s) => s.risk_level === "HIGH").length}
          </h2>
        </div>
        <div className="history-card">
          <span>URL scans</span>
          <h2>
            {scans.filter((s) => s.scan_type === "URL").length}
          </h2>
        </div>
        <div className="history-card">
          <span>Email scans</span>
          <h2>
            {scans.filter((s) => s.scan_type === "EMAIL").length}
          </h2>
        </div>
      </div>

      <div className="history-toolbar">
        <h2>Previous analyses</h2>

        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="ALL">All scans</option>
          <option value="URL">URL scans</option>
          <option value="EMAIL">Email scans</option>
        </select>
      </div>

      {loading && <p>Loading history...</p>}
      {error && <p className="error-message">{error}</p>}

      {!loading && !error && filteredScans.length === 0 && (
        <div className="history-empty">
          <ShieldCheck size={35} />
          <h3>No scans found</h3>
          <p>Your analysis history will appear here.</p>
        </div>
      )}

      {!loading && filteredScans.length > 0 && (
        <div className="history-table-wrapper">
          <table className="history-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Target</th>
                <th>Risk score</th>
                <th>Risk level</th>
                <th>Date</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>
              {filteredScans.map((scan) => (
                <tr key={scan.id}>
                  <td>{scan.scan_type}</td>
                  <td className="history-target">{scan.target}</td>
                  <td>{scan.risk_score}/100</td>
                  <td>
                    <span className={getRiskClass(scan.risk_level)}>
                      {scan.risk_level}
                    </span>
                  </td>
                  <td>
                    {new Date(scan.created_at).toLocaleString()}
                  </td>
                  <td>
                    <button
                      className="delete-button"
                      onClick={() => handleDelete(scan.id)}
                      title="Delete scan"
                    >
                      <Trash2 size={17} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default History;
