
import { useState } from "react";
import {
  ShieldCheck,
  Search,
  AlertTriangle,
  CheckCircle,
  LoaderCircle,
  Globe,
  Lock,
} from "lucide-react";

import { analyzeURL } from "../services/api";

export default function URLScanner() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleAnalyze = async (event) => {
    event.preventDefault();

    setError("");
    setResult(null);

    if (!url.trim()) {
      setError("Please enter a URL to analyze.");
      return;
    }

    setLoading(true);

    try {
      const response = await analyzeURL(url.trim());

      if (response.status !== "success") {
        throw new Error("URL analysis failed.");
      }

      setResult(response.analysis);
    } catch (err) {
      setError(
        err.response?.data?.message ||
        err.message ||
        "Unable to connect to the analysis server."
      );
    } finally {
      setLoading(false);
    }
  };

  const risk = result?.risk;

  const riskColor =
    risk?.risk_level === "HIGH"
      ? "#f87171"
      : risk?.risk_level === "MEDIUM"
      ? "#fbbf24"
      : "#34d399";

  return (
    <div className="scanner-page">
      <div className="page-heading">
        <div>
          <p className="eyebrow">THREAT INTELLIGENCE</p>
          <h1>URL Scanner</h1>
          <p className="subtitle">
            Analyze suspicious URLs and detect potential phishing indicators.
          </p>
        </div>
        <ShieldCheck size={38} color="#2dd4bf" />
      </div>

      <section className="scanner-card">
        <div className="scanner-title">
          <Globe size={22} color="#2dd4bf" />
          <h2>Analyze a URL</h2>
        </div>

        <p className="scanner-description">
          Enter a URL to inspect its structure and calculate its risk score.
        </p>

        <form onSubmit={handleAnalyze}>
          <label htmlFor="url-input">Website URL</label>

          <div className="url-input-wrapper">
            <Lock size={19} color="#94a3b8" />

            <input
              id="url-input"
              type="text"
              placeholder="https://example.com"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              disabled={loading}
            />
          </div>

          <button
            type="submit"
            className="analyze-button"
            disabled={loading}
          >
            {loading ? (
              <>
                <LoaderCircle className="spinner" size={19} />
                Analyzing...
              </>
            ) : (
              <>
                <Search size={19} />
                Analyze URL
              </>
            )}
          </button>
        </form>

        {error && (
          <div className="error-message">
            <AlertTriangle size={19} />
            {error}
          </div>
        )}
      </section>

      {result && (
        <section className="result-card">
          <div className="result-header">
            <div>
              <p className="eyebrow">ANALYSIS RESULT</p>
              <h2>Security Assessment</h2>
            </div>

            {risk?.risk_level === "HIGH" ? (
              <AlertTriangle size={30} color={riskColor} />
            ) : (
              <CheckCircle size={30} color={riskColor} />
            )}
          </div>

          <div className="risk-summary">
            <div>
              <p className="subtitle">Risk Score</p>

              <h2 style={{ color: riskColor }}>
                {risk?.risk_score ?? 0}
                <span className="score-total"> / 100</span>
              </h2>
            </div>

            <div
              className="risk-badge"
              style={{
                color: riskColor,
                borderColor: riskColor,
              }}
            >
              {risk?.risk_level ?? "UNKNOWN"} RISK
            </div>
          </div>

          <div className="risk-progress">
            <div
              style={{
                width: `${Math.min(risk?.risk_score ?? 0, 100)}%`,
                background: riskColor,
              }}
            />
          </div>

          <div className="analysis-details">
            <h3>Detected Indicators</h3>

            {risk?.indicators?.length > 0 ? (
              risk.indicators.map((indicator, index) => (
                <div className="indicator" key={`${indicator.code}-${index}`}>
                  <AlertTriangle size={18} color="#fbbf24" />

                  <div className="indicator-content">
                    <strong>{indicator.code.replaceAll("_", " ")}</strong>
                    <p>{indicator.description}</p>
                  </div>

                  <span>+{indicator.points}</span>
                </div>
              ))
            ) : (
              <div className="safe-message">
                <CheckCircle size={19} color="#34d399" />
                No risk indicators detected by the current rules.
              </div>
            )}
          </div>

          <div className="scanned-url">
            <strong>Analyzed URL</strong>
            <p>{result.original_url}</p>
            <span>Hostname: {result.hostname}</span>
          </div>
        </section>
      )}
    </div>
  );
}
