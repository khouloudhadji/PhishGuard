
import { useState } from "react";

import {
  Radar,
  Search,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CircleHelp,
  LoaderCircle,
  Database,
  ExternalLink,
  Activity,
} from "lucide-react";

import { analyzeThreatIntel } from "../services/api";


const verdictConfig = {
  malicious: {
    label: "MALICIOUS",
    description: "At least one provider confirmed a malicious detection.",
    icon: ShieldAlert,
    color: "ti-danger",
  },
  suspicious: {
    label: "SUSPICIOUS",
    description: "An entry requires further investigation.",
    icon: AlertTriangle,
    color: "ti-warning",
  },
  no_detection: {
    label: "NO DETECTION",
    description: "No confirmed malicious detection was returned.",
    icon: ShieldCheck,
    color: "ti-neutral",
  },
  unknown: {
    label: "UNKNOWN",
    description: "Insufficient provider results to determine the URL reputation.",
    icon: CircleHelp,
    color: "ti-neutral",
  },
  invalid: {
    label: "INVALID URL",
    description: "The submitted URL is invalid.",
    icon: AlertTriangle,
    color: "ti-danger",
  },
};

const providerStatusConfig = {
  found: { label: "Found", className: "ti-provider-found" },
  not_found: { label: "Not found", className: "ti-provider-neutral" },
  not_configured: { label: "Not configured", className: "ti-provider-warning" },
  disabled: { label: "Disabled", className: "ti-provider-neutral" },
  forbidden: { label: "Access denied", className: "ti-provider-warning" },
  rate_limited: { label: "Rate limited", className: "ti-provider-warning" },
  timeout: { label: "Timeout", className: "ti-provider-warning" },
  error: { label: "Error", className: "ti-provider-danger" },
  unknown: { label: "Unknown", className: "ti-provider-neutral" },
};

function formatValue(value) {
  if (value === null || value === undefined || value === "") {
    return "Not available";
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (Array.isArray(value)) {
    return value.length ? value.join(", ") : "None";
  }

  return String(value);
}

function ProviderCard({ provider }) {
  const status = providerStatusConfig[provider.status] || {
    label: provider.status || "Unknown",
    className: "ti-provider-neutral",
  };

  return (
    <article className="ti-provider-card">
      <div className="ti-provider-heading">
        <div>
          <h3>{provider.provider}</h3>
          <span className={`ti-provider-badge ${status.className}`}>
            {status.label}
          </span>
        </div>

        <Database size={21} />
      </div>

      <p className="ti-provider-details">
        {provider.details || "No additional information."}
      </p>

      <div className="ti-provider-fields">
        {provider.malicious !== null &&
          provider.malicious !== undefined && (
            <div>
              <span>Malicious</span>
              <strong>
                {provider.malicious ? "Yes" : "No"}
              </strong>
            </div>
          )}

        {provider.malicious_count !== undefined && (
          <div>
            <span>Malicious detections</span>
            <strong>{provider.malicious_count}</strong>
          </div>
        )}

        {provider.suspicious_count !== undefined && (
          <div>
            <span>Suspicious detections</span>
            <strong>{provider.suspicious_count}</strong>
          </div>
        )}

        {provider.verified !== undefined && (
          <div>
            <span>Verified</span>
            <strong>{formatValue(provider.verified)}</strong>
          </div>
        )}

        {provider.valid !== undefined && (
          <div>
            <span>Valid</span>
            <strong>{formatValue(provider.valid)}</strong>
          </div>
        )}

        {provider.threat && (
          <div>
            <span>Threat type</span>
            <strong>{provider.threat}</strong>
          </div>
        )}

        {provider.url_status && (
          <div>
            <span>URL status</span>
            <strong>{provider.url_status}</strong>
          </div>
        )}

        {provider.reputation !== undefined &&
          provider.reputation !== null && (
            <div>
              <span>Reputation</span>
              <strong>{provider.reputation}</strong>
            </div>
          )}
      </div>

      {provider.tags?.length > 0 && (
        <div className="ti-tags">
          {provider.tags.map((tag, index) => (
            <span key={`${tag}-${index}`}>{tag}</span>
          ))}
        </div>
      )}

      {provider.detail_page && (
        <a
          className="ti-provider-link"
          href={provider.detail_page}
          target="_blank"
          rel="noopener noreferrer"
        >
          View provider report
          <ExternalLink size={14} />
        </a>
      )}
    </article>
  );
}

function ThreatIntelScanner() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleAnalyze = async (event) => {
    event.preventDefault();

    if (!url.trim()) {
      setError("Please enter a URL to investigate.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await analyzeThreatIntel(url.trim());
      setResult(data);

      if (!data.success) {
        setError(data.error || "URL analysis failed.");
      }
    } catch (err) {
      const message =
        err.response?.data?.error ||
        err.response?.data?.message ||
        err.message ||
        "Unable to communicate with the PhishGuard API.";

      setError(message);
    } finally {
      setLoading(false);
    }
  };

  const verdict = result
    ? verdictConfig[result.verdict] || verdictConfig.unknown
    : null;

  const VerdictIcon = verdict?.icon;

  return (
    <div className="scanner-page threat-intel-page">
      <div className="page-heading">
        <div>
          <p className="eyebrow">THREAT ANALYSIS MODULE</p>
          <h1>Threat Intelligence</h1>
          <p className="subtitle">
            Investigate URL reputation using multiple threat intelligence
            providers.
          </p>
        </div>

        <div className="ti-module-icon">
          <Radar size={30} />
        </div>
      </div>

      <section className="scanner-card">
        <div className="scanner-title">
          <Search size={22} color="#2dd4bf" />
          <h2>URL Investigation</h2>
        </div>

        <p className="scanner-description">
          Enter a URL to check its reputation against external threat
          intelligence databases.
        </p>

        <form onSubmit={handleAnalyze}>
          <label htmlFor="threat-url">
            URL to investigate
          </label>

          <div className="url-input-wrapper">
            <Search size={19} color="#94a3b8" />

            <input
              id="threat-url"
              type="text"
              placeholder="https://example.com"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              disabled={loading}
              autoComplete="url"
            />
          </div>

          <button
            type="submit"
            className="analyze-button"
            disabled={loading || !url.trim()}
          >
            {loading ? (
              <>
                <LoaderCircle size={18} className="spinner" />
                Investigating...
              </>
            ) : (
              <>
                <Radar size={18} />
                Analyze URL
              </>
            )}
          </button>
        </form>

        {error && (
          <div className="error-message" role="alert">
            <AlertTriangle size={19} />
            <span>{error}</span>
          </div>
        )}
      </section>

      <section className="ti-provider-section">
        <div className="ti-section-heading">
          <div>
            <h2>Intelligence Sources</h2>
            <p>External reputation providers</p>
          </div>

          <Activity size={22} color="#2dd4bf" />
        </div>

        <div className="ti-provider-grid">
          <div className="ti-source-card">
            <strong>URLhaus</strong>
            <span>Malware URL database</span>
            <small>API key required</small>
          </div>

          <div className="ti-source-card">
            <strong>PhishTank</strong>
            <span>Phishing URL verification</span>
            <small>API integration</small>
          </div>

          <div className="ti-source-card">
            <strong>VirusTotal</strong>
            <span>Multi-engine URL reputation</span>
            <small>Disabled by default</small>
          </div>
        </div>
      </section>

      {result && (
        <section className="result-card ti-result-card">
          <div className="result-header">
            <div>
              <div className="scanner-title">
                <ShieldCheck size={22} color="#2dd4bf" />
                <h2>Investigation Results</h2>
              </div>

              <p className="subtitle">
                Provider responses and aggregated assessment
              </p>
            </div>

            <span className="ti-result-count">
              {result.providers_checked ?? result.providers?.length ?? 0} providers
            </span>
          </div>

          {verdict && (
            <div className={`ti-verdict ${verdict.color}`}>
              <VerdictIcon size={35} />

              <div>
                <span>AGGREGATED VERDICT</span>
                <h2>{verdict.label}</h2>
                <p>{verdict.description}</p>
              </div>
            </div>
          )}

          <div className="ti-metrics">
            <div>
              <span>Malicious detections</span>
              <strong>{result.malicious_count ?? 0}</strong>
            </div>

            <div>
              <span>Suspicious entries</span>
              <strong>{result.suspicious_count ?? 0}</strong>
            </div>

            <div>
              <span>Providers checked</span>
              <strong>
                {result.providers_checked ?? result.providers?.length ?? 0}
              </strong>
            </div>
          </div>

          <div className="scanned-url">
            <strong>Investigated URL</strong>
            <p>{result.url}</p>
          </div>

          <div className="ti-provider-results">
            <h3>Provider Details</h3>

            {result.providers?.length > 0 ? (
              result.providers.map((provider, index) => (
                <ProviderCard
                  key={`${provider.provider}-${index}`}
                  provider={provider}
                />
              ))
            ) : (
              <p className="subtitle">
                No provider details available.
              </p>
            )}
          </div>

          <div className="ti-disclaimer">
            <AlertTriangle size={18} />
            <p>
              No detection does not guarantee that a URL is safe.
              Results depend on provider coverage, database freshness
              and API availability.
            </p>
          </div>
        </section>
      )}
    </div>
  );
}

export default ThreatIntelScanner;
