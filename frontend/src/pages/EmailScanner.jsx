
import { useState } from "react";

import {
  Mail,
  Upload,
  FileText,
  ShieldAlert,
  ShieldCheck,
  LoaderCircle,
  AlertTriangle,
  CheckCircle,
  X,
  Download,
  FileJson,
} from "lucide-react";

import {
  analyzeEmail,
  downloadEmailReport,
} from "../services/api";


export default function EmailScanner() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [downloadingFormat, setDownloadingFormat] = useState("");
  const [error, setError] = useState("");
  const [downloadMessage, setDownloadMessage] = useState("");
  const [result, setResult] = useState(null);


  // Handle email file selection
  const handleFileChange = (event) => {
    const selectedFile = event.target.files?.[0];

    setError("");
    setDownloadMessage("");
    setResult(null);

    if (!selectedFile) return;

    if (!selectedFile.name.toLowerCase().endsWith(".eml")) {
      setFile(null);
      setError("Please upload a valid .eml file.");
      event.target.value = "";
      return;
    }

    if (selectedFile.size === 0) {
      setFile(null);
      setError("The selected file is empty.");
      event.target.value = "";
      return;
    }

    if (selectedFile.size > 2 * 1024 * 1024) {
      setFile(null);
      setError("Maximum file size is 2 MB.");
      event.target.value = "";
      return;
    }

    setFile(selectedFile);
  };


  // Analyze email
  const handleAnalyze = async () => {
    if (!file) {
      setError("Please select an email file first.");
      return;
    }

    setLoading(true);
    setError("");
    setDownloadMessage("");
    setResult(null);

    try {
      const response = await analyzeEmail(file);

      if (response.status !== "success") {
        throw new Error("Email analysis failed.");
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


  // Download PDF or JSON security report
  const handleDownloadReport = async (format) => {
    if (!file || !result) {
      setError("Please analyze an email before downloading a report.");
      return;
    }

    setDownloadingFormat(format);
    setError("");
    setDownloadMessage("");

    try {
      await downloadEmailReport(file, format);

      setDownloadMessage(
        `${format.toUpperCase()} report downloaded successfully.`
      );

    } catch (err) {
      setError(
        err.message ||
        "Unable to download the security report."
      );
    } finally {
      setDownloadingFormat("");
    }
  };


  // Risk information
  const score = result?.risk?.risk_score ?? 0;
  const level = result?.risk?.risk_level ?? "UNKNOWN";

  const riskColor =
    level === "HIGH"
      ? "#f87171"
      : level === "MEDIUM"
      ? "#fbbf24"
      : "#34d399";


  // Analysis results
  const headerIndicators =
    result?.header_analysis?.indicators ?? [];

  const urlResults =
    result?.url_analysis ?? [];


  return (
    <div className="scanner-page">

      {/* Page heading */}
      <div className="page-heading">
        <div>
          <p className="eyebrow">
            EMAIL THREAT INTELLIGENCE
          </p>

          <h1>Email Scanner</h1>

          <p className="subtitle">
            Inspect suspicious emails and identify potential phishing threats.
          </p>
        </div>

        <Mail size={38} color="#2dd4bf" />
      </div>


      {/* Upload section */}
      <section className="scanner-card">

        <div className="scanner-title">
          <Upload size={22} color="#2dd4bf" />
          <h2>Upload Email File</h2>
        </div>

        <p className="scanner-description">
          Select an email file in .eml format. Maximum size: 2 MB.
        </p>

        <label
          className="email-upload-area"
          htmlFor="email-file"
        >
          <Upload size={34} color="#2dd4bf" />

          <strong>
            Click to select an email file
          </strong>

          <span>
            Supported format: .eml
          </span>

          <input
            id="email-file"
            type="file"
            accept=".eml,message/rfc822"
            onChange={handleFileChange}
            disabled={loading || Boolean(downloadingFormat)}
          />
        </label>


        {/* Selected file */}
        {file && (
          <div className="selected-file">

            <FileText size={22} color="#2dd4bf" />

            <div>
              <strong>{file.name}</strong>

              <span>
                {(file.size / 1024).toFixed(2)} KB
              </span>
            </div>

            <button
              type="button"
              className="remove-file"
              onClick={() => {
                setFile(null);
                setResult(null);
                setError("");
                setDownloadMessage("");

                document.getElementById("email-file").value = "";
              }}
              disabled={loading || Boolean(downloadingFormat)}
              aria-label="Remove selected file"
            >
              <X size={18} />
            </button>

          </div>
        )}


        {/* Analyze button */}
        <button
          type="button"
          className="analyze-button"
          onClick={handleAnalyze}
          disabled={loading || Boolean(downloadingFormat) || !file}
        >
          {loading ? (
            <>
              <LoaderCircle
                className="spinner"
                size={19}
              />
              Analyzing Email...
            </>
          ) : (
            <>
              <ShieldCheck size={19} />
              Analyze Email
            </>
          )}
        </button>


        {/* Error message */}
        {error && (
          <div className="error-message">
            <AlertTriangle size={19} />
            {error}
          </div>
        )}

      </section>


      {/* Analysis results */}
      {result && (
        <>

          {/* Risk assessment */}
          <section className="result-card">

            <div className="result-header">
              <div>
                <p className="eyebrow">
                  EMAIL ANALYSIS REPORT
                </p>

                <h2>Security Assessment</h2>
              </div>

              <ShieldAlert
                size={30}
                color={riskColor}
              />
            </div>


            <div className="risk-summary">

              <div>
                <p className="subtitle">
                  Overall Risk Score
                </p>

                <h2 style={{ color: riskColor }}>
                  {score}
                  <span className="score-total">
                    {" "} / 100
                  </span>
                </h2>
              </div>

              <div
                className="risk-badge"
                style={{
                  color: riskColor,
                  borderColor: riskColor,
                }}
              >
                {level} RISK
              </div>

            </div>


            <div className="risk-progress">
              <div
                style={{
                  width: `${Math.min(Math.max(score, 0), 100)}%`,
                  background: riskColor,
                }}
              />
            </div>


            <div className="email-score-breakdown">

              <div>
                <span>URL Score</span>
                <strong>
                  {result.risk?.url_score ?? 0}
                </strong>
              </div>

              <div>
                <span>Header Score</span>
                <strong>
                  {result.risk?.header_score ?? 0}
                </strong>
              </div>

              <div>
                <span>Authentication Score</span>
                <strong>
                  {result.risk?.authentication_score ?? 0}
                </strong>
              </div>

            </div>

          </section>


          {/* Email information */}
          <section className="result-card">

            <h3 className="report-section-title">
              <Mail size={19} />
              Email Information
            </h3>

            {[
              ["From", result.email?.from],
              ["To", result.email?.to],
              ["Reply-To", result.email?.reply_to],
              ["Subject", result.email?.subject],
              ["Date", result.email?.date],
            ].map(([label, value]) => (
              <div
                className="email-detail"
                key={label}
              >
                <span>{label}</span>
                <strong>{value || "Not provided"}</strong>
              </div>
            ))}

          </section>


          {/* Header indicators */}
          <section className="result-card">

            <h3 className="report-section-title">
              <ShieldAlert size={19} />
              Header Security Indicators
            </h3>

            {headerIndicators.length > 0 ? (

              headerIndicators.map((indicator, index) => (
                <div
                  className="indicator"
                  key={`${indicator.code}-${index}`}
                >

                  <AlertTriangle
                    size={18}
                    color="#fbbf24"
                  />

                  <div className="indicator-content">
                    <strong>
                      {(indicator.code || "unknown").replaceAll("_", " ")}
                    </strong>

                    <p>
                      {indicator.description}
                    </p>
                  </div>

                  <span>
                    +{indicator.points}
                  </span>

                </div>
              ))

            ) : (

              <div className="safe-message">
                <CheckCircle
                  size={19}
                  color="#34d399"
                />

                No header risk indicators detected.
              </div>

            )}

          </section>


          {/* URL analysis */}
          <section className="result-card">

            <h3 className="report-section-title">
              <FileText size={19} />
              Extracted URL Analysis ({urlResults.length})
            </h3>

            {urlResults.length > 0 ? (

              urlResults.map((item, index) => (
                <div
                  className="indicator"
                  key={`${item.url}-${index}`}
                >

                  {item.status === "analyzed" ? (
                    <CheckCircle
                      size={18}
                      color="#34d399"
                    />
                  ) : (
                    <AlertTriangle
                      size={18}
                      color="#f87171"
                    />
                  )}

                  <div className="indicator-content">

                    <strong>{item.url}</strong>

                    {item.status === "analyzed" ? (
                      <p>
                        Risk: {item.analysis?.risk?.risk_score ?? "N/A"}/100
                        {" — "}
                        {item.analysis?.risk?.risk_level ?? "UNKNOWN"}
                      </p>
                    ) : (
                      <p>
                        {item.error || "URL analysis failed."}
                      </p>
                    )}

                  </div>

                </div>
              ))

            ) : (

              <div className="safe-message">
                No URLs were extracted from this email.
              </div>

            )}

          </section>


          {/* Security report downloads */}
          <section className="result-card">

            <h3 className="report-section-title">
              <Download size={19} />
              Export Security Report
            </h3>

            <p className="scanner-description">
              Download the complete email security analysis.
            </p>


            <div className="report-download-actions">

              {/* PDF download */}
              <button
                type="button"
                className="analyze-button"
                onClick={() => handleDownloadReport("pdf")}
                disabled={Boolean(downloadingFormat)}
              >

                {downloadingFormat === "pdf" ? (
                  <>
                    <LoaderCircle
                      className="spinner"
                      size={19}
                    />
                    Generating PDF...
                  </>
                ) : (
                  <>
                    <FileText size={19} />
                    Download PDF
                  </>
                )}

              </button>


              {/* JSON download */}
              <button
                type="button"
                className="analyze-button"
                onClick={() => handleDownloadReport("json")}
                disabled={Boolean(downloadingFormat)}
              >

                {downloadingFormat === "json" ? (
                  <>
                    <LoaderCircle
                      className="spinner"
                      size={19}
                    />
                    Generating JSON...
                  </>
                ) : (
                  <>
                    <FileJson size={19} />
                    Download JSON
                  </>
                )}

              </button>

            </div>


            {/* Download success message */}
            {downloadMessage && (
              <div className="safe-message">
                <CheckCircle
                  size={19}
                  color="#34d399"
                />

                {downloadMessage}
              </div>
            )}

          </section>

        </>
      )}

    </div>
  );
}
