# PhishGuard
<<<<<<< HEAD

### Intelligent Phishing Detection & Threat Intelligence Platform

PhishGuard is a web-based cybersecurity application designed to support phishing investigations through URL analysis, email security inspection, heuristic risk scoring, and external threat intelligence enrichment.

The platform combines a Flask REST API with a React dashboard to provide an accessible interface for analyzing suspicious URLs and email messages.

## Key Features

### URL Analysis
- Detect IP-based URLs.
- Identify Punycode domains.
- Detect known URL-shortening services.
- Identify suspicious keywords and unusually long URLs.
- Inspect subdomain characteristics.
- Calculate a heuristic risk score and classification.

### Email Security Analysis
- Parse email headers and message content.
- Extract and analyze URLs embedded in emails.
- Detect sender and Reply-To mismatches.
- Evaluate SPF, DKIM, and DMARC authentication information.

### Threat Intelligence
Integrate external threat intelligence providers:
- **VirusTotal**
- **URLhaus**
- **PhishTank**

Provider results are used to enrich URL investigations. Provider availability and detection results are presented separately; absence of a detection does not guarantee that a URL is safe.

### Risk Assessment
- Calculate risk scores from suspicious URL indicators.
- Present risk classifications and detected indicators.
- Combine local analysis with threat intelligence results.

### Investigation History and Reports
- Store and review previous analyses.
- Delete individual history entries.
- Generate email security reports in PDF and JSON formats.

## Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python 3.12, Flask |
| Frontend | React, Vite, JavaScript |
| API communication | Axios, REST API |
| Database | SQLite |
| Email authentication | SPF, DKIM, DMARC |
| Threat Intelligence | VirusTotal, URLhaus, PhishTank |
| Testing | pytest |
| PDF reports | ReportLab |

## Architecture

```text
PhishGuard/
├── backend/
│   ├── app/
│   │   ├── analyzers/
│   │   ├── engine/
│   │   ├── reports/
│   │   ├── routes/
│   │   ├── threat_intel/
│   │   │   └── providers/
│   │   ├── utils/
│   │   ├── database.py
│   │   └── __init__.py
│   ├── tests/
│   ├── .env.example
│   ├── requirements.txt
│   └── run.py
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── assets/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
│
├── .gitignore
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/khouloudhadji/PhishGuard.git
cd PhishGuard
```

### 2. Configure the backend

```powershell
cd backend

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
```

Create your local environment configuration:

```powershell
Copy-Item .env.example .env
```

Edit `backend/.env` and add your own API credentials where available:

```env
URLHAUS_AUTH_KEY=
PHISHTANK_APP_KEY=
VIRUSTOTAL_API_KEY=
VIRUSTOTAL_ENABLED=false
```

Do not commit your `.env` file or expose API credentials.

Start the backend:

```powershell
python run.py
```

The Flask API runs locally at:

`http://127.0.0.1:5000`

### 3. Configure the frontend

Open a second terminal:

```powershell
cd frontend

npm install
```

Create the local frontend configuration:

```powershell
Copy-Item .env.example .env
```

The default local API configuration is:

```env
VITE_API_BASE_URL=http://127.0.0.1:5000
```

Start the React development server:

```powershell
npm run dev
```

Vite displays the local frontend URL in the terminal.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/analyze/url` | Analyze a URL |
| POST | `/api/analyze/email` | Analyze an email file |
| POST | `/api/analyze/threat-intel` | Enrich a URL with threat intelligence |
| GET | `/api/history` | Retrieve analysis history |
| DELETE | `/api/history/<id>` | Delete a history entry |
| POST | `/api/reports/email/pdf` | Generate a PDF report |
| POST | `/api/reports/email/json` | Generate a JSON report |

## Testing

Run the backend test suite:

```powershell
cd backend
python -m pytest -v
```

**Current test status:** 57 tests passed.

Build the frontend for production:

```powershell
cd frontend
npm run build
```

The frontend production build has been successfully verified.

## Security and Limitations

- URL analysis uses local heuristics and configured threat intelligence providers.
- Threat intelligence providers may be unavailable, rate-limited, or unconfigured.
- A result with no detection is not proof that a URL is harmless.
- API credentials must remain in local environment files.
- PhishGuard is an investigation support tool, not a substitute for a complete security assessment.

## Screenshots

Screenshots of the application dashboard and analysis pages can be added here.

## Author

**Khouloud Hajji**

Software Development | Cybersecurity

GitHub: [@khouloudhadji](https://github.com/khouloudhadji)

## License

No license has been selected yet. All rights are reserved by the author unless a license is added to this repository.
=======
Intelligent Phishing Detection &amp; Threat Intelligence Platform
>>>>>>> 817716142b8c92b12d40b1612bce541d9dcc788d
