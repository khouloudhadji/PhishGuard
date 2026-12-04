
import { NavLink, Routes, Route } from "react-router-dom";

import {
  ShieldCheck,
  LayoutDashboard,
  Link as LinkIcon,
  Mail,
  History as HistoryIcon,
  Radar,
  Settings,
} from "lucide-react";

import Dashboard from "./pages/Dashboard";
import URLScanner from "./pages/URLScanner";
import EmailScanner from "./pages/EmailScanner";
import History from "./pages/History";
import ThreatIntelScanner from "./pages/ThreatIntelScanner";

function App() {
  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={30} />
          <span>PHISHGUARD</span>
        </div>

        <p className="nav-label">MAIN MENU</p>

        <nav>
          <NavLink to="/" end>
            <LayoutDashboard size={19} />
            Dashboard
          </NavLink>

          <NavLink to="/url-scanner">
            <LinkIcon size={19} />
            URL Scanner
          </NavLink>

          <NavLink to="/email-scanner">
            <Mail size={19} />
            Email Scanner
          </NavLink>

          <NavLink to="/threat-intel">
            <Radar size={19} />
            Threat Intelligence
          </NavLink>

          <NavLink to="/history">
            <HistoryIcon size={19} />
            Scan History
          </NavLink>
        </nav>

        <div className="sidebar-footer">
          <Settings size={18} />
          <span>PhishGuard v1.0</span>
        </div>
      </aside>

      <main className="main-content">
        <Routes>
          <Route path="/" element={<Dashboard />} />

          <Route
            path="/url-scanner"
            element={<URLScanner />}
          />

          <Route
            path="/email-scanner"
            element={<EmailScanner />}
          />

          <Route
            path="/threat-intel"
            element={<ThreatIntelScanner />}
          />

          <Route
            path="/history"
            element={<History />}
          />

          <Route
            path="*"
            element={<h1>404 - Page Not Found</h1>}
          />
        </Routes>
      </main>
    </div>
  );
}

export default App;
