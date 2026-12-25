import React, { useEffect, useMemo, useRef, useState } from "react";
import AuthModal from "./components/AuthModal.jsx";
import ClaimDrawer from "./components/ClaimDrawer.jsx";
import { BarList, DonutChart } from "./components/Charts.jsx";
import {
  OutcomeBadge,
  downloadText,
  fmtMoney,
  friendlyRule,
  makeIdempotencyKey,
  sanitizeCsvFormula,
} from "./utils.jsx";

function useDebounce(value, delayMs = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(t);
  }, [value, delayMs]);
  return debounced;
}

function SkeletonDashboard() {
  return (
    <div aria-busy="true" aria-label="Loading claims summary">
      <div className="skel skel-hero" />
      <div className="kpi-grid">
        <div className="skel skel-kpi" />
        <div className="skel skel-kpi" />
        <div className="skel skel-kpi" />
        <div className="skel skel-kpi" />
      </div>
      <div className="grid-2">
        <div className="skel skel-card" />
        <div className="skel skel-card" />
      </div>
    </div>
  );
}

const PAGE_META = {
  overview: [
    "Summary",
    "See how this batch of parcel claims was decided and what needs your attention first.",
    "Review Open Claims →",
    "queue",
  ],
  queue: [
    "Open Claims",
    "Click any claim to read the cleaned customer message, see why it got that outcome, and leave a note.",
    "Check a New File →",
    "sandbox",
  ],
  history: [
    "Past Mistakes",
    "We checked 140 older claims against the written rules so we do not repeat past errors.",
    "Check a New File →",
    "sandbox",
  ],
  sandbox: [
    "Check a New File",
    "Upload any claims spreadsheet in the same layout to check it safely.",
    "Back to Summary",
    "overview",
  ],
};

export default function App() {
  const [activeTab, setActiveTab] = useState("overview");
  const [data, setData] = useState(null);
  const [reviews, setReviews] = useState({});
  const [user, setUser] = useState(null);
  const [authRequired, setAuthRequired] = useState(true);
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  // Queue filters, debounced search & pagination
  const [search, setSearch] = useState("");
  const debouncedSearch = useDebounce(search, 300);
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [basisFilter, setBasisFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("needs_first");
  const [queuePage, setQueuePage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [selectedClaim, setSelectedClaim] = useState(null);

  // History filters & pagination
  const [historyStaff, setHistoryStaff] = useState("ALL");
  const [historyIssue, setHistoryIssue] = useState("ALL");
  const [historyPage, setHistoryPage] = useState(1);

  // Sandbox state
  const [sandboxCsv, setSandboxCsv] = useState("");
  const [sandboxFilename, setSandboxFilename] = useState("upload.csv");
  const [sandboxRunning, setSandboxRunning] = useState(false);
  const sandboxRunRef = useRef(0);
  const [sandboxMode, setSandboxMode] = useState("keyword");
  const [sandboxDate, setSandboxDate] = useState("2026-11-16");
  const [sandboxStatus, setSandboxStatus] = useState({ cls: "hidden", text: "" });
  const [sandboxResult, setSandboxResult] = useState(null);

  async function loadDashboardData() {
    const resp = await fetch("/api/dashboard");
    if (resp.status === 401) {
      setShowAuthModal(true);
      setLoading(false);
      return;
    }
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const payload = await resp.json();
    setData(payload);
    setReviews(payload.reviews || {});
    setLoadError("");
    setLoading(false);
  }

  async function checkAuthAndLoad() {
    try {
      const meResp = await fetch("/api/auth/me");
      const me = await meResp.json();
      setAuthRequired(!!me.auth_required);
      if (me.authenticated) {
        setUser(me.user);
        setShowAuthModal(false);
        await loadDashboardData();
      } else {
        setLoading(false);
        setShowAuthModal(true);
      }
    } catch {
      setLoading(false);
      setLoadError(
        "Could not connect to the helper server. Please start it with serve_dashboard.py and refresh this page."
      );
    }
  }

  useEffect(() => {
    checkAuthAndLoad();
  }, []);

  async function handleAuthenticated(loggedInUser) {
    setUser(loggedInUser);
    setShowAuthModal(false);
    setLoading(true);
    await loadDashboardData();
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    setData(null);
    setSelectedClaim(null);
    setSandboxResult(null);
    setSandboxStatus({ cls: "hidden", text: "" });
    setActiveTab("overview");
    setShowAuthModal(true);
  }

  const claims = data?.claims || [];
  const summary = data?.summary || {};
  const cost = summary.usage ? `$${summary.usage.estimated_cost_usd.toFixed(4)}` : "$0";

  // Overview aggregates
  const overviewStats = useMemo(() => {
    const counts = { APPROVE: 0, DENY: 0, ESCALATE: 0 };
    let totalPayout = 0;
    const escReasons = {};
    for (const c of claims) {
      counts[c.decision] = (counts[c.decision] || 0) + 1;
      if (c.decision === "APPROVE") totalPayout += Number(c.payout_amount || 0);
      if (c.decision === "ESCALATE") {
        const lbl = friendlyRule(c.policy_basis);
        escReasons[lbl] = (escReasons[lbl] || 0) + 1;
      }
    }
    const autoCount = counts.APPROVE + counts.DENY;
    const autoPct = claims.length ? ((100 * autoCount) / claims.length).toFixed(1) : "0";
    const escPct = claims.length ? ((100 * counts.ESCALATE) / claims.length).toFixed(1) : "0";
    return {
      counts,
      totalPayout,
      autoCount,
      autoPct,
      escPct,
      escEntries: Object.entries(escReasons).sort((a, b) => b[1] - a[1]),
    };
  }, [claims]);

  const ruleOptions = useMemo(
    () => [...new Set(claims.map((c) => c.policy_basis))].sort(),
    [claims]
  );

  const filteredClaims = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const list = claims.filter((c) => {
      if (decisionFilter !== "ALL" && c.decision !== decisionFilter) return false;
      if (basisFilter !== "ALL" && c.policy_basis !== basisFilter) return false;
      if (q) {
        const hay = `${c.claim_id} ${c.policy_basis} ${friendlyRule(c.policy_basis)} ${c.reason} ${c.masked_claim_text}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const priority = { ESCALATE: 0, DENY: 1, APPROVE: 2 };
    list.sort((a, b) => {
      if (sortBy === "payout_desc") return Number(b.payout_amount) - Number(a.payout_amount);
      if (sortBy === "claim_id_asc") return a.claim_id.localeCompare(b.claim_id);
      return (priority[a.decision] ?? 3) - (priority[b.decision] ?? 3) || a.claim_id.localeCompare(b.claim_id);
    });
    return list;
  }, [claims, debouncedSearch, decisionFilter, basisFilter, sortBy]);

  useEffect(() => {
    setQueuePage(1);
  }, [debouncedSearch, decisionFilter, basisFilter, sortBy, pageSize]);

  const queueTotalPages = Math.max(1, Math.ceil(filteredClaims.length / pageSize));
  const safeQueuePage = Math.min(queuePage, queueTotalPages);
  const pagedClaims = useMemo(() => {
    const start = (safeQueuePage - 1) * pageSize;
    return filteredClaims.slice(start, start + pageSize);
  }, [filteredClaims, safeQueuePage, pageSize]);

  const historyDiscrepancies = data?.history_discrepancies || [];
  const historyAudit = data?.evaluation?.history_audit;
  const staffOptions = useMemo(
    () => [...new Set(historyDiscrepancies.map((r) => r.handler))].sort(),
    [historyDiscrepancies]
  );
  const filteredHistory = useMemo(
    () =>
      historyDiscrepancies.filter((r) => {
        if (historyStaff !== "ALL" && r.handler !== historyStaff) return false;
        if (historyIssue !== "ALL" && r.issue !== historyIssue) return false;
        return true;
      }),
    [historyDiscrepancies, historyStaff, historyIssue]
  );
  useEffect(() => {
    setHistoryPage(1);
  }, [historyStaff, historyIssue]);
  const historyTotalPages = Math.max(1, Math.ceil(filteredHistory.length / 15));
  const safeHistoryPage = Math.min(historyPage, historyTotalPages);
  const pagedHistory = useMemo(() => {
    const start = (safeHistoryPage - 1) * 15;
    return filteredHistory.slice(start, start + 15);
  }, [filteredHistory, safeHistoryPage]);

  function exportRowsWithNotes(sourceRows, filename) {
    const rows = [["claim_id", "decision", "payout_amount", "policy_basis", "reason", "handler_note"]];
    const q = (v) => `"${sanitizeCsvFormula(v).replace(/"/g, '""')}"`;
    sourceRows.forEach((c) => {
      const rev = reviews[c.claim_id] || {};
      const finalDec = rev.overrideDecision || c.decision;
      rows.push([
        q(c.claim_id),
        q(finalDec),
        q(finalDec === "APPROVE" ? c.payout_amount : "0"),
        q(c.policy_basis),
        q(c.reason),
        q(rev.note || ""),
      ]);
    });
    downloadText(rows.map((r) => r.join(",")).join("\n"), filename, "text/csv;charset=utf-8");
  }

  function exportReviewedCsv() {
    exportRowsWithNotes(claims, "claims_with_notes.csv");
  }

  async function runSandbox() {
    if (sandboxRunning) return;
    if (!sandboxCsv.trim()) {
      setSandboxStatus({
        cls: "banner banner-error",
        text: "Please choose a .csv file (or paste rows below) before clicking Check Claims.",
      });
      return;
    }
    const runToken = ++sandboxRunRef.current;
    setSandboxRunning(true);
    setSandboxStatus({
      cls: "banner",
      text:
        sandboxMode === "gemini"
          ? "Starting Smart AI check (private details removed first)..."
          : "Starting Quick offline check...",
    });
    setSandboxResult(null);

    try {
      const resp = await fetch("/api/jobs/run", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": makeIdempotencyKey("job"),
        },
        body: JSON.stringify({
          filename: sandboxFilename || "upload.csv",
          csv_text: sandboxCsv,
          mode: sandboxMode,
          decision_date: sandboxDate,
        }),
      });
      if (resp.status === 404) {
        // Fallback for single-endpoint / older server instances
        const syncResp = await fetch("/api/run", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Idempotency-Key": makeIdempotencyKey("run"),
          },
          body: JSON.stringify({
            filename: sandboxFilename || "upload.csv",
            csv_text: sandboxCsv,
            mode: sandboxMode,
            decision_date: sandboxDate,
          }),
        });
        const syncData = await syncResp.json();
        if (sandboxRunRef.current !== runToken) return;
        if (!syncResp.ok) throw new Error(syncData.error || "Could not check that file.");
        setSandboxResult(syncData);
        const n = syncData.summary.claims_processed;
        setSandboxStatus({
          cls: "banner banner-ok",
          text: `Done! Checked ${n} claim${n === 1 ? "" : "s"}. Review the summary below or download your results.`,
        });
        return;
      }

      const startData = await resp.json();
      if (!resp.ok) throw new Error(startData.error || "Could not queue that file.");

      const jobId = startData.job_id;
      let finalResult = null;
      for (let attempt = 0; attempt < 300; attempt++) {
        if (sandboxRunRef.current !== runToken) return;
        await new Promise((r) => setTimeout(r, attempt < 5 ? 250 : 1000));
        if (sandboxRunRef.current !== runToken) return;
        const jobResp = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`);
        const job = await jobResp.json();
        if (!jobResp.ok) throw new Error(job.error || "Lost track of background job.");
        if (job.progress && job.progress.total > 0) {
          setSandboxStatus({
            cls: "banner",
            text: `Checking claim ${job.progress.done} of ${job.progress.total}...`,
          });
        }
        if (job.status === "COMPLETED") {
          finalResult = job.result;
          break;
        }
        if (job.status === "FAILED") {
          throw new Error(job.error || "Job failed.");
        }
      }
      if (sandboxRunRef.current !== runToken) return;
      if (!finalResult) throw new Error("Timed out waiting for background job.");

      setSandboxResult(finalResult);
      const n = finalResult.summary.claims_processed;
      setSandboxStatus({
        cls: "banner banner-ok",
        text: `Done! Checked ${n} claim${n === 1 ? "" : "s"}. Review the summary below or download your results.`,
      });
    } catch (err) {
      if (sandboxRunRef.current !== runToken) return;
      setSandboxStatus({ cls: "banner banner-error", text: `Could not finish: ${err.message}` });
    } finally {
      if (sandboxRunRef.current === runToken) {
        setSandboxRunning(false);
      }
    }
  }

  const [pageTitle, pageSub, ctaLabel, nextTab] = PAGE_META[activeTab] || ["", "", "", "overview"];
  const roleWord = user ? (user.role === "admin" ? "Admin" : user.role === "approver" ? "Approver" : "Staff") : "";

  if (showAuthModal && !user) {
    return <AuthModal visible={true} onAuthenticated={handleAuthenticated} />;
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Main menu">
        <div className="brand">
          <img
            src="/northline-mark.webp"
            alt="Northline logo"
            width="36"
            height="36"
            loading="lazy"
            decoding="async"
            className="brand-img"
          />
          <div>
            <div className="brand-title">Northline Claims</div>
            <div className="brand-sub">Easy review dashboard</div>
          </div>
        </div>

        <nav className="nav" aria-label="Pages">
          {[
            ["overview", "⌂", "Summary"],
            ["queue", "▤", "Open Claims", claims.length],
            ["history", "⚑", "Past Mistakes"],
            ["sandbox", "↑", "Check a New File"],
          ].map(([id, icon, label, badge]) => (
            <button
              key={id}
              className={`nav-item ${activeTab === id ? "active" : ""}`}
              onClick={() => setActiveTab(id)}
            >
              <span className="nav-icon" aria-hidden="true">
                {icon}
              </span>
              <span>{label}</span>
              {badge !== undefined && <span className="nav-badge">{badge}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div
            className="privacy-pill"
            title="Customer names, phone numbers, and emails are removed before viewing or sending to AI."
          >
            <span aria-hidden="true">✓</span>
            <span>Private details hidden</span>
          </div>
          {user && (
            <div className="user-row">
              <span className="sidebar-meta">
                {user.username} · {roleWord}
              </span>
              <button className="btn-logout" onClick={handleLogout}>
                Sign out
              </button>
            </div>
          )}
          <div className="sidebar-meta">AI cost this batch: {cost}</div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>{pageTitle}</h1>
            <p className="subtitle">{pageSub}</p>
          </div>
          <div className="topbar-actions">
            <a
              className="btn btn-secondary"
              href="/api/download/decisions.csv"
              download="decisions.csv"
              title="Download the full spreadsheet of decisions"
            >
              ↓ Download results
            </a>
            <button className="btn btn-primary" onClick={() => setActiveTab(nextTab)}>
              {ctaLabel}
            </button>
          </div>
        </header>

        {loading && <SkeletonDashboard />}
        {loadError && (
          <div className="banner banner-error" role="alert">
            {loadError}
          </div>
        )}

        {/* 1. SUMMARY */}
        {activeTab === "overview" && data && (
          <section className="tab-panel active">
            <div className="hero-card">
              <div className="hero-icon" aria-hidden="true">
                !
              </div>
              <div>
                <div className="hero-title">Why we cannot auto-decide 95% of claims right now</div>
                <div className="hero-body">
                  Company rules require a real person to check{" "}
                  <strong>
                    {overviewStats.counts.ESCALATE} of {claims.length} claims ({overviewStats.escPct}%)
                  </strong>{" "}
                  (payouts above $500, missing photos, disputed deliveries, trick messages, and food/flowers with missing rules). So the highest safe automatic rate on this batch is{" "}
                  <strong>{overviewStats.autoPct}%</strong>.
                </div>
              </div>
            </div>

            <div className="kpi-grid">
              {[
                {
                  label: "Ready to Pay",
                  value: overviewStats.counts.APPROVE,
                  cls: "kpi-approve",
                  icon: "✓",
                  sub: `${fmtMoney(overviewStats.totalPayout)} total payout`,
                },
                {
                  label: "Needs a Person",
                  value: overviewStats.counts.ESCALATE,
                  cls: "kpi-escalate",
                  icon: "!",
                  sub: `${overviewStats.escPct}% held by company rules`,
                },
                {
                  label: "Declined",
                  value: overviewStats.counts.DENY,
                  cls: "kpi-deny",
                  icon: "✕",
                  sub: "Late, duplicate, or weak packing",
                },
                {
                  label: "Handled Automatically",
                  value: `${overviewStats.autoPct}%`,
                  cls: "",
                  icon: "⚡",
                  sub: `${overviewStats.autoCount} of ${claims.length} claims`,
                },
              ].map((k) => (
                <div className="kpi-card" key={k.label}>
                  <div className="kpi-top">
                    <span className="kpi-label">{k.label}</span>
                    <span aria-hidden="true">{k.icon}</span>
                  </div>
                  <div className={`kpi-value ${k.cls}`}>{k.value}</div>
                  <div className="kpi-sub">{k.sub}</div>
                </div>
              ))}
            </div>

            <div className="grid-2">
              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>How open claims are split</h2>
                    <p className="card-desc">Every claim gets one clear outcome based on company rules.</p>
                  </div>
                  <span className="chip">{claims.length} claims</span>
                </div>
                <div className="chart-box">
                  <DonutChart counts={overviewStats.counts} total={claims.length} />
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>Why some claims need a person</h2>
                    <p className="card-desc">Company rules do not allow automatic decisions in these cases.</p>
                  </div>
                  <span className="chip chip-warn">{overviewStats.counts.ESCALATE} claims</span>
                </div>
                <div className="chart-box">
                  <BarList entries={overviewStats.escEntries} maxVal={overviewStats.counts.ESCALATE || 1} color="#d97706" />
                </div>
              </div>
            </div>

            <div className="grid-2">
              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>Automatic vs. Goal</h2>
                    <p className="card-desc">Safe automation rate compared with the 95% request.</p>
                  </div>
                  <span className="chip">Honest ceiling</span>
                </div>
                <div className="chart-box">
                  <div className="goal-meter" style={{ marginTop: 28 }}>
                    <div className="goal-marker" style={{ left: "95%" }}>
                      <div className="goal-marker-label">Requested goal: 95%</div>
                    </div>
                    <div className="goal-track" role="img" aria-label={`${overviewStats.autoPct} percent automatic`}>
                      <div style={{ width: `${overviewStats.autoPct}%`, background: "#059669" }} />
                      <div style={{ width: `${overviewStats.escPct}%`, background: "#d97706" }} />
                    </div>
                  </div>
                  <div className="goal-legend">
                    <span>
                      <strong style={{ color: "#065f46" }}>■ {overviewStats.autoPct}%</strong> Handled automatically ({overviewStats.autoCount})
                    </span>
                    <span>
                      <strong style={{ color: "#92400e" }}>■ {overviewStats.escPct}%</strong> Held for a person ({overviewStats.counts.ESCALATE})
                    </span>
                  </div>
                  <p className="card-note">
                    Ask customers to attach a photo for hidden damage and send over the missing food/flowers rules to safely automate more claims.
                  </p>
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>Past decisions by staff member</h2>
                    <p className="card-desc">One person approved every single claim, which is why we did not copy old habits.</p>
                  </div>
                  <span
                    className="chip chip-warn"
                    title={historyAudit ? `Statistical test (Fisher's exact): p = ${historyAudit.hnd07_vs_others_fisher_p.toFixed(4)}` : ""}
                  >
                    {historyAudit && historyAudit.hnd07_vs_others_fisher_p < 0.01 ? "Unlikely by chance" : "Normal range"}
                  </span>
                </div>
                <div className="chart-box">
                  {historyAudit?.handler_stats &&
                    Object.entries(historyAudit.handler_stats)
                      .sort()
                      .map(([h, s]) => {
                        const appW = (100 * s.approve) / s.total;
                        const denyW = (100 * s.deny) / s.total;
                        return (
                          <div className="bar-row" key={h}>
                            <div className="bar-meta">
                              <span className="bar-label">
                                {h}{" "}
                                {h === "HND-07" && <span className="badge badge-ESCALATE">! Never declined</span>}
                              </span>
                              <span className="bar-num">
                                ✓ {s.approve} paid · ✕ {s.deny} declined
                              </span>
                            </div>
                            <div className="bar-track">
                              <div style={{ width: `${appW}%`, background: h === "HND-07" ? "#d97706" : "#059669" }} />
                              <div style={{ width: `${denyW}%`, background: "#dc2626" }} />
                            </div>
                          </div>
                        );
                      })}
                </div>
              </div>
            </div>
          </section>
        )}

        {/* 2. OPEN CLAIMS */}
        {activeTab === "queue" && data && (
          <section className="tab-panel active">
            <div className="guide-strip">
              <span aria-hidden="true">i</span>
              <span>
                <strong>Tip:</strong> Click any row to see the customer's note (with private details removed), why the decision was made, and add your own review note.
              </span>
            </div>

            <div className="card">
              <div className="toolbar">
                <label className="sr-only" htmlFor="queue-search">
                  Search claims
                </label>
                <input
                  id="queue-search"
                  type="search"
                  className="input"
                  placeholder="Search by claim number, reason, or words in the note..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />

                <div className="segmented" role="group" aria-label="Filter by outcome">
                  {[
                    ["ALL", "All"],
                    ["APPROVE", "✓ Pay"],
                    ["DENY", "✕ Decline"],
                    ["ESCALATE", "! Needs a Person"],
                  ].map(([val, lbl]) => (
                    <button
                      key={val}
                      className={`seg ${decisionFilter === val ? "active" : ""}`}
                      onClick={() => setDecisionFilter(val)}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                <select className="select" aria-label="Filter by rule" value={basisFilter} onChange={(e) => setBasisFilter(e.target.value)}>
                  <option value="ALL">All rules</option>
                  {ruleOptions.map((b) => (
                    <option key={b} value={b}>
                      {friendlyRule(b)}
                    </option>
                  ))}
                </select>

                <select className="select" aria-label="Sort claims" value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
                  <option value="needs_first">Needs a Person first</option>
                  <option value="claim_id_asc">Claim number (A–Z)</option>
                  <option value="payout_desc">Highest payout first</option>
                </select>
              </div>

              <div className="queue-meta">
                <span>
                  Showing <strong>{filteredClaims.length}</strong> of <strong>{claims.length}</strong> claims
                </span>
                <button className="btn-link" onClick={exportReviewedCsv}>
                  Export with my notes (.csv)
                </button>
              </div>

              {pagedClaims.length > 0 ? (
                <>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Claim #</th>
                          <th>Outcome</th>
                          <th className="num">Payout</th>
                          <th>Why this decision</th>
                          <th>Rule used</th>
                          <th>Your note</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pagedClaims.map((c) => {
                          const rev = reviews[c.claim_id];
                          return (
                            <tr key={c.claim_id} className="clickable" onClick={() => setSelectedClaim(c)}>
                              <td className="mono">
                                <strong>{c.claim_id}</strong>
                              </td>
                              <td>
                                <OutcomeBadge decision={c.decision} />
                              </td>
                              <td className="num">
                                <strong>{c.decision === "APPROVE" ? fmtMoney(c.payout_amount) : "$0"}</strong>
                              </td>
                              <td>{c.reason}</td>
                              <td>
                                <span className="chip">{friendlyRule(c.policy_basis)}</span>
                              </td>
                              <td>
                                {rev?.overrideDecision ? (
                                  <OutcomeBadge decision={rev.overrideDecision} />
                                ) : rev?.note ? (
                                  <span className="badge badge-neutral">Saved note</span>
                                ) : (
                                  <span style={{ color: "var(--text-subtle)", fontSize: 13 }}>Add note</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <div className="pager">
                    <span>
                      Page <strong>{safeQueuePage}</strong> of <strong>{queueTotalPages}</strong>
                    </span>
                    <div className="pager-controls">
                      <select
                        className="select"
                        aria-label="Rows per page"
                        value={pageSize}
                        onChange={(e) => setPageSize(Number(e.target.value))}
                      >
                        <option value={10}>10 / page</option>
                        <option value={15}>15 / page</option>
                        <option value={30}>30 / page</option>
                      </select>
                      <button
                        className="btn btn-secondary"
                        disabled={safeQueuePage <= 1}
                        onClick={() => setQueuePage((p) => Math.max(1, p - 1))}
                      >
                        ← Prev
                      </button>
                      <button
                        className="btn btn-secondary"
                        disabled={safeQueuePage >= queueTotalPages}
                        onClick={() => setQueuePage((p) => Math.min(queueTotalPages, p + 1))}
                      >
                        Next →
                      </button>
                    </div>
                  </div>
                </>
              ) : (
                <div className="empty-state">
                  <div className="empty-title">No claims match your search</div>
                  <p>
                    Try clearing the search box or switching the filter back to <strong>All</strong>.
                  </p>
                  <button
                    className="btn btn-secondary"
                    onClick={() => {
                      setSearch("");
                      setDecisionFilter("ALL");
                      setBasisFilter("ALL");
                    }}
                  >
                    Show all claims
                  </button>
                </div>
              )}
            </div>
          </section>
        )}

        {/* 3. PAST MISTAKES */}
        {activeTab === "history" && data && historyAudit && (
          <section className="tab-panel active">
            <div className="hero-card hero-info">
              <div className="hero-icon" aria-hidden="true">
                i
              </div>
              <div>
                <div className="hero-title">Why we should not copy past decisions</div>
                <div className="hero-body">
                  We checked all 140 closed claims against the written rules. <strong>{historyAudit.total_discrepancies} claims broke the rules</strong> — mostly because one staff member (<strong>HND-07</strong>) approved 59 out of 59 claims and skipped payout caps.
                </div>
              </div>
            </div>

            <div className="kpi-grid">
              {[
                {
                  label: "Past Rule Breaks",
                  value: `${historyAudit.total_discrepancies} of ${historyAudit.rows}`,
                  cls: "kpi-escalate",
                  sub: `${historyAudit.decision_mismatches} wrong decisions · ${historyAudit.payout_only_mismatches} overpaid`,
                },
                {
                  label: "By HND-07 Alone",
                  value: historyAudit.discrepancies_by_handler?.["HND-07"] ?? 0,
                  cls: "kpi-deny",
                  sub: "Approved 59 out of 59 claims",
                },
                {
                  label: "Paid Over Limit",
                  value: fmtMoney(historyAudit.overpayment_on_valid_approvals_usd),
                  cls: "kpi-deny",
                  sub: "Above the $20/kg cap",
                },
                {
                  label: "Paid Wrongly",
                  value: fmtMoney(historyAudit.paid_on_non_approvable_usd),
                  cls: "kpi-deny",
                  sub: "Should have been declined or held",
                },
              ].map((k) => (
                <div className="kpi-card" key={k.label}>
                  <div className="kpi-label">{k.label}</div>
                  <div className={`kpi-value ${k.cls}`}>{k.value}</div>
                  <div className="kpi-sub">{k.sub}</div>
                </div>
              ))}
            </div>

            <div className="grid-2">
              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>Where the past error dollars went</h2>
                    <p className="card-desc">Total money paid outside the written rules.</p>
                  </div>
                </div>
                <div className="chart-box">
                  <BarList
                    entries={[
                      ["Paid on claims that should not be paid", historyAudit.paid_on_non_approvable_usd, "#dc2626", fmtMoney(historyAudit.paid_on_non_approvable_usd)],
                      ["Paid above the weight limit", historyAudit.overpayment_on_valid_approvals_usd, "#d97706", fmtMoney(historyAudit.overpayment_on_valid_approvals_usd)],
                    ]}
                    maxVal={Math.max(historyAudit.paid_on_non_approvable_usd, historyAudit.overpayment_on_valid_approvals_usd, 1)}
                    color="#dc2626"
                  />
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <div>
                    <h2>Rule breaks by staff member</h2>
                    <p className="card-desc">HND-07 accounted for 21 of the 25 mistakes.</p>
                  </div>
                </div>
                <div className="chart-box">
                  {(() => {
                    const entries = Object.entries(historyAudit.handler_stats || {})
                      .map(([h]) => [h, historyAudit.discrepancies_by_handler?.[h] || 0, h === "HND-07" ? "#dc2626" : "#64748b"])
                      .sort((a, b) => b[1] - a[1]);
                    return <BarList entries={entries} maxVal={Math.max(...entries.map((x) => x[1]), 1)} color="#dc2626" unit="mistake" />;
                  })()}
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h2>List of past rule breaks</h2>
                  <p className="card-desc">Compare what was paid with what the written rules say.</p>
                </div>
                <div className="toolbar-inline">
                  <select className="select" aria-label="Filter by staff member" value={historyStaff} onChange={(e) => setHistoryStaff(e.target.value)}>
                    <option value="ALL">All staff</option>
                    {staffOptions.map((h) => (
                      <option key={h} value={h}>
                        {h}
                      </option>
                    ))}
                  </select>
                  <select className="select" aria-label="Filter by problem type" value={historyIssue} onChange={(e) => setHistoryIssue(e.target.value)}>
                    <option value="ALL">All problems</option>
                    <option value="DECISION_MISMATCH">Wrong decision</option>
                    <option value="PAYOUT_MISMATCH">Paid too much</option>
                  </select>
                  <a className="btn btn-secondary" href="/api/download/history_policy_audit.csv" download="history_policy_audit.csv">
                    ↓ Download list
                  </a>
                </div>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Claim #</th>
                      <th>Staff</th>
                      <th>What happened</th>
                      <th>Past decision</th>
                      <th>Should be</th>
                      <th className="num">Overpaid</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pagedHistory.map((r) => (
                      <tr key={r.claim_id}>
                        <td className="mono">
                          <strong>{r.claim_id}</strong>
                        </td>
                        <td className="mono">{r.handler}</td>
                        <td>
                          <strong>{r.issue === "PAYOUT_MISMATCH" ? "Paid too much" : "Wrong decision"}</strong>
                          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>{friendlyRule(r.policy_basis)}</div>
                        </td>
                        <td>
                          <OutcomeBadge decision={r.raw_final} />{" "}
                          <span style={{ fontSize: 12.5, color: "var(--text-muted)" }}>{fmtMoney(r.raw_paid)}</span>
                        </td>
                        <td>
                          <OutcomeBadge decision={r.policy_decision} />{" "}
                          <span style={{ fontSize: 12.5, color: "var(--text-muted)" }}>{fmtMoney(r.policy_payout)}</span>
                        </td>
                        <td className="num" style={{ color: "var(--deny-fg)", fontWeight: 700 }}>
                          {fmtMoney(r.overpayment_usd)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {filteredHistory.length > 15 && (
                <div className="pager">
                  <span>
                    Page <strong>{safeHistoryPage}</strong> of <strong>{historyTotalPages}</strong> ({filteredHistory.length} items)
                  </span>
                  <div className="pager-controls">
                    <button
                      className="btn btn-secondary"
                      disabled={safeHistoryPage <= 1}
                      onClick={() => setHistoryPage((p) => Math.max(1, p - 1))}
                    >
                      ← Prev
                    </button>
                    <button
                      className="btn btn-secondary"
                      disabled={safeHistoryPage >= historyTotalPages}
                      onClick={() => setHistoryPage((p) => Math.min(historyTotalPages, p + 1))}
                    >
                      Next →
                    </button>
                  </div>
                </div>
              )}
            </div>
          </section>
        )}

        {/* 4. CHECK A NEW FILE */}
        {activeTab === "sandbox" && (
          <section className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div>
                  <h2>Check a new claims spreadsheet</h2>
                  <p className="card-desc">Follow these three quick steps. Private details are removed automatically.</p>
                </div>
                <span className="chip chip-ok">✓ Safe &amp; private</span>
              </div>

              <div className="steps-row">
                <div className="step-box">
                  <div className="step-num">1</div>
                  <div>
                    <div className="step-title">Choose a .csv file</div>
                    <div className="step-desc">
                      Same columns as <code>claims_open.csv</code> (up to 2 MB).
                    </div>
                  </div>
                </div>
                <div className="step-box">
                  <div className="step-num">2</div>
                  <div>
                    <div className="step-title">Pick how to read notes</div>
                    <div className="step-desc">
                      <strong>Quick offline check</strong> is instant. <strong>Smart AI check</strong> handles messy or Spanish notes.
                    </div>
                  </div>
                </div>
                <div className="step-box">
                  <div className="step-num">3</div>
                  <div>
                    <div className="step-title">Review &amp; download</div>
                    <div className="step-desc">See a visual summary and save your results file.</div>
                  </div>
                </div>
              </div>

              <div className="sandbox-controls">
                <label className="field">
                  <span>Upload spreadsheet (.csv)</span>
                  <input
                    type="file"
                    accept=".csv,text/csv"
                    className="input"
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      const text = await f.text();
                      e.target.value = "";
                      setSandboxFilename(f.name);
                      setSandboxCsv(text);
                      setSandboxStatus({ cls: "banner", text: `Loaded "${f.name}". Click Check Claims to run.` });
                    }}
                  />
                </label>
                <label className="field">
                  <span>How to read customer notes</span>
                  <select className="select" value={sandboxMode} onChange={(e) => setSandboxMode(e.target.value)}>
                    <option value="keyword">Quick offline check (instant, no cost)</option>
                    <option value="gemini">Smart AI check (reads Spanish, slang &amp; tricks)</option>
                  </select>
                </label>
                <label className="field">
                  <span>Date for checking limits</span>
                  <input type="date" className="input" value={sandboxDate} onChange={(e) => setSandboxDate(e.target.value)} />
                </label>
                <button className="btn btn-primary" onClick={runSandbox} disabled={sandboxRunning}>
                  {sandboxRunning ? "Checking..." : "Check Claims"}
                </button>
                {(sandboxCsv || sandboxResult) && !sandboxRunning && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => {
                      sandboxRunRef.current += 1;
                      setSandboxCsv("");
                      setSandboxFilename("upload.csv");
                      setSandboxResult(null);
                      setSandboxStatus({ cls: "", text: "" });
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>

              <details className="paste-details">
                <summary>Or paste spreadsheet rows directly</summary>
                <textarea
                  className="textarea"
                  rows={6}
                  value={sandboxCsv}
                  onChange={(e) => setSandboxCsv(e.target.value)}
                  placeholder="claim_id,shipment_id,customer_name,expected_on,delivered_on,filed_on,weight_kg,claimed_amount,declared_value,photo_attached,claim_text"
                />
              </details>

              {sandboxStatus.text && (
                <div className={sandboxStatus.cls} style={{ marginTop: 14 }} role="status">
                  {sandboxStatus.text}
                </div>
              )}

              {sandboxResult && (
                <div style={{ marginTop: 18 }}>
                  <div className="grid-2" style={{ alignItems: "center" }}>
                    <div className="chart-box">
                      <DonutChart
                        counts={sandboxResult.summary.decision_counts}
                        total={sandboxResult.summary.claims_processed}
                      />
                    </div>
                    <div>
                      <div className="sandbox-summary">
                        <OutcomeBadge decision="APPROVE" labelOverride={`Pay: ${sandboxResult.summary.decision_counts.APPROVE}`} />
                        <OutcomeBadge decision="DENY" labelOverride={`Decline: ${sandboxResult.summary.decision_counts.DENY}`} />
                        <OutcomeBadge decision="ESCALATE" labelOverride={`Needs a Person: ${sandboxResult.summary.decision_counts.ESCALATE}`} />
                        <span className="badge badge-neutral">
                          Total payout: {fmtMoney(sandboxResult.summary.total_approved_payout_usd)}
                        </span>
                      </div>
                      <p className="card-note" style={{ marginBottom: 12 }}>
                        Private details (names, phones, emails) were stripped before checking. Check the last column to confirm.
                      </p>
                      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                        <button
                          className="btn btn-primary"
                          onClick={() => downloadText(sandboxResult.decisions_csv, "claims_results.csv", "text/csv;charset=utf-8")}
                        >
                          ↓ Download results (.csv)
                        </button>
                        <button
                          className="btn btn-secondary"
                          onClick={() => exportRowsWithNotes(sandboxResult.results, "checked_claims_with_notes.csv")}
                        >
                          Export with my notes (.csv)
                        </button>
                      </div>
                    </div>
                  </div>
                  <div className="guide-strip" style={{ marginTop: 16 }}>
                    <span aria-hidden="true">i</span>
                    <span>
                      <strong>Tip:</strong> Click any row below to inspect the cleaned customer message, see why it got that outcome, and save a human review note.
                    </span>
                  </div>
                  <div className="table-wrap" style={{ marginTop: 12 }}>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Claim #</th>
                          <th>Outcome</th>
                          <th className="num">Payout</th>
                          <th>Why this decision</th>
                          <th>Rule used</th>
                          <th>Your note</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sandboxResult.results.map((r) => {
                          const rev = reviews[r.claim_id];
                          return (
                            <tr key={r.claim_id} className="clickable" onClick={() => setSelectedClaim(r)}>
                              <td className="mono">
                                <strong>{r.claim_id}</strong>
                              </td>
                              <td>
                                <OutcomeBadge decision={r.decision} />
                              </td>
                              <td className="num">
                                <strong>{r.decision === "APPROVE" ? fmtMoney(r.payout_amount) : "$0"}</strong>
                              </td>
                              <td>{r.reason}</td>
                              <td>
                                <span className="chip">{friendlyRule(r.policy_basis)}</span>
                              </td>
                              <td>
                                {rev?.overrideDecision ? (
                                  <OutcomeBadge decision={rev.overrideDecision} />
                                ) : rev?.note ? (
                                  <span className="badge badge-neutral">Saved note</span>
                                ) : (
                                  <span style={{ color: "var(--text-subtle)", fontSize: 13 }}>Add note</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </section>
        )}

      </main>

      <ClaimDrawer
        claim={selectedClaim}
        review={selectedClaim ? reviews[selectedClaim.claim_id] : null}
        onClose={() => setSelectedClaim(null)}
        onSaved={(updatedReviews, isOptimisticPatch) => {
          if (!updatedReviews) return;
          if (isOptimisticPatch) {
            setReviews((prev) => {
              const next = { ...prev };
              for (const [k, v] of Object.entries(updatedReviews)) {
                if (v === null) delete next[k];
                else next[k] = v;
              }
              return next;
            });
          } else {
            setReviews(updatedReviews);
          }
        }}
      />
    </div>
  );
}
