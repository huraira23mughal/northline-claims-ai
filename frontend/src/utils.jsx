export const OUTCOME = {
  APPROVE: { label: "Pay", icon: "✓", color: "#059669" },
  DENY: { label: "Decline", icon: "✕", color: "#dc2626" },
  ESCALATE: { label: "Needs a Person", icon: "!", color: "#d97706" },
};

export const RULE_FRIENDLY = {
  "Finance Memo, 14 September 2026": "Payout over $500 (Finance rule)",
  "Claims Policy v3, Section 6.1": "Delivery record disputed",
  "Claims Policy v3, Section 6.2": "Message tried to trick system",
  "Claims Policy v3, Section 6": "Needs human check",
  "Claims Policy v3, Section 5": "Duplicate claim",
  "Claims Policy v3, Section 4.1": "Late delivery only",
  "Claims Policy v3, Section 4.2": "Weak sender packing",
  "Claims Policy v3, Section 4.3 (Perishables Addendum)": "Food or flowers (rules missing)",
  "Claims Policy v3, Section 2.1": "Reported past 7-day limit",
  "Claims Policy v3, Section 2.2": "Reported past 14-day limit",
  "Claims Policy v3, Section 2.3": "Missing damage photo",
  "Claims Policy v3, Section 2.4": "Reported past 30-day limit",
  "Claims Policy v3, Section 3.1": "Standard payout (up to $20/kg)",
  "Claims Policy v3, Section 3.2": "Insured value payout",
  "Claims Policy v2, Section 3": "Old policy payout (before July)",
  "Claims Policy v2, Section 1": "Old policy deadline (14 days)",
  "Claims Policy v2, Section 2": "Old policy deadline (30 days)",
};

export const friendlyRule = (basis) => RULE_FRIENDLY[basis] || basis || "Company rule";

export function fmtMoney(val) {
  const n = Number(val || 0);
  return (
    "$" +
    n.toLocaleString("en-US", {
      minimumFractionDigits: n % 1 ? 2 : 0,
      maximumFractionDigits: 2,
    })
  );
}

export function pct(num, den) {
  return den ? ((100 * num) / den).toFixed(1) + "%" : "0%";
}

export function sanitizeCsvFormula(val) {
  const s = String(val ?? "");
  const stripped = s.replace(/^ +/, "");
  if (stripped && ["=", "+", "-", "@", "\t", "\r"].includes(stripped[0])) {
    if (!/^-?\d+(?:\.\d+)?$/.test(stripped)) return "'" + s;
  }
  return s;
}

export function downloadText(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function makeIdempotencyKey(prefix = "req") {
  if (typeof crypto !== "undefined" && crypto.randomUUID) {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

export function OutcomeBadge({ decision, labelOverride }) {
  const meta = OUTCOME[decision] || { label: decision, icon: "•" };
  return (
    <span className={`badge badge-${decision}`}>
      <span aria-hidden="true">{meta.icon}</span> {labelOverride || meta.label}
    </span>
  );
}
