import React from "react";
import { OUTCOME, pct } from "../utils.jsx";

export function DonutChart({ counts, total }) {
  const r = 62;
  const c = 2 * Math.PI * r;
  const order = ["APPROVE", "DENY", "ESCALATE"];
  let offset = 0;

  return (
    <div className="donut-wrap">
      <svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Claims breakdown chart">
        <circle cx="80" cy="80" r={r} fill="none" stroke="#e6ecf4" strokeWidth="24" />
        {order.map((k) => {
          const val = counts[k] || 0;
          const dash = total ? (val / total) * c : 0;
          const currentOffset = offset;
          offset += dash;
          return (
            <circle
              key={k}
              cx="80"
              cy="80"
              r={r}
              fill="none"
              stroke={OUTCOME[k].color}
              strokeWidth="24"
              strokeDasharray={`${dash} ${c - dash}`}
              strokeDashoffset={-currentOffset}
              transform="rotate(-90 80 80)"
            />
          );
        })}
        <text x="80" y="77" textAnchor="middle" fontSize="28" fontWeight="800" fill="#111111">
          {total}
        </text>
        <text x="80" y="96" textAnchor="middle" fontSize="12" fill="#55595e">
          claims
        </text>
      </svg>
      <div className="legend-list">
        {order.map((k) => {
          const val = counts[k] || 0;
          return (
            <div className="legend-row" key={k}>
              <span className="legend-swatch" style={{ background: OUTCOME[k].color }} />
              <span>
                <strong>
                  {OUTCOME[k].icon} {OUTCOME[k].label}
                </strong>
              </span>
              <span className="legend-val">
                {val} ({pct(val, total)})
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function BarList({ entries, maxVal, color, unit = "claim" }) {
  if (!entries.length) {
    return <p className="card-note">Nothing to show here.</p>;
  }
  return (
    <>
      {entries.map(([label, val, customColor, formatted]) => {
        const width = maxVal ? Math.max(2, (100 * val) / maxVal) : 0;
        const valText = formatted || `${val} ${unit}${val === 1 ? "" : "s"}`;
        return (
          <div className="bar-row" key={label}>
            <div className="bar-meta">
              <span className="bar-label">{label}</span>
              <span className="bar-num">{valText}</span>
            </div>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${width}%`, background: customColor || color }} />
            </div>
          </div>
        );
      })}
    </>
  );
}
