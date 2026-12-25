import React, { useEffect, useState } from "react";
import { OUTCOME, OutcomeBadge, fmtMoney, friendlyRule, makeIdempotencyKey } from "../utils.jsx";

const TYPE_WORDS = {
  LOSS: "Lost parcel",
  VISIBLE_DAMAGE: "Damaged box on arrival",
  CONCEALED_DAMAGE: "Damage found inside intact box",
  UNKNOWN: "Not clear",
};

const FRAUD_FRIENDLY = {
  duplicate_shipment_claim: "Duplicate parcel claim",
  exact_declared_value_claim_over_500: "Claimed full insured value (over $500)",
  prompt_injection_attempt: "Tried to instruct the system to pay",
  claimed_exceeds_declared_value: "Claimed more than insured value",
  high_value_per_kg_ratio: "Unusually high amount for parcel weight",
  sqli_payload_in_text: "Suspicious code-like text",
  xss_payload_in_text: "Suspicious web script text",
};

const yesNo = (v) => (v === true ? "Yes" : v === false ? "No" : "Unclear");

export default function ClaimDrawer({ claim, review, onClose, onSaved }) {
  const [overrideDecision, setOverrideDecision] = useState(review?.overrideDecision || "");
  const [note, setNote] = useState(review?.note || "");
  const [statusMsg, setStatusMsg] = useState({ text: "", color: "var(--text-muted)" });

  useEffect(() => {
    setOverrideDecision(review?.overrideDecision || "");
    setNote(review?.note || "");
    setStatusMsg({ text: "", color: "var(--text-muted)" });
  }, [claim?.claim_id, review]);

  useEffect(() => {
    if (!claim) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [claim, onClose]);

  if (!claim) return null;

  const basis = claim.policy_basis || "";
  const steps = [
    ["1. Check for disputes or trick messages", basis.includes("Section 6")],
    ["2. Check if already claimed before", basis.includes("Section 5")],
    ["3. Check excluded items (late, weak packing, food/flowers)", basis.includes("Section 4") || basis.includes("Perishables")],
    ["4. Check reporting deadline (calendar days)", basis.includes("Section 2.1") || basis.includes("Section 2.2") || basis.includes("Section 2.4") || basis.includes("Section 1")],
    ["5. Check damage photo (hidden damage only)", basis.includes("Section 2.3")],
    ["6. Calculate payout cap (weight or insured value)", basis.includes("Section 3")],
    ["7. Check temporary $500 Finance limit", basis.includes("Finance Memo")],
  ];

  const f = claim.extracted_facts;

  async function handleSave() {
    const trimmedNote = note.trim();
    const prevReview = review || null;
    const optimisticReview = {
      overrideDecision: overrideDecision || "",
      note: trimmedNote,
    };

    // Optimistic UI update: reflect immediately in the table
    onSaved({ [claim.claim_id]: optimisticReview }, true);
    setStatusMsg({ text: "Saving...", color: "var(--text-muted)" });

    try {
      const resp = await fetch("/api/reviews", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": makeIdempotencyKey("review"),
        },
        body: JSON.stringify({
          claim_id: claim.claim_id,
          override_decision: overrideDecision,
          note: trimmedNote,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        // Auto-rollback optimistic update on server rejection
        onSaved({ [claim.claim_id]: prevReview }, true);
        setStatusMsg({
          text: `${data.error || "Could not save this note."} Changes rolled back.`,
          color: "var(--deny-fg)",
        });
        return;
      }
      onSaved(data.reviews, false);
      setStatusMsg({ text: "✓ Saved to the activity log.", color: "var(--approve-fg)" });
    } catch {
      // Auto-rollback optimistic update on network error
      onSaved({ [claim.claim_id]: prevReview }, true);
      setStatusMsg({
        text: "Could not reach the server. Changes rolled back.",
        color: "var(--deny-fg)",
      });
    }
  }

  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" aria-label="Claim details" role="dialog" aria-modal="true">
        <div className="drawer-header">
          <div>
            <div className="drawer-kicker">Parcel {claim.shipment_id || ""}</div>
            <h2>Claim {claim.claim_id}</h2>
          </div>
          <button className="btn-icon" onClick={onClose} aria-label="Close details">
            ✕
          </button>
        </div>
        <div className="drawer-body">
          <div className="drawer-section" style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            <OutcomeBadge decision={claim.decision} />
            <strong style={{ fontSize: 22 }}>
              {claim.decision === "APPROVE" ? fmtMoney(claim.payout_amount) : "$0"}
            </strong>
            <span className="chip">{friendlyRule(claim.policy_basis)}</span>
          </div>

          <div className="drawer-section">
            <h3>Why this outcome was chosen</h3>
            <p style={{ margin: 0, fontSize: 15 }}>{claim.reason}</p>
            <p className="card-note" style={{ marginTop: 6 }}>
              Policy reference: {claim.policy_basis}
            </p>
          </div>

          <div className="drawer-section">
            <h3>Customer message (private details removed)</h3>
            <div className="masked-box">{claim.masked_claim_text || "No message provided."}</div>
          </div>

          <div className="drawer-section">
            <h3>Step-by-step rule check</h3>
            <ul className="step-list">
              {steps.map(([label, hit]) => (
                <li key={label} className={`step-item ${hit ? "hit" : ""}`}>
                  <span aria-hidden="true">{hit ? "●" : "○"}</span>
                  <span>{label}</span>
                  {hit && <span style={{ marginLeft: "auto", fontSize: 11.5 }}>Stopped here</span>}
                </li>
              ))}
            </ul>
          </div>

          <div className="drawer-section">
            <h3>Facts found in the message</h3>
            {f ? (
              <>
                <div className="fact-grid">
                  {[
                    ["Type of problem", TYPE_WORDS[f.claim_type] || f.claim_type],
                    ["Disputes our records?", yesNo(f.account_conflict)],
                    ["Tried to trick system?", yesNo(f.instruction_attack)],
                    ["Late delivery only?", yesNo(f.late_delivery_only)],
                    ["Weak sender packing?", yesNo(f.inadequate_packing)],
                    ["Food or flowers?", yesNo(f.spoiled_perishable)],
                  ].map(([k, v]) => (
                    <div className="fact-item" key={k}>
                      <div className="fact-k">{k}</div>
                      <div className="fact-v">{v}</div>
                    </div>
                  ))}
                </div>
                <p className="card-note">
                  <strong>What the AI noticed:</strong> {f.evidence_summary || ""}
                </p>
              </>
            ) : (
              <p className="card-note">No extra notes were read for this claim.</p>
            )}
          </div>

          {claim.fraud_flags && claim.fraud_flags.length > 0 && (
            <div className="drawer-section">
              <h3>Extra warning signs</h3>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {claim.fraud_flags.map((fl) => (
                  <span key={fl} className="badge badge-ESCALATE">
                    ! {FRAUD_FRIENDLY[fl] || fl}
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="drawer-section">
            <h3>Your review note</h3>
            <label className="field" style={{ marginBottom: 10 }}>
              <span>Change decision (optional)</span>
              <select
                className="select"
                value={overrideDecision}
                onChange={(e) => setOverrideDecision(e.target.value)}
              >
                <option value="">
                  Keep recommendation ({OUTCOME[claim.decision]?.label || claim.decision})
                </option>
                <option value="APPROVE">✓ Pay</option>
                <option value="DENY">✕ Decline</option>
                <option value="ESCALATE">! Needs a Person</option>
              </select>
            </label>
            <textarea
              className="textarea"
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Write a short note for your team (do not include names, phone numbers, or emails)..."
            />
            <div style={{ marginTop: 10, display: "flex", gap: 10, alignItems: "center" }}>
              <button className="btn btn-primary" onClick={handleSave}>
                Save note
              </button>
              {statusMsg.text && (
                <span className="card-note" style={{ margin: 0, color: statusMsg.color }}>
                  {statusMsg.text}
                </span>
              )}
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
