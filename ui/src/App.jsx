import React, { useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8080";

const defaultScope = JSON.stringify(
  { tool: "fs.write", paths: ["/workspace/**"] },
  null,
  2
);
const defaultNetFetchDomains = "example.com";

const defaultNetFetchMethods = { GET: true, POST: false };

const isOneShotMode = (mode) =>
  mode === "one_shot_run_now" || mode === "one_shot";

function useEventStream(onEvent) {
  useEffect(() => {
    const es = new EventSource(`${API_BASE}/v1/events`);
    es.onmessage = (evt) => {
      try {
        onEvent(JSON.parse(evt.data));
      } catch {
        onEvent({ type: "unknown", data: evt.data });
      }
    };
    es.onerror = () => {
      es.close();
    };
    return () => es.close();
  }, [onEvent]);
}

export default function App() {
  const [approvals, setApprovals] = useState([]);
  const [tokens, setTokens] = useState([]);
  const [events, setEvents] = useState([]);
  const [activeApproval, setActiveApproval] = useState(null);
  const [ttlSeconds, setTtlSeconds] = useState(300);
  const [uses, setUses] = useState(1);
  const [scopeJson, setScopeJson] = useState(defaultScope);
  const [netFetchDomains, setNetFetchDomains] = useState(
    defaultNetFetchDomains
  );
  const [netFetchMethods, setNetFetchMethods] = useState(
    defaultNetFetchMethods
  );
  const [approvalOutcome, setApprovalOutcome] = useState(null);
  const [modalError, setModalError] = useState("");

  const refreshApprovals = async () => {
    const res = await fetch(`${API_BASE}/v1/approvals/pending`);
    const data = await res.json();
    setApprovals(data.approvals || []);
  };

  const refreshTokens = async () => {
    const res = await fetch(`${API_BASE}/v1/tokens/active`);
    const data = await res.json();
    setTokens(data.tokens || []);
  };

  useEffect(() => {
    refreshApprovals();
    refreshTokens();
  }, []);

  useEventStream((evt) => {
    setEvents((prev) => [evt, ...prev].slice(0, 50));
    if (
      ["approval_requested", "approval_decided", "token_issued"].includes(
        evt.type
      )
    ) {
      refreshApprovals();
      refreshTokens();
    }
  });

  const openApproval = (approval) => {
    setActiveApproval(approval);
    setTtlSeconds(300);
    setUses(1);
    setScopeJson(defaultScope);
    if (approval?.action?.tool === "net.fetch") {
      let host = defaultNetFetchDomains;
      try {
        const parsed = new URL(approval.action.url);
        if (parsed.hostname) host = parsed.hostname;
      } catch {}
      setNetFetchDomains(host);
      setNetFetchMethods(defaultNetFetchMethods);
    } else {
      setNetFetchDomains(defaultNetFetchDomains);
      setNetFetchMethods(defaultNetFetchMethods);
    }
    setModalError("");
  };

  const approve = async (approvalMode) => {
    if (!activeApproval) return;
    setModalError("");
    const payload = {
      mode: approvalMode,
      ttl_seconds: Number(ttlSeconds),
      uses: Number(uses),
    };
    if (approvalMode === "scoped_grant_only") {
      if (activeApproval?.action?.tool === "net.fetch") {
        const domains = netFetchDomains
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean);
        const methods = Object.entries(netFetchMethods)
          .filter(([, enabled]) => enabled)
          .map(([method]) => method);
        if (domains.length === 0 || methods.length === 0) {
          setModalError("Provide at least one domain and method for net.fetch.");
          return;
        }
        payload.scope = { tool: "net.fetch", domains, methods };
      } else {
        try {
          payload.scope = JSON.parse(scopeJson);
        } catch {
          setModalError("Scope must be valid JSON for scoped grants.");
          return;
        }
      }
    }
    const res = await fetch(
      `${API_BASE}/v1/approvals/${activeApproval.id}/approve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    );
    const raw = await res.text();
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      data = null;
    }
    if (!res.ok) {
      const reason = data?.reason || data?.error || raw || "Approval failed.";
      setModalError(reason);
      return;
    }
    setApprovalOutcome(data);
    setActiveApproval(null);
    refreshApprovals();
    refreshTokens();
  };

  const approvalSummary = useMemo(() => {
    if (!approvalOutcome) return null;
    if (approvalOutcome.executed_on_approval) {
      const exitCode = approvalOutcome.result?.exit_code;
      return {
        title: "Executed",
        detail:
          typeof exitCode === "number"
            ? `exit_code=${exitCode}`
            : "Execution completed.",
      };
    }
    const usesRemaining = approvalOutcome.token?.uses_remaining;
    return {
      title: "Capability granted",
      detail: `token_id=${approvalOutcome.token_id || "n/a"} uses_remaining=${
        usesRemaining ?? "n/a"
      }`,
    };
  }, [approvalOutcome]);

  const deny = async (approvalId) => {
    await fetch(`${API_BASE}/v1/approvals/${approvalId}/deny`, {
      method: "POST",
    });
    refreshApprovals();
  };

  const pendingCount = useMemo(() => approvals.length, [approvals.length]);

  return (
    <div className="page">
      <header>
        <h1>Gatekeeper</h1>
        <div className="subtle">Approvals pending: {pendingCount}</div>
      </header>
      {approvalSummary && (
        <section className="panel notice">
          <h2>{approvalSummary.title}</h2>
          <div className="mono">{approvalSummary.detail}</div>
        </section>
      )}

      <section className="panel">
        <h2>Pending Approvals</h2>
        {approvals.length === 0 ? (
          <div className="empty">No pending approvals.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Tool</th>
                <th>Risk</th>
                <th>Rule Hits</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {approvals.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.id.slice(0, 8)}</td>
                  <td>{a.action?.tool}</td>
                  <td>{a.risk}</td>
                  <td>{(a.rule_hits || []).join(", ")}</td>
                  <td>
                    <button onClick={() => openApproval(a)}>Approve</button>
                    <button className="secondary" onClick={() => deny(a.id)}>
                      Deny
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <h2>Active Tokens</h2>
        {tokens.length === 0 ? (
          <div className="empty">No active tokens.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Mode</th>
                <th>Scope</th>
                <th>TTL</th>
                <th>Uses</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((t) => (
                <tr key={t.token_id}>
                  <td className="mono">{t.token_id.slice(0, 8)}</td>
                  <td>{t.mode}</td>
                  <td className="mono">
                    {isOneShotMode(t.mode)
                      ? t.action_hash?.slice(0, 12)
                      : JSON.stringify(t.scope)}
                  </td>
                  <td>{t.ttl_seconds}s</td>
                  <td>{t.uses_remaining}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <h2>Live Events</h2>
        <div className="events">
          {events.map((e, idx) => (
            <div className="event" key={`${e.type}-${idx}`}>
              <div className="mono">{e.type}</div>
              <div className="subtle">{e.time}</div>
              <pre>{JSON.stringify(e.data, null, 2)}</pre>
            </div>
          ))}
        </div>
      </section>

      {activeApproval && (
        <div className="modal-backdrop">
          <div className="modal">
            <h3>Approve {activeApproval.id.slice(0, 8)}</h3>
            {modalError && <div className="error">{modalError}</div>}
            <div className="field">
              <label>TTL seconds</label>
              <input
                type="number"
                value={ttlSeconds}
                onChange={(e) => setTtlSeconds(e.target.value)}
                min="1"
              />
            </div>
            <div className="field">
              <label>Uses</label>
              <input
                type="number"
                value={uses}
                onChange={(e) => setUses(e.target.value)}
                min="1"
              />
            </div>
            {activeApproval?.action?.tool === "net.fetch" ? (
              <>
                <div className="field">
                  <label>Allowed domains (comma-separated)</label>
                  <input
                    type="text"
                    value={netFetchDomains}
                    onChange={(e) => setNetFetchDomains(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Allowed methods</label>
                  <div className="checkboxes">
                    {["GET", "POST"].map((method) => (
                      <label key={method}>
                        <input
                          type="checkbox"
                          checked={netFetchMethods[method]}
                          onChange={(e) =>
                            setNetFetchMethods((prev) => ({
                              ...prev,
                              [method]: e.target.checked,
                            }))
                          }
                        />
                        {method}
                      </label>
                    ))}
                  </div>
                </div>
              </>
            ) : (
              <div className="field">
                <label>Scope (JSON, required for scoped grants)</label>
                <textarea
                  value={scopeJson}
                  onChange={(e) => setScopeJson(e.target.value)}
                  rows="6"
                />
              </div>
            )}
            <div className="field subtle">
              Grant capability mints a scoped token and does not execute.
              Approve & run once executes immediately and consumes the token.
            </div>
            <div className="actions">
              <button onClick={() => approve("scoped_grant_only")}>
                Grant capability (scoped)
              </button>
              <button
                className="secondary"
                onClick={() => approve("one_shot_run_now")}
              >
                Approve & run once
              </button>
              <button
                className="secondary"
                onClick={() => setActiveApproval(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
