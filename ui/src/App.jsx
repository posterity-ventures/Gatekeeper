import React, { useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8080";

const defaultScope = JSON.stringify(
  { tool: "fs.write", paths: ["/workspace/**"] },
  null,
  2
);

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
  const [mode, setMode] = useState("one_shot");
  const [ttlSeconds, setTtlSeconds] = useState(300);
  const [uses, setUses] = useState(1);
  const [scopeJson, setScopeJson] = useState(defaultScope);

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
    setMode("one_shot");
    setTtlSeconds(300);
    setUses(1);
    setScopeJson(defaultScope);
  };

  const approve = async () => {
    if (!activeApproval) return;
    const payload = {
      mode,
      ttl_seconds: Number(ttlSeconds),
      uses: Number(uses),
    };
    if (mode === "scoped") {
      payload.scope = JSON.parse(scopeJson);
    }
    await fetch(`${API_BASE}/v1/approvals/${activeApproval.id}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    setActiveApproval(null);
    refreshApprovals();
    refreshTokens();
  };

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
                    {t.mode === "one_shot"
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
            <div className="field">
              <label>Mode</label>
              <select value={mode} onChange={(e) => setMode(e.target.value)}>
                <option value="one_shot">One-shot (action_hash)</option>
                <option value="scoped">Scoped</option>
              </select>
            </div>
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
            {mode === "scoped" && (
              <div className="field">
                <label>Scope (JSON)</label>
                <textarea
                  value={scopeJson}
                  onChange={(e) => setScopeJson(e.target.value)}
                  rows="6"
                />
              </div>
            )}
            <div className="actions">
              <button onClick={approve}>Approve</button>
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
