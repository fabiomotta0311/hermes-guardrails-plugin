// Motta Guardrails — web dashboard tab (`hermes dashboard`). Same backend as the Desktop cockpit.
(function () {
  "use strict";
  const SDK = window.__HERMES_PLUGIN_SDK__;
  const { React } = SDK;
  const h = React.createElement;
  const { useEffect, useState } = React;
  const api = (path, opts) => SDK.fetchJSON("/api/plugins/motta-guardrails" + path, opts);

  function useData(path) {
    const [data, setData] = useState(null);
    const [error, setError] = useState(null);
    useEffect(function () {
      let alive = true;
      const load = function () {
        api(path).then(function (d) { if (alive) { setData(d); setError(null); } })
          .catch(function (e) { if (alive) setError(String(e && e.message || e)); });
      };
      load();
      const t = setInterval(load, 30000);
      return function () { alive = false; clearInterval(t); };
    }, [path]);
    return { data: data, error: error };
  }

  const card = { border: "1px solid var(--border, #d9e2ec)", borderRadius: 8, padding: "12px 14px", marginBottom: 12 };
  const muted = { opacity: 0.7, fontSize: 13 };
  const pct = function (f) { return Math.round((f || 0) * 100) + "%"; };
  const LABELS = {
    self_protection: "Self-Protection", cost_circuit_breaker: "Cost Circuit Breaker", secret_guard: "Secret Guard",
    pii_guard: "PII Guard", prompt_leak_guard: "Prompt Leak Guard", injection_guard: "Injection Guard",
    scope_intent_guard: "Scope & Intent", scope_intent_guard_embedding: "Scope (semantic)",
    tool_call_guard: "Tool Call Guard", taint_guard: "Taint Guard", response_guard: "Response Guard",
    grounding_check: "Grounding", llm_judge: "LLM-as-Judge"
  };
  const label = function (n) { return LABELS[n] || n; };
  const when = function (ts) { return (ts || "").slice(0, 16).replace("T", " "); };

  function Stat(props) {
    return h("div", { style: Object.assign({}, card, { flex: 1, marginBottom: 0 }) },
      h("div", { style: { fontSize: 26, fontWeight: 700 } }, String(props.value == null ? "–" : props.value)),
      h("div", { style: muted }, props.caption));
  }

  function Page() {
    const sum = useData("/summary?days=1").data;
    const status = useData("/status");
    const cost = useData("/cost").data;
    const st = useData("/selftest").data;
    const ev = useData("/events?limit=30").data;
    if (status.error && !status.data) {
      return h("div", { style: card }, "Guardrails backend unavailable: enable motta-guardrails for this profile.");
    }
    const totals = (sum && sum.totals) || {};
    const policy = (status.data && status.data.policy) || {};
    const integrity = sum && sum.integrity;
    const report = function () {
      api("/report", { method: "POST", body: JSON.stringify({ days: 30 }), headers: { "Content-Type": "application/json" } })
        .then(function (r) { alert("Compliance report saved: " + r.path); });
    };
    return h("div", { style: { maxWidth: 1100 } },
      h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 } },
        h("h2", { style: { margin: 0 } }, "Motta Guardrails"),
        h("button", { onClick: report }, "Compliance report (30 days)")),
      h("div", { style: { display: "flex", gap: 12, marginBottom: 12 } },
        h(Stat, { value: totals.enforced, caption: "interceptions today" }),
        h(Stat, { value: totals.audit_only, caption: "audit-only findings" }),
        h(Stat, { value: totals.errors, caption: "safeguard errors" })),
      h("div", { style: card },
        h("strong", null, "Policy "), (policy.preset ? policy.preset + " · " : "") + "version " + (policy.version || "–") + " · " + (policy.hash || ""),
        policy.error ? h("div", { style: { color: "#b42318" } }, "Invalid policy: " + policy.error) : null,
        integrity ? h("div", { style: muted }, integrity.ok ? "Audit chain verified (" + integrity.entries + " entries)" : "AUDIT CHAIN BROKEN") : null),
      h("div", { style: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 } },
        h("div", { style: card }, h("strong", null, "Safeguards"),
          ((status.data && status.data.modules) || []).filter(function (m) { return m.mode !== "off"; }).map(function (m) {
            return h("div", { key: m.name, style: { display: "flex", justifyContent: "space-between", fontSize: 13 } },
              h("span", null, (m.errors ? "⚠ " : "") + label(m.name)), h("span", { style: muted }, m.mode + " · " + m.enforced + " today"));
          })),
        h("div", { style: card }, h("strong", null, "Spend"),
          cost && cost.totals && cost.totals.day ? h("div", { style: muted }, "Today $" + (cost.totals.day.usd || 0).toFixed(4) + " · " + cost.totals.day.tokens + " tokens") : null,
          ((cost && cost.ceilings) || []).map(function (c) {
            return h("div", { key: c.scope + c.unit, style: { fontSize: 13 } }, c.scope + " " + c.unit + ": " + pct(c.fraction));
          }),
          h("strong", { style: { display: "block", marginTop: 10 } }, "Self-test"),
          st && st.available ? h("div", { style: muted }, "detection " + pct(st.detection_rate) + " · false positives " + pct(st.false_positive_rate)) : h("div", { style: muted }, "not run yet"),
          st && st.available ? Object.keys(st.categories || {}).map(function (c) {
            const s = st.categories[c];
            return h("div", { key: c, style: { display: "flex", justifyContent: "space-between", fontSize: 13 } },
              h("span", null, c.replace(/_/g, " ")), h("span", { style: c !== "benign" && s.rate < st.threshold ? { color: "#d14343" } : muted }, s.passed + "/" + s.total));
          }) : null)),
      h("div", { style: card }, h("strong", null, "Recent decisions"),
        ((ev && ev.events) || []).map(function (e) {
          return h("div", { key: e.seq + e.ts, style: { display: "flex", justifyContent: "space-between", fontSize: 13 } },
            h("span", null, (e.enforced ? "■ " : "□ ") + label(e.module) + " · " + e.rule), h("span", { style: muted }, (e.platform || "") + " · " + when(e.ts) + " UTC"));
        })));
  }

  window.__HERMES_PLUGINS__.register("motta-guardrails", Page);
})();
