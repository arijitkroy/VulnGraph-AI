import { useState } from "react";

export default function Settings({
  cfg,
  admin,
  api,
  run,
  busy,
  message,
  save,
}) {
  const [operations, setOperations] = useState(null);
  const [draft, set] = useState(cfg.policy),
    [status, show] = useState(null);
  function field(name, value) {
    set({ ...draft, [name]: value });
  }
  function toggle(name, label) {
    return (
      <label>
        <input
          type="checkbox"
          checked={draft[name]}
          onChange={(e) => field(name, e.target.checked)}
        />{" "}
        {label}
      </label>
    );
  }
  function numeric(name, label, min, max) {
    return (
      <label>
        {label}
        <input
          required
          type="number"
          min={min}
          max={max}
          value={draft[name]}
          onChange={(e) =>
            field(name, e.target.value === "" ? "" : Number(e.target.value))
          }
        />
      </label>
    );
  }
  const changed = JSON.stringify(cfg.policy) !== JSON.stringify(draft);
  return (
    <>
      <p>
        {admin
          ? "Deployment policy applies to every workspace."
          : "Only the deployment operator can change this policy."}{" "}
        · Version {cfg.version}
      </p>
      <form
        className="preferences"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            await api("/settings", { ...draft, version: cfg.version }, "PUT");
            message("Workspace settings saved.");
          });
        }}
      >
        <fieldset className="row" disabled={!admin || busy}>
          <section className="wide">
            <h2>Workspace and imports</h2>
            <div className="row">
              <label>
                Deployment label
                <input
                  required
                  maxLength={70}
                  value={draft.label}
                  onChange={(e) => field("label", e.target.value)}
                />
              </label>
              {numeric(
                "upload_bytes",
                "Archive limit in bytes",
                100000,
                8000000,
              )}
              {toggle("allow_sarif", "Allow SARIF imports")}
            </div>
            <p>
              Changing the display name keeps the same repositories,
              conversations and access rules. The limit applies to new archives,
              including Git downloads.
            </p>
          </section>
          <section className="wide">
            <h2>Assistant defaults</h2>
            <div className="row">
              <label>
                Local Ollama model
                <select
                  value={draft.model}
                  onChange={(e) => field("model", e.target.value)}
                >
                  <option value="">Evidence only</option>
                  {cfg.models.map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
              </label>
              <label>
                Retrieval mode
                <select
                  value={draft.mode}
                  onChange={(e) => field("mode", e.target.value)}
                >
                  {cfg.deployed_modes
                    .filter(
                      (m) =>
                        draft.query_embeddings ||
                        !["dense", "hybrid"].includes(m),
                    )
                    .map((m) => (
                      <option key={m}>{m}</option>
                    ))}
                </select>
              </label>
              {numeric(
                "context_chars",
                "Maximum context characters",
                512,
                cfg.context_ceiling,
              )}
              {numeric("history_turns", "Prior questions", 0, 8)}
              {cfg.embedding && (
                <label>
                  <input
                    type="checkbox"
                    checked={draft.query_embeddings}
                    onChange={(e) =>
                      set({
                        ...draft,
                        query_embeddings: e.target.checked,
                        mode:
                          !e.target.checked &&
                          ["dense", "hybrid"].includes(draft.mode)
                            ? "sparse"
                            : draft.mode,
                      })
                    }
                  />{" "}
                  Use embeddings for evidence queries
                </label>
              )}
            </div>
            <p>
              Embedding provider · {cfg.provider}{" "}
              {cfg.embedding && " / " + cfg.embedding}. Symbol embeddings ·{" "}
              {cfg.symbol_embeddings ? "enabled" : "disabled"}.
            </p>
            <p>
              Deployment settings control the model list, embedding provider and
              index configuration. Reindex after changing embedding weights or
              providers.
            </p>
            <p>
              Internal priority thresholds · {cfg.risk_thresholds.join(" / ")}
            </p>
          </section>
          <section className="wide">
            <h2>Access and session security</h2>
            {admin && (
              <p>Configured accounts · {cfg.configured_roles.join(", ")}</p>
            )}
            <div className="row">
              {toggle("allow_reviewer", "Allow reviewer login")}
              {toggle("allow_viewer", "Allow viewer login")}
              {numeric("session_minutes", "Session duration in minutes", 5, 60)}
            </div>
            <p>
              Disabling a role revokes its sessions. Shorter durations also cap
              existing sessions. Admin access remains enabled.
            </p>
          </section>
          {admin && (
            <div className="row">
              <button className="primary" disabled={!changed}>
                Save settings
              </button>
              <button
                type="button"
                disabled={!changed}
                onClick={() => set(cfg.policy)}
              >
                Discard changes
              </button>
              <button
                type="button"
                onClick={() => {
                  if (
                    confirm(
                      "Sign out every other session, including other administrators?",
                    )
                  )
                    run(async () => {
                      await api("/sessions/revoke", {});
                      message("Other sessions revoked.");
                    });
                }}
              >
                Sign out other sessions
              </button>
            </div>
          )}
        </fieldset>
      </form>
      <section>
        <h2>Transport · {cfg.transport.toUpperCase()}</h2>
        {cfg.certificate ? (
          <>
            <p>Issuer · {cfg.certificate.issuer}</p>
            <p>Expires {new Date(cfg.certificate.expires).toLocaleString()}</p>
            {Date.parse(cfg.certificate.expires) - Date.now() <
              14 * 86400000 && (
              <p role="alert">
                Certificate expires within 14 days or has expired. Rotate it and
                restart the console.
              </p>
            )}
            <p>Loaded certificate SHA-256</p>
            <code>{cfg.certificate.sha256}</code>
          </>
        ) : (
          <p>
            {cfg.transport === "https"
              ? "Certificate details are managed outside this console."
              : "Unencrypted loopback connection. Use the TLS deployment profile for HTTPS."}
          </p>
        )}
      </section>
      {admin && (
        <section>
          <h2>Operations</h2>
          <p>
            Process counters reset when the API restarts. Queue and job records
            reflect the active workspace. Worker timings are in the worker logs.
          </p>
          <div className="row">
            <button
              disabled={busy}
              onClick={() =>
                run(async () => setOperations(await api("/operations")))
              }
            >
              Refresh measurements
            </button>
            {["json", "csv"].map((fmt) => (
              <button
                key={fmt}
                disabled={busy}
                onClick={() =>
                  run(async () =>
                    save(
                      await api(
                        "/operations?fmt=" + fmt,
                        undefined,
                        "GET",
                        true,
                      ),
                      "operations." + fmt,
                    ),
                  )
                }
              >
                Download {fmt.toUpperCase()}
              </button>
            ))}
          </div>
          {operations && (
            <>
              <p>
                Collected {new Date(operations.as_of * 1000).toLocaleString()}
              </p>
              <div className="grid">
                {[
                  "analysis_queue_depth",
                  "report_queue_depth",
                  "analysis_running",
                  "report_running",
                  "feed_errors",
                ].map((key) => (
                  <section key={key}>
                    {key.replaceAll("_", " ")}
                    <output>{operations.measurements[key]}</output>
                  </section>
                ))}
              </div>
              <details>
                <summary>All measurements</summary>
                <table>
                  <thead>
                    <tr>
                      <th>Metric</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(operations.measurements)
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([key, value]) => (
                        <tr key={key}>
                          <td>{key}</td>
                          <td>{value}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </details>
            </>
          )}
        </section>
      )}
      <section>
        <h2>Service connectivity</h2>
        <button
          disabled={busy}
          onClick={() => run(async () => show(await api("/services")))}
        >
          Check services
        </button>
        {status && (
          <>
            <p>{new Date(status.as_of * 1000).toLocaleString()}</p>
            {Object.entries(status.services).map(([name, state]) => (
              <p key={name}>
                <b>{name}</b> · {state}
              </p>
            ))}
          </>
        )}
      </section>
    </>
  );
}
