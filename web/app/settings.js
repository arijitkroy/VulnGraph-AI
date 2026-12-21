import { useState } from "react";

export default function Settings({ cfg, admin, api, run, busy, message }) {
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
          ? "Changes apply to the shared local workspace."
          : "Only administrators can change workspace settings."}{" "}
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
                Workspace name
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
              Each role requires a deployment password hash. Disabling a role
              revokes its sessions. Shorter durations also cap existing
              sessions. Admin access remains enabled.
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
