import { useState, useEffect } from "react";

const nameRules = {
  pattern: "[a-z][a-z0-9_\\-]{0,47}",
  maxLength: 48,
  required: true,
  title:
    "Start with a lowercase letter. Use lowercase letters, digits, underscores or hyphens.",
};

function Password({ label, required = true }) {
  return (
    <label>
      {label}
      <input
        type="password"
        name="password"
        autoComplete="new-password"
        minLength={15}
        maxLength={256}
        required={required}
      />
    </label>
  );
}

function Account({ entry, operator, repositories, busy, save }) {
  const [role, setRole] = useState(entry?.role || "viewer");
  const [all, setAll] = useState(entry?.repositories === null);
  const [grants, setGrants] = useState(entry?.repositories || []);
  const options = [...new Set([...repositories, ...grants])].sort();
  function submit(e) {
    e.preventDefault();
    const form = e.currentTarget,
      fields = new FormData(form);
    const password = fields.get("password");
    const payload = {
      role,
      enabled: fields.has("enabled"),
      repositories: role === "admin" || all ? null : grants,
    };
    if (password) payload.password = password;
    if (entry) payload.version = entry.version;
    else payload.username = fields.get("username");
    if (
      entry &&
      !confirm(
        "Update " +
          entry.username +
          " and revoke all of their active sessions?",
      )
    )
      return;
    save(
      entry ? "/users/" + entry.username : "/users",
      payload,
      entry ? "PUT" : "POST",
      form,
    );
  }
  return (
    <form className="preferences" onSubmit={submit}>
      <fieldset className="row" disabled={busy}>
        {!entry && (
          <label>
            Username
            <input name="username" autoComplete="off" {...nameRules} />
          </label>
        )}
        <label>
          Role
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option>viewer</option>
            <option>reviewer</option>
            {operator && <option>admin</option>}
          </select>
        </label>
        <Password
          label={entry ? "Reset password (optional)" : "Initial password"}
          required={!entry}
        />
        <label>
          <input
            type="checkbox"
            name="enabled"
            defaultChecked={entry?.enabled ?? true}
          />{" "}
          Enabled
        </label>
        {role === "admin" ? (
          <p>Administrators can manage all repositories in this workspace.</p>
        ) : (
          <>
            <label>
              <input
                type="checkbox"
                checked={all}
                onChange={(e) => setAll(e.target.checked)}
              />{" "}
              All existing and future repositories
            </label>
            {!all && (
              <div className="wide">
                <p>
                  Repository names · {grants.length} of 100 grants. Empty
                  selection gives no repository access.
                </p>
                <div className="row">
                  {options.map((n) => (
                    <label key={n}>
                      <input
                        type="checkbox"
                        checked={grants.includes(n)}
                        onChange={(e) =>
                          setGrants(
                            e.target.checked
                              ? [...grants, n]
                              : grants.filter((x) => x !== n),
                          )
                        }
                      />
                      {n}
                    </label>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
        <button
          className="primary"
          disabled={role !== "admin" && !all && grants.length > 100}
        >
          {entry ? "Save account" : "Create account"}
        </button>
      </fieldset>
    </form>
  );
}

export default function Access({ cfg, api, busy, run, message, list }) {
  const [users, setUsers] = useState(null),
    [spaces, setSpaces] = useState([]),
    [events, setEvents] = useState([]),
    [error, warn] = useState(""),
    [revision, reload] = useState(0);
  const admin = cfg.role === "admin";
  const [sessions, setSessions] = useState([]);
  useEffect(() => {
    let current = true;
    warn("");
    Promise.all([
      admin ? api("/users") : [],
      admin ? api("/audit") : [],
      cfg.operator ? api("/workspaces") : [],
      api("/sessions"),
    ])
      .then(([u, a, w, s]) => {
        if (current) {
          setUsers(u);
          setEvents(a);
          setSpaces(w);
          setSessions(s);
        }
      })
      .catch((e) => {
        if (current) warn(e.message);
      });
    return () => {
      current = false;
    };
  }, [revision, admin, cfg.workspace]);
  function save(url, payload, method, form) {
    run(async () => {
      await api(url, payload, method);
      form.reset();
      message(
        url === "/workspaces"
          ? "Workspace created. Sign in to it as admin to provision accounts."
          : "Changes saved.",
      );
      reload((v) => v + 1);
    });
  }
  return (
    <>
      {error && <p role="alert">{error}</p>}
      <details>
        <summary>Active sessions · {sessions.length} visible</summary>
        <p>
          Remaining time is recorded at refresh. Session identifiers are
          separate from bearer tokens.
        </p>
        <button disabled={busy} onClick={() => reload((v) => v + 1)}>
          Refresh sessions
        </button>
        {sessions.map((s) => (
          <div key={s.id} className="row">
            <code>{s.id.slice(0, 8)}</code>
            {s.username} · {s.role} · {Math.ceil(s.seconds_left / 60)} min
            {s.current ? (
              <b>This session</b>
            ) : (
              <button
                disabled={busy}
                onClick={() => {
                  if (confirm("Sign out this session for " + s.username + "?"))
                    run(async () => {
                      await api("/sessions/" + s.id, {}, "DELETE");
                      reload((v) => v + 1);
                    });
                }}
              >
                Revoke
              </button>
            )}
          </div>
        ))}
      </details>
      {cfg.named && (
        <section>
          <h2>Change password · {cfg.username}</h2>
          <form
            className="preferences"
            onSubmit={(e) => {
              e.preventDefault();
              save(
                "/password",
                Object.fromEntries(new FormData(e.currentTarget)),
                "POST",
                e.currentTarget,
              );
            }}
          >
            <fieldset disabled={busy} className="row">
              <label>
                Current password
                <input
                  required
                  name="current"
                  autoComplete="current-password"
                  type="password"
                  maxLength={256}
                />
              </label>
              <Password label="New password · 15–256 characters" />
              <button>Change password</button>
            </fieldset>
          </form>
          <p>Changing your password signs out your other sessions.</p>
        </section>
      )}
      {cfg.operator && (
        <section>
          <h2>Workspaces</h2>
          <p>
            Sign out and enter another workspace ID to switch. Each workspace
            has its own named accounts and repository inventory.
          </p>
          <div className="row">
            {spaces.map((w) => (
              <code key={w.slug}>
                {w.slug}
                {w.slug === cfg.workspace ? " (current)" : ""}
              </code>
            ))}
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              save(
                "/workspaces",
                Object.fromEntries(new FormData(e.currentTarget)),
                "POST",
                e.currentTarget,
              );
            }}
          >
            <label>
              Workspace ID <input name="slug" {...nameRules} />
            </label>
            <button disabled={busy}>Create workspace</button>
          </form>
        </section>
      )}
      {admin && (
        <>
          <section>
            <div className="row">
              <h2>Accounts · {cfg.workspace}</h2>
              <button onClick={() => reload((v) => v + 1)}>
                Refresh access records
              </button>
            </div>
            <p>
              Passwords require 15–256 characters. Grants cover every revision
              with the exact repository name, including future imports.
            </p>
            <details>
              <summary>Add named account</summary>
              <Account
                key={revision}
                operator={cfg.operator}
                repositories={list.map((x) => x.name)}
                busy={busy}
                save={save}
              />
            </details>
            {!users && !error && <p>Loading accounts…</p>}
            {users?.length === 0 && <p>No named accounts in this workspace.</p>}
            {users?.map((u) => (
              <details key={u.username + "-" + u.version}>
                <summary>
                  {u.username} · {u.role} · {u.enabled ? "Enabled" : "Disabled"}{" "}
                  ·{" "}
                  {u.repositories === null
                    ? "All repositories"
                    : u.repositories.length + " grants"}
                </summary>
                {u.username === cfg.username ||
                (!cfg.operator && u.role === "admin") ? (
                  <p>
                    Only the deployment operator can edit administrator access.
                  </p>
                ) : (
                  <Account
                    entry={u}
                    operator={cfg.operator}
                    repositories={list.map((x) => x.name)}
                    busy={busy}
                    save={save}
                  />
                )}
              </details>
            ))}
          </section>
          <details>
            <summary>
              Workspace security events · {events.length} loaded
            </summary>
            <table>
              <thead>
                <tr>
                  {["Time", "Account", "Action", "Target", "Status"].map(
                    (v) => (
                      <th key={v}>{v}</th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {events.map((v) => (
                  <tr key={v.id}>
                    <td>{new Date(v.created).toLocaleString()}</td>
                    <td>{v.username}</td>
                    <td>{v.action}</td>
                    <td>{v.target}</td>
                    <td>{v.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.length > 0 && events.length % 100 === 0 && (
              <button
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    const more = await api("/audit?before=" + events.at(-1).id);
                    if (!more.length) message("No older events.");
                    else setEvents([...events, ...more]);
                  })
                }
              >
                Load older events
              </button>
            )}
          </details>
        </>
      )}
    </>
  );
}
