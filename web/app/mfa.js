import { useState, useEffect } from "react";

export default function Factors({ api, finish }) {
  const [status, show] = useState(null),
    [pending, setup] = useState(null),
    [error, warn] = useState(""),
    [busy, wait] = useState(false);
  useEffect(() => {
    api("/mfa")
      .then(show)
      .catch((e) => warn(e.message));
  }, []);
  async function change(e) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    warn("");
    wait(true);
    try {
      if (status.enabled) {
        if (
          !confirm(
            "Remove the authenticator and sign out all sessions for this account?",
          )
        )
          return;
        await api("/mfa/disable", fields);
        finish(null);
      } else if (pending) {
        const result = await api("/mfa/confirm", {
          ...fields,
          enrollment: pending.enrollment,
        });
        finish(result.recovery);
      } else {
        const result = await api("/mfa/start", fields);
        form.reset();
        setup(result);
      }
    } catch (err) {
      warn(err.message);
    } finally {
      wait(false);
    }
  }
  return (
    <section>
      <h2>Authenticator app</h2>
      {error && <p role="alert">{error}</p>}
      {!status ? (
        !error && <p>Loading…</p>
      ) : !status.available ? (
        <p>Enrollment unavailable. Configure MFA_KEY on the API service.</p>
      ) : (
        <>
          <p>
            {status.enabled
              ? "Enabled · " + status.remaining + " recovery codes left"
              : "Use a time-based authenticator with six digits and a 30-second interval."}{" "}
            {status.required && "Enrollment is required for workspace access."}
          </p>
          {pending && (
            <>
              <p>
                Enter this setup key manually in your authenticator. It expires
                in five minutes.
              </p>
              <code>{pending.secret}</code>
            </>
          )}
          <form onSubmit={change}>
            {!pending && (
              <label>
                Current password{" "}
                <input
                  required
                  type="password"
                  autoComplete="current-password"
                  name="password"
                  maxLength={256}
                />
              </label>
            )}
            {(pending || status.enabled) && (
              <label>
                {pending ? "Six-digit code" : "Fresh code or recovery code"}{" "}
                <input
                  required
                  type="password"
                  name="code"
                  autoComplete="one-time-code"
                  maxLength={64}
                />
              </label>
            )}
            <button disabled={busy}>
              {status.enabled
                ? "Remove authenticator"
                : pending
                  ? "Confirm enrollment"
                  : "Set up authenticator"}
            </button>
            {pending && (
              <button type="button" disabled={busy} onClick={() => setup(null)}>
                Cancel setup
              </button>
            )}
          </form>
        </>
      )}
    </section>
  );
}
