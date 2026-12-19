import { useState } from "react";
import { bands } from "./findings";

export default function Reports({ path, api, run, busy, save, role, archive }) {
  const [scope, S] = useState("all"),
    [priority, P] = useState("all"),
    [format, F] = useState("pdf"),
    [preview, show] = useState(null);
  const url = (f) =>
    path + "/report/" + f + "?" + new URLSearchParams({ scope, priority });
  function download(endpoint, fmt, id = "current") {
    return run(async () =>
      save(
        await api(endpoint, undefined, "GET", true),
        "assessment-" + id + "." + (fmt === "cdx" ? "cdx.json" : fmt),
      ),
    );
  }
  return (
    <>
      <section>
        <h2>Assessment builder</h2>
        <fieldset disabled={busy} className="row">
          <label>
            Decisions
            <select
              value={scope}
              onChange={(e) => {
                S(e.target.value);
                show(null);
              }}
            >
              <option value="all">All decisions</option>
              <option value="active">Active only</option>
              <option value="supported">Evidence-supported only</option>
            </select>
          </label>
          <label>
            Priority
            <select
              value={priority}
              onChange={(e) => {
                P(e.target.value);
                show(null);
              }}
            >
              <option value="all">All priorities</option>
              {bands.map((b) => (
                <option key={b}>{b}</option>
              ))}
            </select>
          </label>
          <label>
            Format
            <select value={format} onChange={(e) => F(e.target.value)}>
              {["pdf", "html", "md", "json", "sarif", "cdx"].map((f) => (
                <option value={f} key={f}>
                  {f === "cdx" ? "CycloneDX" : f.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
          <button
            onClick={() => run(async () => show(await api(url("preview"))))}
          >
            Preview assessment
          </button>
          <button
            className="primary"
            onClick={() => download(url(format), format)}
          >
            Download
          </button>
          {role !== "viewer" && (
            <button onClick={() => run(() => api(url(format), {}))}>
              Save to history
            </button>
          )}
        </fieldset>
        <p>
          Preview shows assessment content at generation time. Filters affect
          findings only. SARIF exports findings and CycloneDX exports locked
          components. Downloads regenerate from current records.
        </p>
      </section>
      {preview && (
        <section>
          <h2>Preview · {new Date(preview.generated).toLocaleString()}</h2>
          {preview.lines.map((l, i) =>
            preview.headings.includes(i) ? (
              <h3 key={i}>{l}</h3>
            ) : (
              <div key={i}>{l}</div>
            ),
          )}
          {preview.total > preview.lines.length && (
            <p>
              Showing first {preview.lines.length} of {preview.total} entries.
              Download for the full report.
            </p>
          )}
        </section>
      )}
      <section>
        <h2>Saved reports</h2>
        <p>
          Last 10 per snapshot · 16 MiB each · visible to all workspace roles
        </p>
        {!archive.length && <p>No saved reports for this snapshot.</p>}
        {archive.map((r) => (
          <details key={r.id}>
            <summary>
              #{r.id} · {r.format.toUpperCase()} ·{" "}
              {new Date(r.created).toLocaleString()} · {r.scope} / {r.priority}
            </summary>
            <p>
              {r.actor} · {r.size.toLocaleString()} bytes
            </p>
            <code>SHA-256 {r.digest}</code>
            <div className="row">
              <button
                disabled={busy}
                onClick={() =>
                  download(path + "/reports/" + r.id, r.format, r.id)
                }
              >
                Download saved copy
              </button>
              {role === "admin" && (
                <button
                  disabled={busy}
                  onClick={() => {
                    if (
                      confirm("Delete saved report #" + r.id + " permanently?")
                    )
                      run(() =>
                        api(path + "/reports/" + r.id, undefined, "DELETE"),
                      );
                  }}
                >
                  Delete
                </button>
              )}
            </div>
          </details>
        ))}
      </section>
    </>
  );
}
