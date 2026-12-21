import { useEffect, useState } from "react";
import { bands } from "./findings";

export default function Reports({
  path,
  api,
  run,
  busy,
  save,
  role,
  archive,
  distributed,
}) {
  const [jobs, update] = useState([]),
    [saved, history] = useState(null),
    [error, warn] = useState("");
  useEffect(() => {
    if (!distributed || busy) return;
    let stopped = false,
      timer;
    async function poll() {
      try {
        const rows = await api(path + "/report-jobs");
        if (stopped) return;
        update(rows);
        const data = await api(path + "/reports");
        if (stopped) return;
        history(data);
        warn("");
        if (rows.some((j) => ["QUEUED", "RUNNING", "SENT"].includes(j.state)))
          timer = setTimeout(poll, 3000);
      } catch (e) {
        if (!stopped) warn(e.message);
      }
    }
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [path, busy, distributed, archive]);
  const copies = saved ?? archive;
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
            <button
              onClick={() =>
                run(() =>
                  api(url(format) + (distributed ? "&queued=true" : ""), {}),
                )
              }
            >
              {distributed ? "Queue saved report" : "Save to history"}
            </button>
          )}
        </fieldset>
        <p>
          Preview shows assessment content at generation time. Filters affect
          findings only. SARIF exports findings and CycloneDX exports locked
          components. Downloads regenerate from current records.
        </p>
      </section>
      {error && <p role="alert">{error}</p>}
      {distributed && jobs.length > 0 && (
        <section>
          <h2>Report jobs</h2>
          <p>
            Reports use evidence available when the worker processes the
            request.
          </p>
          {jobs.slice(0, 10).map((j) => (
            <div key={j.id} className="row">
              <b>
                #{j.id} · {j.format.toUpperCase()}
              </b>
              {j.scope} / {j.priority} · {j.state} · {j.stage} · {j.attempts}{" "}
              attempts {j.duration_ms != null && " · " + j.duration_ms + " ms"}{" "}
              {j.error}
              {j.report_id && " · saved #" + j.report_id}
              {["QUEUED", "SENT", "RUNNING"].includes(j.state) && (
                <button
                  disabled={busy}
                  onClick={() =>
                    run(() =>
                      api(path + "/report-jobs/" + j.id + "/cancel", {}),
                    )
                  }
                >
                  Cancel
                </button>
              )}
            </div>
          ))}
        </section>
      )}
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
          Last 10 per snapshot · 16 MiB each · visible to accounts with
          repository access
        </p>
        {!copies.length && <p>No saved reports for this snapshot.</p>}
        {copies.map((r) => (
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
