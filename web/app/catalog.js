"use client";
import { useEffect, useState } from "react";

const names = {
  github: "GitHub Reviewed",
  kev: "CISA KEV",
  nvd: "NVD",
  asvs: "OWASP ASVS 5.0.0",
  cwe: "MITRE CWE index",
  osv: "OSV watchlist",
  "offline-osv": "OSV import",
  "offline-nvd": "NVD import",
  "offline-reference": "Reference import",
};
const when = (value) =>
  value
    ? new Date(
        typeof value === "number" ? value * 1000 : value,
      ).toLocaleString()
    : "—";

function Citation({ url }) {
  return typeof url === "string" && /^https:\/\//i.test(url) ? (
    <a
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      href={url}
    >
      {url}
    </a>
  ) : null;
}
export function Catalog({
  api,
  admin,
  operator,
  busy,
  run,
  submit,
  path,
  message,
  version,
}) {
  const [feed, setFeed] = useState(null),
    [result, setResult] = useState(null),
    [filters, setFilters] = useState({ q: "", source: "", offset: 0 }),
    [error, setError] = useState(""),
    [watch, setWatch] = useState(0);
  useEffect(() => {
    let stop = false,
      timer;
    async function refresh() {
      try {
        const [status, rows] = await Promise.all([
          api("/advisories/status"),
          api("/advisories?" + new URLSearchParams({ ...filters, limit: 15 })),
        ]);
        if (stop) return;
        setError("");
        setFeed(status);
        setResult(rows);
        if (
          Date.now() < watch ||
          status.sources.some((s) => s.lease * 1000 > Date.now())
        )
          timer = setTimeout(refresh, 5000);
      } catch (err) {
        if (!stop) setError(err.message);
      }
    }
    refresh();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [filters, version, watch]);
  const move = (n) => setFilters({ ...filters, offset: filters.offset + n });
  return (
    <>
      {error && <p role="alert">{error}</p>}
      {!feed && !error && <p>Loading catalog…</p>}
      {feed && (
        <>
          <div className="grid">
            {feed.sources.map((f) => (
              <section key={f.source}>
                <h2>{names[f.source]}</h2>
                <output>{feed.counts[f.source] || 0}</output>
                {f.source === "osv" && (
                  <p>
                    {feed.watch_count
                      ? feed.watch_count + " configured IDs"
                      : "Set OSV_WATCH_IDS to enable refresh."}
                  </p>
                )}
                <p>
                  {f.lease * 1000 > Date.now()
                    ? "Syncing"
                    : f.last_error ||
                      (!f.last_success
                        ? "Awaiting first sync"
                        : "Last sync succeeded")}
                </p>
                <p>
                  Last success · {when(f.last_success)}
                  <br />{" "}
                  {f.since_date
                    ? "Updates from " + when(f.since_date)
                    : ""}{" "}
                  {f.watermark ? "through " + when(f.watermark) : ""}
                </p>
                <p>
                  {f.enabled
                    ? "Next eligible · " + when(f.next_run)
                    : "Manual refresh"}
                </p>
                {operator && (
                  <div className="row">
                    <button
                      disabled={
                        busy ||
                        f.lease * 1000 > Date.now() ||
                        (f.source === "osv" && !feed.watch_count)
                      }
                      onClick={() =>
                        run(async () => {
                          await api("/advisories/" + f.source + "/sync", {});
                          setWatch(Date.now() + 90000);
                          message(
                            "Refresh requested. See sync history for the outcome.",
                          );
                        })
                      }
                    >
                      Sync now
                    </button>
                    {feed.scheduling && (
                      <button
                        disabled={
                          busy ||
                          (f.source === "osv" &&
                            !feed.watch_count &&
                            !f.enabled)
                        }
                        onClick={() =>
                          run(async () => {
                            await api(
                              "/advisories/" +
                                f.source +
                                "/schedule?enabled=" +
                                !f.enabled,
                              {},
                            );
                            setWatch(Date.now() + 90000);
                          })
                        }
                      >
                        {f.enabled
                          ? "Pause schedule"
                          : "Schedule every " + feed.interval / 3600 + "h"}
                      </button>
                    )}
                  </div>
                )}
              </section>
            ))}
          </div>
          <p>
            This product uses data from the NVD API but is not endorsed or
            certified by the NVD. GitHub advisory data is distributed under{" "}
            <Citation url="https://creativecommons.org/licenses/by/4.0/" />.
            OWASP ASVS requirements are normalized from the OWASP project under{" "}
            <Citation url="https://creativecommons.org/licenses/by-sa/4.0/" />.
          </p>
          <details>
            <summary>Sync history · latest 30 runs</summary>
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Started</th>
                  <th>Outcome</th>
                  <th>Changed</th>
                </tr>
              </thead>
              <tbody>
                {feed.history.map((r) => (
                  <tr key={r.id}>
                    <td>{names[r.source]}</td>
                    <td>{when(r.started)}</td>
                    <td>
                      {r.state} {r.detail}
                    </td>
                    <td>{r.changed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
          {operator && (
            <details>
              <summary>Import offline advisory JSON</summary>
              <p>
                Single OSV record, OSV batch, NVD response or normalized
                references. Maximum 8 MB.
              </p>
              <form
                onSubmit={submit(async ({ file }) => {
                  if (file.size > 8000000) throw Error("File too large");
                  const data = await api(
                    "/advisories/import",
                    JSON.parse(await file.text()),
                  );
                  message(data.changed + " records updated");
                  setFilters({ q: "", source: "", offset: 0 });
                })}
              >
                <input type="file" name="file" required accept=".json" />
                <button disabled={busy}>Import</button>
              </form>
            </details>
          )}
          <section>
            <h2>Search published records</h2>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setFilters({
                  ...Object.fromEntries(new FormData(e.target)),
                  offset: 0,
                });
              }}
            >
              <input
                name="q"
                maxLength={180}
                placeholder="Identifier, package, title or keyword"
              />
              <select name="source" aria-label="Advisory origin">
                <option value="">All sources</option>
                {Object.entries(names).map(([k, n]) => (
                  <option value={k} key={k}>
                    {n} ({feed.counts[k] || 0})
                  </option>
                ))}
              </select>
              <button className="primary">Search</button>
            </form>
          </section>
          <div className="row">
            <p>
              {result.total} records · offset {filters.offset}
            </p>
            <button disabled={!filters.offset} onClick={() => move(-15)}>
              Previous
            </button>
            <button
              disabled={filters.offset + 15 >= result.total}
              onClick={() => move(15)}
            >
              Next
            </button>
          </div>
          {result.items.map((r) => (
            <details key={r.source + ":" + r.identifier}>
              <summary>
                {r.withdrawn ? "Withdrawn · " : ""}
                {r.identifier} · {r.title}
              </summary>
              <p>
                {names[r.source]} · {when(r.modified)} · {r.severity}{" "}
                {r.cvss != null ? "CVSS " + r.cvss : ""}
              </p>
              <p>{[...r.aliases, ...r.cwes].join(" · ")}</p>
              {r.description}
              <p>{r.remediation}</p>
              {r.affected.length > 0 && (
                <details>
                  <summary>{r.affected.length} package entries</summary>
                  <pre>{JSON.stringify(r.affected, null, 2)}</pre>
                </details>
              )}
              {r.references.slice(0, 8).map((url, i) => (
                <p key={i}>
                  <Citation url={url} />
                </p>
              ))}
              {admin && path && !r.withdrawn && (
                <button
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      const data = await api(
                        path +
                          "/advisories/" +
                          r.source +
                          "/" +
                          encodeURIComponent(r.identifier),
                        {},
                      );
                      message(
                        data.added
                          ? "Saved a dated copy to snapshot knowledge."
                          : "Copy already present.",
                      );
                    })
                  }
                >
                  Copy to selected snapshot
                </button>
              )}
            </details>
          ))}
        </>
      )}
    </>
  );
}

export function PackageReview({ review, Filter, save }) {
  if (!review) return <p>Loading dependency review…</p>;
  return (
    <>
      <section>
        <h2>Patch review · {review.items.length} advisory associations</h2>
        <p>
          Package and version metadata only. Verify deployment and compatibility
          before upgrading. Empty results do not establish safety.
        </p>
        {review.truncated && (
          <p role="alert">
            Review limit reached. Only partial results are shown.
          </p>
        )}
        {review.feeds.map((f) => (
          <p key={f.source}>
            {names[f.source]} ·{" "}
            {f.watermark
              ? "through " + when(f.watermark)
              : "no successful sync"}{" "}
            {f.last_error}
          </p>
        ))}
        <button
          onClick={() =>
            save(
              new Blob([JSON.stringify(review, null, 2)]),
              "dependency-review.json",
            )
          }
        >
          Export review
        </button>
      </section>
      {review.items.length > 0 && (
        <Filter rows={review.items}>
          {(rows) =>
            rows.map((r, i) => (
              <details key={i}>
                <summary>
                  {r.status} · {r.package} {r.version} · {r.identifier}
                </summary>
                <p>
                  {r.path} · {r.ecosystem} · {r.relationship}
                </p>
                <p>
                  {names[r.source]} · {r.cves.join(", ")} · {when(r.modified)}
                </p>
                <p>
                  Published constraint · {r.constraint || "See source metadata"}
                  <br />
                  Published fixes · {r.fixes.join(", ") || "Unavailable"}
                </p>
                {Object.entries(r.kev).map(([id, text]) => (
                  <p key={id}>
                    CISA KEV · {id} · {text}
                  </p>
                ))}
                <Citation url={r.reference} />
              </details>
            ))
          }
        </Filter>
      )}
      <h2>Package inventory</h2>
    </>
  );
}
