"use client";
import Findings, { bands } from "./findings";
import { pack } from "./directory";
import { Catalog, PackageReview } from "./catalog";
import { useState, useEffect, useRef } from "react";
const pages = [
  "Overview",
  "Repositories",
  "Explorer",
  "Findings",
  "Dependencies",
  "Graph",
  "Assistant",
  "Advisories",
  "Knowledge",
  "Reports",
  "Settings",
];
function Table({ cols, rows }) {
  return rows.length ? (
    <table>
      <thead>
        <tr>
          {cols.map((c) => (
            <th key={c}>{c}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={i}>
            {row.map((v, j) => (
              <td key={j}>{v}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  ) : (
    <p>No records in this selection.</p>
  );
}
function Dump({ value }) {
  return <pre>{JSON.stringify(value, null, 2)}</pre>;
}
function save(blob, name) {
  const link = document.createElement("a");
  link.download = name;
  link.href = URL.createObjectURL(blob);
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}
function Filter({ rows, children }) {
  const [q, change] = useState(""),
    [n, set] = useState(0);
  const hits = q
    ? rows.filter((r) =>
        JSON.stringify(r).toLowerCase().includes(q.toLowerCase()),
      )
    : rows;
  const offset = n >= hits.length ? 0 : n;
  return (
    <>
      <div className="row">
        <input
          type="search"
          placeholder="Filter records"
          aria-label="Filter records"
          value={q}
          onChange={(e) => {
            change(e.target.value);
            set(0);
          }}
        />
        <span>{hits.length} matches</span>
        <button disabled={!offset} onClick={() => set(offset - 50)}>
          Previous
        </button>
        <button
          disabled={offset + 50 >= hits.length}
          onClick={() => set(offset + 50)}
        >
          Next
        </button>
      </div>
      {children(hits.slice(offset, offset + 50))}
    </>
  );
}
function Graph({ files, packages, findings }) {
  const [focus, select] = useState(""),
    [relation, choose] = useState("");
  const rows = [
    ...packages.map(([p, , n]) => [p, "lists", n]),
    ...findings.map((x) => [x.path, "reported", x.title]),
    ...Object.entries(files).flatMap(([p, f]) => [
      ...(f.relationships || []).map(([parent, relation, child]) => [
        parent === "<root>" ? p : parent,
        relation,
        child,
      ]),
      ...f.imports.map((n) => [p, "imports", n]),
      ...f.symbols.map(([n]) => [p, "defines", n]),
    ]),
  ];
  return (
    <>
      <section className="row">
        <select
          aria-label="Relationship"
          value={relation}
          onChange={(e) => choose(e.target.value)}
        >
          <option value="">All relationships</option>
          {Array.from(new Set(rows.map((row) => row[1]))).map((r) => (
            <option key={r}>{r}</option>
          ))}
        </select>
        <button onClick={() => select("")}>
          {focus ? "Clear selection · " + focus : "Select a node to filter"}
        </button>
      </section>
      <Filter
        rows={rows.filter(
          ([a, r, b]) =>
            (!relation || relation === r) &&
            (!focus || focus === a || focus === b),
        )}
      >
        {(edges) => (
          <section>
            {edges.map(([a, r, b], i) => (
              <div className="edge" key={i}>
                <button onClick={() => select(a)}>{a}</button>
                <span>— {r} →</span>
                <button onClick={() => select(b)}>{b}</button>
              </div>
            ))}
          </section>
        )}
      </Filter>
    </>
  );
}
export default function Console() {
  const [token, authorize] = useState(""),
    [page, open] = useState(pages[0]),
    [sid, select] = useState(0),
    [version, refresh] = useState(0),
    [model, show] = useState(null),
    [notice, message] = useState(""),
    [busy, working] = useState(false);
  const session = useRef(0);
  const [scope, setScope] = useState("all"),
    [reportPriority, setReportPriority] = useState("all");
  const [matches, setMatches] = useState(null);
  const directory = useRef(null);
  async function importGit(source) {
    const result = await api("/git", source);
    message(
      result.unchanged
        ? "Commit already imported or queued."
        : "Snapshot queued · " + result.id,
    );
  }
  function reset() {
    session.current++;
    setMatches(null);
    authorize("");
    show(null);
    open(pages[0]);
    select(0);
    message("");
    working(false);
  }
  async function api(
    url,
    body,
    method = body === undefined ? "GET" : "POST",
    binary = false,
  ) {
    const headers = { "X-Console": "1", Authorization: "Bearer " + token };
    if (body !== undefined && !(body instanceof File)) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const res = await fetch("/api/v1" + url, {
      method,
      headers,
      body,
      cache: "no-store",
    });
    if (!res.ok) {
      if (res.status === 401 && token) reset();
      const data = await res.json().catch(() => ({}));
      throw Error(data.detail || "Request failed " + res.status);
    }
    return binary ? res.blob() : res.json();
  }
  async function run(fn) {
    const epoch = session.current;
    message("");
    working(true);
    try {
      await fn();
      if (epoch === session.current) refresh((v) => v + 1);
    } catch (e) {
      if (epoch === session.current) message(e.message);
    } finally {
      if (epoch === session.current) working(false);
    }
  }
  function submit(fn) {
    return (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fields = Object.fromEntries(new FormData(form));
      run(async () => {
        await fn(fields);
        form.reset();
      });
    };
  }
  useEffect(() => {
    if (!token) return;
    let stopped = false,
      timer;
    const controller = new AbortController();
    async function follow(current) {
      try {
        const response = await fetch("/api/v1/jobs/events", {
          headers: { Authorization: "Bearer " + token },
          signal: controller.signal,
        });
        if (!response.ok) return;
        const reader = response.body
          .pipeThrough(new TextDecoderStream())
          .getReader();
        let pending = "";
        try {
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            const frames = (pending + value).split("\n\n");
            pending = frames.pop();
            for (const frame of frames) {
              const line = frame
                .split("\n")
                .find((s) => s.startsWith("data: "));
              if (
                line &&
                JSON.stringify(JSON.parse(line.slice(6))) !==
                  JSON.stringify(current)
              )
                return;
            }
          }
        } finally {
          await reader.cancel();
        }
      } catch (e) {
        if (!stopped) message("Job stream unavailable. Retrying.");
      } finally {
        if (!stopped) timer = setTimeout(load, 1500);
      }
    }
    async function load() {
      try {
        const [cfg, list, jobs] = await Promise.all([
          api("/settings"),
          api("/snapshots"),
          api("/jobs"),
        ]);
        if (stopped) return;
        const ready = list.filter((x) => x.state === "COMPLETED");
        const id = ready.find((x) => x.id === sid)?.id || ready[0]?.id || 0;
        const path = "/snapshots/" + id;
        const [data, history, review] = id
          ? await Promise.all([
              api(path),
              page === "Assistant" ? api(path + "/history") : [],
              page === "Dependencies" ? api(path + "/dependencies") : null,
            ])
          : [null, []];
        if (stopped) return;
        show({ cfg, list, jobs, ready, path, data, history, review });
        if (
          jobs.some((j) =>
            ["SENT", "QUEUED", "RUNNING", "PARSING"].includes(j.state),
          ) ||
          list.some((x) => ["PARSING", "QUEUED"].includes(x.state))
        )
          follow(jobs);
      } catch (e) {
        if (!stopped) message(e.message);
      }
    }
    load();
    return () => {
      stopped = true;
      controller.abort();
      clearTimeout(timer);
    };
  }, [token, sid, page, version]);
  if (!token)
    return (
      <main className="gate">
        <section className="login">
          <strong>◇ VulnGraph AI</strong>
          <small>LOCAL WORKSPACE</small>
          <h1>Evidence review</h1>
          <form
            onSubmit={submit(async (f) =>
              authorize((await api("/login", f)).token),
            )}
          >
            <label htmlFor="role">Account</label>
            <select id="role" name="role">
              <option>admin</option>
              <option>reviewer</option>
              <option>viewer</option>
            </select>
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              name="password"
              autoComplete="current-password"
              required
            />
            <button className="primary" disabled={busy}>
              Sign in
            </button>
          </form>
          {notice && <p role="alert">{notice}</p>}
        </section>
      </main>
    );
  const { cfg, list, jobs, ready, path, data, history } = model || {};
  const admin = cfg?.role === "admin";
  const findings = data?.records.filter((x) => x.kind === "finding") || [],
    knowledge = data?.records.filter((x) => x.kind === "knowledge") || [];
  const { files, packages, warnings } = data?.inventory || {};
  const activity = model && (
    <>
      <section>
        <h2>Snapshots</h2>
        <Table
          cols={["Repository", "Revision", "Created (UTC)", "State", "Action"]}
          rows={list.map((x) => [
            x.name,
            x.revision,
            x.created,
            x.state,
            admin &&
              (["PARSING", "QUEUED"].includes(x.state) ? (
                <button
                  disabled={busy}
                  onClick={() =>
                    run(() => api("/snapshots/" + x.id + "/cancel", {}))
                  }
                >
                  Cancel
                </button>
              ) : (
                <button
                  disabled={busy}
                  onClick={() => {
                    if (
                      confirm(
                        "Permanently delete " +
                          x.name +
                          " / " +
                          x.revision +
                          " and its reviews?",
                      )
                    )
                      run(() => api("/snapshots/" + x.id, undefined, "DELETE"));
                  }}
                >
                  Delete
                </button>
              )),
          ])}
        />
      </section>
      <section>
        <h2>Recent jobs</h2>
        <Table
          cols={[
            "Snapshot",
            "Task",
            "State",
            "Attempts",
            "Duration (ms)",
            "Error",
            "Action",
          ]}
          rows={jobs.map((j) => [
            j.snapshot,
            j.action,
            j.state,
            j.attempts,
            j.duration_ms,
            j.error,
            admin && j.state === "FAILED" && j.action !== "parse" && (
              <button
                disabled={busy}
                onClick={() =>
                  run(() => api("/jobs/" + j.snapshot + "/retry", {}))
                }
              >
                Retry
              </button>
            ),
          ])}
        />
      </section>
    </>
  );
  return (
    <>
      <aside>
        <strong>
          <b>◇</b> VulnGraph AI
        </strong>
        <small>LOCAL WORKSPACE</small>
        <nav>
          {pages.map((p) => (
            <button
              key={p}
              className={page === p ? "active" : ""}
              onClick={() => {
                open(p);
                message("");
              }}
            >
              {p}
            </button>
          ))}
        </nav>
      </aside>
      <main>
        <header>
          <span id="crumb">
            {cfg?.role} / {cfg?.stack}
          </span>
          {data && (
            <select
              aria-label="Snapshot"
              value={data.id}
              disabled={busy}
              onChange={(e) => {
                select(+e.target.value);
                show(null);
              }}
            >
              {ready.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name} / {x.revision}
                </option>
              ))}
            </select>
          )}
          <button disabled={busy} onClick={() => refresh((v) => v + 1)}>
            Refresh
          </button>
          <button
            onClick={() => {
              api("/logout", {}).catch(() => {});
              reset();
            }}
          >
            Sign out
          </button>
        </header>
        {notice && <p role="alert">{notice}</p>}
        <article key={page + path}>
          <h1>{page}</h1>
          {busy && <progress aria-label="Processing" />}
          {!model ? (
            <p>Loading workspace…</p>
          ) : page === "Advisories" ? (
            <Catalog
              {...{ api, admin, busy, run, submit, message, version }}
              path={data ? path : null}
            />
          ) : page === "Settings" ? (
            <section>
              <Dump value={cfg} />
            </section>
          ) : page === "Repositories" || (!data && page === "Overview") ? (
            <>
              {admin && (
                <>
                  <section>
                    <h2>Import from GitHub</h2>
                    <p>
                      Enter an owner/repository or HTTPS GitHub URL. A branch,
                      tag or commit is resolved to an immutable snapshot.
                    </p>
                    <form onSubmit={submit(importGit)}>
                      <input
                        required
                        name="repository"
                        placeholder="owner/repository"
                        maxLength={200}
                      />
                      <input
                        required
                        name="ref"
                        placeholder="Branch or commit"
                        defaultValue="HEAD"
                        maxLength={180}
                      />
                      <button className="primary" disabled={busy}>
                        Fetch snapshot
                      </button>
                    </form>
                    {data?.origin && (
                      <p>
                        <button
                          disabled={busy}
                          onClick={() =>
                            run(() => importGit(JSON.parse(data.origin)))
                          }
                        >
                          Sync {data.name} · {JSON.parse(data.origin).ref}
                        </button>
                      </p>
                    )}
                  </section>
                  <section>
                    <h2>Import a local folder</h2>
                    <p>
                      Selected source files and manifests are packed in your
                      browser. Ignore rules apply on the server. Review the
                      folder for secrets first.
                    </p>
                    <form
                      onSubmit={submit(async ({ name, revision }) => {
                        const archive = await pack(
                          Array.from(directory.current.files),
                        );
                        await api(
                          "/snapshots?" +
                            new URLSearchParams({ name, revision }),
                          archive,
                        );
                      })}
                    >
                      <input
                        required
                        name="name"
                        placeholder="Repository"
                        maxLength={100}
                      />
                      <input
                        required
                        name="revision"
                        placeholder="Revision label"
                        maxLength={100}
                      />
                      <input
                        required
                        ref={directory}
                        type="file"
                        webkitdirectory=""
                        multiple
                      />
                      <button disabled={busy}>Import folder</button>
                    </form>
                  </section>
                  <section>
                    <h2>Import a ZIP, TAR or TAR.GZ snapshot</h2>
                    <p>
                      Up to 8 MB. Use paths relative to the repository root.
                    </p>
                    <form
                      onSubmit={submit(({ name, revision, archive }) =>
                        api(
                          "/snapshots?" +
                            new URLSearchParams({ name, revision }),
                          archive,
                        ),
                      )}
                    >
                      <input
                        required
                        name="name"
                        placeholder="Repository"
                        maxLength={100}
                      />
                      <input
                        required
                        name="revision"
                        placeholder="Revision"
                        maxLength={100}
                      />
                      <input
                        required
                        type="file"
                        accept=".zip,.tar,.tar.gz,.tgz"
                        name="archive"
                      />
                      <button className="primary" disabled={busy}>
                        Import
                      </button>
                    </form>
                  </section>
                </>
              )}
              {activity}
            </>
          ) : !data ? (
            <p>Select Repositories to import a snapshot.</p>
          ) : (
            <>
              {page === "Overview" && (
                <>
                  <div className="grid">
                    {Object.entries({
                      Repositories: new Set(list.map((x) => x.name)).size,
                      "Snapshot files": Object.keys(files).length,
                      "Structure chunks": data.inventory.chunks ?? 0,
                      "Imported findings": findings.length,
                      "Active findings": findings.filter((x) => x.active)
                        .length,
                      "Package entries": packages.length,
                      "Knowledge records": knowledge.length,
                    }).map(([k, v]) => (
                      <section key={k}>
                        {k}
                        <output>{v}</output>
                      </section>
                    ))}
                  </div>
                  <section>
                    <h2>Internal priority · all review states</h2>
                    {bands.map((k) => {
                      const n = findings.filter((x) => x.priority === k).length;
                      return (
                        <p key={k} className="row">
                          {k}
                          <progress value={n} max={findings.length || 1} />
                          {n}
                        </p>
                      );
                    })}
                  </section>
                  {data.inventory.changes && (
                    <details>
                      <summary>
                        Snapshot changes ·{" "}
                        {data.inventory.baseline
                          ? "compared with #" + data.inventory.baseline
                          : "initial import"}
                      </summary>
                      <Dump value={data.inventory.changes} />
                    </details>
                  )}
                  {warnings.length > 0 && (
                    <details>
                      <summary>Inventory warnings</summary>
                      <Dump value={warnings} />
                    </details>
                  )}
                  {activity}
                </>
              )}
              {page === "Explorer" && (
                <>
                  {cfg.stack === "postgres" && (
                    <section>
                      <h2>Symbol index</h2>
                      <form
                        onSubmit={submit(async ({ query }) =>
                          setMatches({
                            id: data.id,
                            rows: await api(
                              path +
                                "/symbols?" +
                                new URLSearchParams({ query }),
                              {},
                            ),
                          }),
                        )}
                      >
                        <input
                          required
                          name="query"
                          maxLength={180}
                          placeholder="Symbol or module"
                        />
                        <button disabled={busy}>Search index</button>
                      </form>
                      {matches?.id === data.id && (
                        <Table
                          cols={["Symbol", "Type", "Path", "Line"]}
                          rows={matches.rows.map((x) => [
                            x.symbol,
                            x.type,
                            x.path,
                            x.line,
                          ])}
                        />
                      )}
                    </section>
                  )}
                  <Filter rows={Object.entries(files)}>
                    {(rows) =>
                      rows.map(([p, x]) => (
                        <details key={p}>
                          <summary>
                            {p} · {x.language} · {x.lines} lines
                          </summary>
                          <Table
                            cols={["Symbol", "Start", "End"]}
                            rows={x.symbols}
                          />
                          {x.chunks?.length > 0 && (
                            <details>
                              <summary>
                                {x.chunks.length} structural chunks
                              </summary>
                              <Dump value={x.chunks} />
                            </details>
                          )}
                          <Dump
                            value={{
                              hash: x.hash,
                              imports: x.imports,
                              reports: findings
                                .filter((f) => f.path === p)
                                .map((f) => [f.title, f.line]),
                            }}
                          />
                        </details>
                      ))
                    }
                  </Filter>
                </>
              )}
              {page === "Dependencies" && (
                <>
                  <PackageReview
                    review={model.review}
                    Filter={Filter}
                    save={save}
                  />
                  <Filter rows={packages}>
                    {(rows) => (
                      <section>
                        <Table
                          cols={[
                            "Manifest",
                            "Ecosystem",
                            "Package",
                            "Version",
                            "Origin",
                          ]}
                          rows={rows.map(([p, e, n, v, l]) => [
                            p,
                            e,
                            n,
                            v,
                            p.split("/").pop() === "go.sum"
                              ? "Checksum"
                              : l
                                ? "Locked"
                                : "Declared",
                          ])}
                        />
                      </section>
                    )}
                  </Filter>
                </>
              )}
              {page === "Graph" && <Graph {...{ files, packages, findings }} />}

              {["Knowledge", "Findings"].includes(page) && (
                <>
                  {admin && (
                    <section>
                      <h2>
                        Import{" "}
                        {page === "Findings" ? "SARIF 2.1.0" : "reference JSON"}
                      </h2>
                      <form
                        onSubmit={submit(async ({ file }) => {
                          if (file.size > 8000000)
                            throw Error("File too large");
                          const id = path;
                          const payload = JSON.parse(await file.text());
                          const { added } = await api(id + "/records", payload);
                          message(added + " new records");
                        })}
                      >
                        <input required name="file" type="file" />
                        <button disabled={busy}>Import</button>
                      </form>
                    </section>
                  )}
                  {page === "Findings" ? (
                    <Findings
                      {...{
                        findings,
                        ready,
                        Filter,
                        data,
                        api,
                        path,
                        submit,
                        busy,
                        save,
                      }}
                      canReview={cfg.role !== "viewer"}
                    />
                  ) : (
                    <Filter rows={knowledge}>
                      {(rows) =>
                        rows.map((x) => (
                          <details key={x.key}>
                            <summary>{x.title}</summary>
                            <p>{x.source}</p>
                            {x.text}
                            <p>{x.fix}</p>
                            <code>{x.key}</code>
                          </details>
                        ))
                      }
                    </Filter>
                  )}
                </>
              )}
              {page === "Assistant" && (
                <>
                  <section>
                    <h2>
                      {cfg.chat
                        ? "Local summaries · unverified"
                        : "Evidence retrieval"}
                    </h2>
                    <form onSubmit={submit((f) => api(path + "/search", f))}>
                      <input
                        name="query"
                        required
                        maxLength={400}
                        placeholder="Search imported evidence"
                      />
                      <select name="kind" aria-label="Evidence type">
                        <option>all</option>
                        <option>finding</option>
                        <option>knowledge</option>
                      </select>
                      <select
                        name="mode"
                        aria-label="Retrieval mode"
                        defaultValue={
                          cfg.stack === "postgres" ? "adaptive" : "sparse"
                        }
                      >
                        {cfg.modes.map((m) => (
                          <option key={m}>{m}</option>
                        ))}
                      </select>
                      <button className="primary" disabled={busy}>
                        Search
                      </button>
                    </form>
                  </section>
                  <div className="row">
                    <button
                      onClick={() =>
                        save(new Blob([JSON.stringify(history)]), "traces.json")
                      }
                    >
                      Export traces
                    </button>
                    {admin && cfg.stack === "postgres" && (
                      <button
                        disabled={busy}
                        onClick={() => run(() => api(path + "/index", {}))}
                      >
                        Reindex snapshot
                      </button>
                    )}
                  </div>
                  {history.map((t) => (
                    <section key={t.id}>
                      <h2>{t.query}</h2>
                      <p>
                        {t.mode} · {t.ms} ms · {t.hits.length} records
                      </p>
                      {t.inconclusive
                        ? "Inconclusive · " + t.inconclusive
                        : t.answer?.summary ||
                          (!t.hits.length
                            ? "Inconclusive"
                            : "Retrieved evidence")}
                      {t.answer && (
                        <p>References {t.answer.citations.join(", ")}</p>
                      )}
                      <ol>
                        {t.context.map((c, i) => (
                          <li key={i}>{c}</li>
                        ))}
                      </ol>
                      <details>
                        <summary>Retrieval trace</summary>
                        <Dump value={t} />
                      </details>
                    </section>
                  ))}
                </>
              )}
              {page === "Reports" && (
                <section>
                  <h2>Snapshot exports</h2>
                  <div className="row">
                    <label>
                      Review scope
                      <select
                        value={scope}
                        onChange={(e) => setScope(e.target.value)}
                      >
                        <option value="all">All decisions</option>
                        <option value="active">Active only</option>
                        <option value="supported">
                          Evidence-supported only
                        </option>
                      </select>
                    </label>
                    <label>
                      Priority
                      <select
                        value={reportPriority}
                        onChange={(e) => setReportPriority(e.target.value)}
                      >
                        <option value="all">All priorities</option>
                        {bands.map((b) => (
                          <option key={b}>{b}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <p>
                    Filters apply to findings. CycloneDX includes parsed locked
                    components only.
                  </p>
                  <div className="row">
                    {["json", "md", "html", "pdf", "sarif", "cdx"].map((f) => (
                      <button
                        key={f}
                        disabled={busy}
                        onClick={() =>
                          run(async () =>
                            save(
                              await api(
                                path +
                                  "/report/" +
                                  f +
                                  "?" +
                                  new URLSearchParams({
                                    scope,
                                    priority: reportPriority,
                                  }),
                                undefined,
                                "GET",
                                true,
                              ),
                              "assessment." + (f === "cdx" ? "cdx.json" : f),
                            ),
                          )
                        }
                      >
                        {f === "cdx" ? "CycloneDX" : f.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </section>
              )}
            </>
          )}
        </article>
      </main>
    </>
  );
}
