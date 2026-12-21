import { useEffect, useRef, useState } from "react";
import { openEvidence } from "./proposal";

function Citation({ hit, text, index, id, showGraph }) {
  const [snippet, set] = useState(null);
  return (
    <details id={id + "-" + index}>
      <summary>
        [{index}] {hit.title} · {hit.source} {hit.path && " · " + hit.path}
        {hit.line && ":" + hit.line}
      </summary>
      {hit.symbols?.length > 0 && (
        <p>Enclosing declarations · {hit.symbols.join(" / ")}</p>
      )}
      {hit.references?.length > 0 && (
        <p>Recorded references · {hit.references.join(", ")}</p>
      )}
      <pre>{text}</pre>
      {hit.line && hit.key && showGraph && (
        <button onClick={() => showGraph(hit.key)}>
          View finding in graph
        </button>
      )}
      {hit.line && hit.sha256 && (
        <>
          <label>
            View reported lines from a matching local file
            <input
              type="file"
              onChange={async (e) => {
                const file = e.target.files[0];
                set(null);
                try {
                  set((await openEvidence(file, hit.sha256, hit)).text);
                } catch (err) {
                  set(err.message);
                }
              }}
            />
          </label>
          {snippet !== null && <pre>{snippet}</pre>}
        </>
      )}
    </details>
  );
}
function Turn({ turn: t, showGraph }) {
  const id = t.id || "live";
  return (
    <section className="turn">
      <h2>{t.query}</h2>
      <p>
        {t.mode} · {t.model || "Evidence only"}{" "}
        {t.created && " · " + new Date(t.created).toLocaleString()}
      </p>
      {t.inconclusive && <p role="status">Inconclusive · {t.inconclusive}</p>}
      {t.claims.map((claim, i) => (
        <p key={i}>
          {claim.summary}{" "}
          {claim.citations.map((n, j) => (
            <button
              key={j}
              onClick={() => {
                const el = document.getElementById(id + "-" + n);
                if (el) {
                  el.open = true;
                  el.scrollIntoView({ block: "nearest" });
                  el.querySelector("summary").focus();
                }
              }}
            >
              [{n}]
            </button>
          ))}
        </p>
      ))}
      {t.hits.length > 0 && <h3>Evidence · {t.hits.length} records</h3>}
      {t.hits.map((h, i) => (
        <Citation
          key={i}
          hit={h}
          index={i + 1}
          text={t.context[i]}
          id={id}
          showGraph={showGraph}
        />
      ))}
      {t.id && (
        <details>
          <summary>Retrieval trace · {t.ms} ms</summary>
          <p>
            {t.characters} evidence characters · {t.prior_questions.length}{" "}
            prior questions · {t.budget} character budget
          </p>
          <progress
            max={t.budget}
            value={
              t.characters +
              t.prior_questions.reduce((sum, q) => sum + q.length, 0)
            }
            aria-label="Context used"
          />
          {t.signals?.map((s, i) => (
            <div className="row" key={i}>
              {s.channel}
              <progress
                aria-label={s.channel}
                value={s.hits.length}
                max={Math.max(1, ...t.signals.map((v) => v.hits.length))}
              />
              {s.hits.length} hits
            </div>
          ))}
          {t.hits.map(
            (hit, i) =>
              hit.score != null && (
                <p key={i}>
                  [{i + 1}] score {hit.score.toFixed(5)}{" "}
                  {hit.rerank != null && " · rerank " + hit.rerank.toFixed(4)}
                </p>
              ),
          )}
          <pre>{JSON.stringify(t, null, 2)}</pre>
        </details>
      )}
    </section>
  );
}
const topics = {
  search: "Search evidence",
  priority: "High priority · first 6 active",
  dependencies: "Locked matches · first 6",
  changes: "Inventory changes",
};
export default function Assistant({
  initial,
  showGraph,
  cfg,
  path,
  api,
  findings,
  history,
  save,
  run,
  admin,
  busy,
}) {
  const root = path + "/conversations";
  const [list, setList] = useState([]),
    [thread, setThread] = useState(null),
    [finding, pin] = useState(initial || ""),
    [topic, scope] = useState("search"),
    [query, ask] = useState(""),
    [live, preview] = useState(null),
    [status, notify] = useState(""),
    [error, warn] = useState(""),
    [pending, wait] = useState(true);
  const abort = useRef(null);
  useEffect(() => {
    let active = true;
    api(root)
      .then((rows) => {
        if (active) setList(rows);
      })
      .catch((e) => {
        if (active) warn(e.message);
      })
      .finally(() => {
        if (active) wait(false);
      });
    return () => {
      active = false;
      abort.current?.abort();
    };
  }, [root]);
  async function perform(action) {
    wait(true);
    warn("");
    notify("");
    try {
      await action();
    } catch (e) {
      warn(
        e.name === "AbortError"
          ? "Stream stopped. Reload the conversation to check for a completed turn."
          : e.message,
      );
    } finally {
      wait(false);
      preview(null);
      notify("");
    }
  }
  function select(t) {
    setThread(t);
    pin(t?.finding || "");
    scope("search");
    ask("");
  }
  function replace(t) {
    setThread(t);
    setList((old) => [
      { ...t, turns: undefined },
      ...old.filter((x) => x.id !== t.id),
    ]);
  }
  async function send(e) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const fields = Object.fromEntries(form);
    const q = query.trim();
    if (!q || pending) return;
    await perform(async () => {
      let current = thread;
      if (!current) {
        current = {
          ...(await api(root, {
            title: q.slice(0, 90),
            finding: finding || null,
          })),
          turns: [],
        };
        replace(current);
      }
      const controller = new AbortController();
      abort.current = controller;
      const body = {
        query: q,
        topic,
        version: current.version,
        mode: fields.mode,
        disabled: form.getAll("disabledStage"),
        use_history: !fields.skipHistory,
        experiment_id: fields.experiment_id || null,
        case_id: fields.case_id || null,
        kind: fields.kind || "all",
        model: fields.model,
        context_chars: Number(fields.context_chars),
      };
      const response = await api(
        root + "/" + current.id + "/turns",
        body,
        "POST",
        false,
        controller.signal,
      );
      const reader = response.body
        .pipeThrough(new TextDecoderStream())
        .getReader();
      let buffer = "",
        done = false;
      let t = {
        query: q,
        mode: finding ? "finding" : topic === "search" ? fields.mode : topic,
        model: fields.model,
        hits: [],
        claims: [],
        context: [],
      };
      preview(t);
      try {
        while (true) {
          const packet = await reader.read();
          if (packet.done) break;
          buffer += packet.value;
          const parts = buffer.split("\n");
          buffer = parts.pop();
          for (const line of parts) {
            if (!line.trim()) continue;
            const msg = JSON.parse(line);
            if (msg.event === "error") throw Error(msg.text);
            if (msg.event === "status") notify(msg.text);
            if (msg.event === "evidence")
              t = {
                ...t,
                hits: [...t.hits, msg.hit],
                context: [...t.context, msg.text],
              };
            if (msg.event === "claim")
              t = { ...t, claims: [...t.claims, msg.claim] };
            if (msg.event === "done") {
              replace({
                ...current,
                version: msg.version,
                turns: [...current.turns, msg.turn].slice(-50),
              });
              ask("");
              done = true;
              preview(null);
            } else preview(t);
          }
        }
        if (!done) throw Error("Stream ended early. Reload before retrying.");
      } finally {
        reader.releaseLock();
        abort.current = null;
      }
    });
  }
  return (
    <>
      <section>
        <h2>Snapshot conversations</h2>
        <p>
          History belongs to {cfg.username} in {cfg.workspace}. Model statements
          are unverified. Check the cited records. Local file previews stay in
          this browser.
        </p>
        <fieldset className="row" disabled={pending || busy}>
          <select
            aria-label="Conversation"
            value={thread?.id || ""}
            onChange={(e) => {
              const id = e.target.value;
              perform(async () =>
                select(id ? await api(root + "/" + id) : null),
              );
            }}
          >
            <option value="">New conversation</option>
            {list.map((x) => (
              <option key={x.id} value={x.id}>
                {x.title} · {x.version}
              </option>
            ))}
          </select>
          {thread && (
            <>
              <button onClick={() => select(null)}>New</button>
              <button
                onClick={() =>
                  perform(async () =>
                    replace(await api(root + "/" + thread.id)),
                  )
                }
              >
                Reload
              </button>
              <button
                onClick={() => {
                  const title = prompt(
                    "Conversation name",
                    thread.title,
                  )?.trim();
                  if (title)
                    perform(async () =>
                      replace({
                        ...thread,
                        ...(await api(
                          root + "/" + thread.id,
                          { title },
                          "PATCH",
                        )),
                      }),
                    );
                }}
              >
                Rename
              </button>
              <button
                onClick={() =>
                  save(
                    new Blob([JSON.stringify(thread, null, 2)]),
                    "conversation.json",
                  )
                }
              >
                Export latest 50
              </button>
              <button
                onClick={() => {
                  if (
                    confirm(
                      "Delete this conversation and all its turns permanently?",
                    )
                  )
                    perform(async () => {
                      await api(root + "/" + thread.id, undefined, "DELETE");
                      setList(list.filter((x) => x.id !== thread.id));
                      select(null);
                    });
                }}
              >
                Delete
              </button>
            </>
          )}
        </fieldset>
        {thread?.version > 50 && <p>Showing the latest 50 turns.</p>}
      </section>
      <section>
        <form onSubmit={send} className="composer">
          <fieldset className="row" disabled={pending || busy}>
            <label>
              Finding scope
              <select
                disabled={!!thread}
                value={finding}
                onChange={(e) => {
                  pin(e.target.value);
                  scope("search");
                }}
              >
                <option value="">Entire snapshot</option>
                {findings.map((f) => (
                  <option key={f.key} value={f.key}>
                    {f.title} · {f.path}:{f.line} · {f.status}
                  </option>
                ))}
              </select>
            </label>
            {!finding && (
              <label>
                Source
                <select value={topic} onChange={(e) => scope(e.target.value)}>
                  {Object.entries(topics).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label hidden={!!finding || topic !== "search"}>
              Mode
              <select name="mode" defaultValue={cfg.policy.mode}>
                {cfg.modes.map((m) => (
                  <option key={m}>{m}</option>
                ))}
              </select>
            </label>
            {!finding && topic === "search" && (
              <label>
                Records
                <select name="kind">
                  <option>all</option>
                  <option>finding</option>
                  <option>knowledge</option>
                </select>
              </label>
            )}
            <label>
              Model
              <select name="model" defaultValue={cfg.chat}>
                <option value="">Evidence only</option>
                {cfg.models.map((m) => (
                  <option key={m}>{m}</option>
                ))}
              </select>
            </label>
            <label>
              Context characters
              <input
                type="number"
                required
                name="context_chars"
                min={512}
                max={cfg.policy.context_chars}
                defaultValue={cfg.policy.context_chars}
              />
            </label>
            {!finding && topic === "search" && (
              <details>
                <summary>Research controls</summary>
                <label>
                  <input type="checkbox" name="skipHistory" />
                  Ignore prior questions for this turn
                </label>
                <p>
                  Optional IDs are included in metadata exports. Use opaque
                  labels without private information.
                </p>
                <label>
                  Experiment ID
                  <input
                    name="experiment_id"
                    maxLength={48}
                    pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,47}"
                  />
                </label>
                <label>
                  Case ID
                  <input
                    name="case_id"
                    maxLength={48}
                    pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,47}"
                  />
                </label>
                <p>
                  Skip selected stages for this search. Keep at least one search
                  channel enabled. Choose Evidence only to skip generation.
                </p>
                {Object.entries({
                  sparse: "Sparse search",
                  dense: "Dense search",
                  graph: "Graph expansion",
                  ...(cfg.stack === "postgres"
                    ? {
                        rerank: "Reranking",
                        decompose: "Question splitting",
                        correct: "Corrective lookup",
                        boost: "Source and review weighting",
                      }
                    : {}),
                }).map(([key, label]) => (
                  <label key={key}>
                    <input type="checkbox" name="disabledStage" value={key} />
                    Skip {label}
                  </label>
                ))}
              </details>
            )}
            <textarea
              aria-label="Question"
              required
              maxLength={400}
              rows={3}
              placeholder={
                finding
                  ? "What supports this priority?"
                  : "Ask about the selected records…"
              }
              value={query}
              onChange={(e) => ask(e.target.value)}
            />
            <button className="primary" disabled={!query.trim()}>
              Send
            </button>
          </fieldset>
        </form>
        <div className="row" role="status">
          {status}
          {pending && abort.current && (
            <button onClick={() => abort.current.abort()}>Stop</button>
          )}
        </div>
        {error && <p role="alert">{error}</p>}
      </section>
      {live && <Turn turn={live} />}
      {[...(thread?.turns || [])].reverse().map((t) => (
        <Turn key={t.id} turn={t} showGraph={pending ? null : showGraph} />
      ))}
      <details>
        <summary>Snapshot retrieval history and index</summary>
        <TraceDownloads key={path} {...{ api, path, save, perform, pending }} />
        <div className="row">
          <button
            onClick={() =>
              perform(async () =>
                save(
                  new Blob([JSON.stringify(await api(path + "/history"))]),
                  "traces.json",
                ),
              )
            }
          >
            Export latest 50 full traces (includes private text)
          </button>
          {admin && cfg.stack === "postgres" && (
            <button
              disabled={busy || pending}
              onClick={() => run(() => api(path + "/index", {}))}
            >
              Reindex snapshot
            </button>
          )}
        </div>
        {history
          .filter((t) => !t.claims)
          .map((t) => (
            <details key={t.id}>
              <summary>{t.query}</summary>
              <pre>{JSON.stringify(t, null, 2)}</pre>
            </details>
          ))}
      </details>
    </>
  );
}

function TraceDownloads({ api, path, save, perform, pending }) {
  const [cursor, setCursor] = useState("");
  const [notice, setNotice] = useState("");
  async function download(fmt) {
    const controller = new AbortController();
    const response = await api(
      path + "/history/export?fmt=" + fmt + (cursor ? "&before=" + cursor : ""),
      undefined,
      "GET",
      false,
      controller.signal,
    );
    const next = response.headers.get("X-Next-Before");
    const count = response.headers.get("X-Trace-Count");
    save(
      await response.blob(),
      "retrieval-" + (cursor || "latest") + "." + fmt,
    );
    setNotice(
      count +
        " traces downloaded. " +
        (next
          ? "The next download continues with older traces."
          : "End of history."),
    );
    setCursor(next);
  }
  return (
    <section>
      <h3>Research exports</h3>
      <p>
        Your traces for this snapshot, newest first, up to 50 per file. Excludes
        questions, answers, source paths and evidence text. Identifiers and
        model metadata remain sensitive.
      </p>
      <div className="row">
        {["json", "csv"].map((fmt) => (
          <button
            key={fmt}
            disabled={pending || cursor === null}
            onClick={() => perform(() => download(fmt))}
          >
            Download {cursor ? "older" : "latest"} {fmt.toUpperCase()}
          </button>
        ))}
        <button
          disabled={pending || cursor === ""}
          onClick={() => {
            setCursor("");
            setNotice("");
          }}
        >
          Start over
        </button>
      </div>
      <p role="status">{notice}</p>
    </section>
  );
}
