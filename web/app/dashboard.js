import { useState } from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import { bands } from "./findings";

function Distribution({ title, rows, pick, color = "#61e4c1" }) {
  const [offset, set] = useState(0);
  const start = offset >= rows.length ? 0 : offset;
  const shown = rows.slice(start, start + 8);
  return (
    <section>
      <h2>{title}</h2>
      {shown.length ? (
        <>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart
              data={shown}
              layout="vertical"
              margin={{ right: 30, left: 8 }}
            >
              <XAxis type="number" allowDecimals={false} stroke="#a4b4c7" />
              <YAxis
                type="category"
                dataKey="name"
                width={105}
                tickFormatter={(n) =>
                  n.length > 14 ? n.slice(0, 13) + "…" : n
                }
                interval={0}
                stroke="#a4b4c7"
                fontSize={12}
              />
              <Tooltip
                cursor={{ fill: "#203145" }}
                contentStyle={{ background: "#101a27" }}
              />
              <Bar
                dataKey="count"
                name="Findings"
                fill={color}
                radius={[0, 4, 4, 0]}
                maxBarSize={22}
                isAnimationActive={false}
                onClick={(_, i) => pick(shown[i])}
                cursor="pointer"
              />
            </BarChart>
          </ResponsiveContainer>
          <div className="row">
            {shown.map((r) => (
              <button key={r.name} onClick={() => pick(r)}>
                {r.name} · {r.count}
              </button>
            ))}
          </div>
          {rows.length > 8 && (
            <div className="row">
              <button disabled={!start} onClick={() => set(start - 8)}>
                Previous
              </button>
              {start + 1}–{start + shown.length} of {rows.length}
              <button
                disabled={start + 8 >= rows.length}
                onClick={() => set(start + 8)}
              >
                Next
              </button>
            </div>
          )}
        </>
      ) : (
        <p>No matching findings.</p>
      )}
    </section>
  );
}

export default function Dashboard({
  api,
  model,
  findings,
  select,
  open,
  health,
}) {
  const [services, update] = useState(null),
    [checking, setChecking] = useState(false),
    [error, setError] = useState("");
  async function checkServices() {
    setChecking(true);
    setError("");
    update(null);
    try {
      update(await api("/services"));
    } catch (e) {
      setError(e.message);
    } finally {
      setChecking(false);
    }
  }
  const { ready, list, jobs, cfg, review, data } = model;
  const [active, filter] = useState(false),
    [choice, choose] = useState(null);
  const latest = [
    ...new Map([...ready].reverse().map((r) => [r.name, r])).values(),
  ];
  const rows = active ? findings.filter((f) => f.active) : findings;
  const locked =
    review?.items.filter((x) => x.status === "Locked version match") || [];
  const categories = (f) => {
    const ids = (f.identifiers || []).filter((x) => x.startsWith("CWE-"));
    return ids.length ? ids : ["Unclassified"];
  };
  const counts = new Map();
  for (const f of rows)
    for (const name of categories(f))
      counts.set(name, (counts.get(name) || 0) + 1);
  const dist = (key, names) =>
    names.map((name) => ({
      name,
      count: rows.filter((f) => f[key] === name).length,
    }));
  const selected = choice
    ? rows.filter((f) =>
        choice.key === "category"
          ? categories(f).includes(choice.name)
          : f[choice.key] === choice.name,
      )
    : [];
  const errors = jobs.filter((j) =>
    ["FAILED", "INTERRUPTED"].includes(j.state),
  );
  return (
    <>
      <div className="grid">
        {Object.entries({
          Repositories: new Set(list.map((r) => r.name)).size,
          "Findings · latest completed per repo": latest.reduce(
            (n, r) => n + Number(r.finding_count),
            0,
          ),
          "Snapshot findings": findings.length,
          Active: findings.filter((f) => f.active).length,
          "Locked advisory matches": review
            ? locked.length + (review.truncated ? "+" : "")
            : "—",
          "Indexed files": Object.keys(data.inventory.files).length,
          "Structure chunks": data.inventory.chunks ?? 0,
          "Knowledge records": data.records.filter(
            (r) => r.kind === "knowledge",
          ).length,
        }).map(([name, value]) => (
          <section key={name}>
            {name}
            <output>{value}</output>
          </section>
        ))}
      </div>
      <section>
        <h2>
          {data.name} · {data.revision}
        </h2>
        <div className="row">
          <label>
            <input
              type="checkbox"
              checked={active}
              onChange={(e) => {
                filter(e.target.checked);
                choose(null);
              }}
            />{" "}
            Active only in snapshot charts
          </label>
          <button onClick={() => open("Dependencies")}>
            Review dependency matches
          </button>
        </div>
        <p>
          Locked matches count advisory rows, including possible duplicates
          across sources. Applicability requires review. A finding can cite
          several CWEs.
        </p>
      </section>
      <div className="charts">
        <Distribution
          title="Internal priority"
          rows={dist("priority", bands)}
          pick={(r) => choose({ key: "priority", ...r })}
        />
        <Distribution
          title="Scanner severity"
          rows={dist("level", ["error", "warning", "note", "none"])}
          color="#f3b76a"
          pick={(r) => choose({ key: "level", ...r })}
        />
        <Distribution
          key={String(active)}
          title="Weakness categories"
          rows={Array.from(counts, ([name, count]) => ({ name, count })).sort(
            (a, b) => b.count - a.count,
          )}
          pick={(r) => choose({ key: "category", ...r })}
        />
        <Distribution
          title="Switch repository · latest completed"
          color="#85afff"
          rows={latest
            .map((r) => ({
              name: r.name,
              id: r.id,
              count: Number(r.finding_count),
            }))
            .sort((a, b) => b.count - a.count)}
          pick={(r) => {
            choose(null);
            select(r.id);
          }}
        />
      </div>
      {choice && (
        <section aria-live="polite">
          <h2>
            {choice.name} · {selected.length} results
          </h2>
          {selected.slice(0, 30).map((f) => (
            <p key={f.key}>
              {f.priority} · {f.title} · {f.path}:{f.line} · {f.status}
            </p>
          ))}
          {selected.length > 30 && <p>Showing first 30.</p>}
          <div className="row">
            <button onClick={() => open("Findings")}>Open all findings</button>
            <button onClick={() => choose(null)}>Clear selection</button>
          </div>
        </section>
      )}
      <section>
        <h2>Engine status</h2>
        <p>
          {cfg.stack} database · {health?.database || "unavailable"} ·{" "}
          {errors.length} failed or interrupted among {jobs.length} recent jobs
        </p>
        <p>Configured modes · {cfg.modes.join(", ")}</p>
        <p>{data.index_status}</p>
        <button onClick={checkServices} disabled={checking}>
          {checking ? "Checking services…" : "Check service connectivity"}
        </button>
        {error && <p role="alert">{error}</p>}
        {services && (
          <div aria-live="polite">
            <p>Checked {new Date(services.as_of * 1000).toLocaleString()}</p>
            {Object.entries(services.services).map(([name, state]) => (
              <p key={name}>
                <b>{name}</b> · {state}
              </p>
            ))}
          </div>
        )}
        <h2>Knowledge synchronization</h2>
        {review?.feeds.map((f) => (
          <p key={f.source}>
            <b>{f.source}</b> · {f.watermark || "No watermark"} ·{" "}
            {f.last_error ||
              (f.last_success
                ? "Last success " +
                  new Date(f.last_success * 1000).toLocaleString()
                : "No successful sync")}
          </p>
        ))}
        {!review?.feeds.length && <p>No feed status available.</p>}
        <button onClick={() => open("Advisories")}>View catalog</button>
      </section>
    </>
  );
}
