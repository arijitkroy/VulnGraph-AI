import cytoscape from "cytoscape";
import { useEffect, useMemo, useRef, useState } from "react";

const palette = {
  File: "#8eb6ff",
  Symbol: "#61e4c1",
  Finding: "#ff927c",
  Package: "#d3abff",
  Reference: "#f4c46c",
  Import: "#b2bed0",
  Call: "#7cdbff",
  Module: "#a6c0de",
};
function project(files, packages, findings, review) {
  const nodes = new Map(),
    ids = new Map(),
    edges = [],
    relations = new Set();
  let limited = false;
  function node(type, key, label, detail = "") {
    const serial = JSON.stringify([type, key]);
    if (ids.has(serial)) return ids.get(serial);
    if (nodes.size >= 50000) {
      limited = true;
      return null;
    }
    const id = "n" + nodes.size;
    ids.set(serial, id);
    nodes.set(id, {
      id,
      type,
      label,
      detail,
      color: palette[type],
      short: label.length > 26 ? label.slice(0, 23) + "…" : label,
    });
    return id;
  }
  function link(source, relation, target) {
    if (!source || !target) return;
    if (edges.length >= 80000) {
      limited = true;
      return;
    }
    edges.push({ id: "e" + edges.length, source, target, relation });
    relations.add(relation);
  }
  const file = (p) => node("File", p, p.split("/").pop(), p);
  const ref = (code) => node("Reference", code, code);
  const pkg = (p, e, n, v) =>
    node("Package", [p, e, n, v], n + " " + v, e + " · " + p);
  const module = (p, n) => node("Module", [p, n], n, p);
  for (const f of findings) {
    const id = node(
      "Finding",
      f.key,
      f.title,
      f.priority +
        " · " +
        f.status +
        " · " +
        f.path +
        ":" +
        f.line +
        " · " +
        f.source,
    );
    for (const loc of f.locations || [f])
      link(id, "reported in", file(loc.path));
    for (const code of f.identifiers || []) link(id, "cites", ref(code));
    const d = f.dependency;
    if (d)
      link(
        id,
        "names package",
        pkg(d.manifest, d.ecosystem, d.name, d.version),
      );
  }
  for (const a of review?.items || [])
    link(
      pkg(a.path, a.ecosystem, a.package, a.version),
      a.status,
      ref(a.identifier),
    );
  for (const [p, e, n, v] of packages) {
    const id = pkg(p, e, n, v);
    link(file(p), "lists", id);
    if (files[p]?.relationships) link(module(p, n), "name match", id);
  }
  for (const [path, f] of Object.entries(files)) {
    if (limited) break;
    const owner = file(path),
      groups = new Map();
    for (const c of f.chunks || []) {
      if (c.part !== 0 || !c.symbol || c.symbol === "<module>") continue;
      const id = node(
        "Symbol",
        [path, c.id],
        c.symbol,
        path + ":" + c.start_line,
      );
      groups.set(c.id, id);
      link(groups.get(c.parent) || owner, "defines", id);
    }
    if (!groups.size)
      for (const [n, line] of f.symbols || [])
        link(
          owner,
          "defines",
          node("Symbol", [path, n, line], n, path + ":" + line),
        );
    for (const [parent, name, line] of f.calls || [])
      link(
        groups.get(parent) || owner,
        "calls (syntax)",
        node(
          "Call",
          [path, parent, name, line],
          name + "()",
          path + ":" + line,
        ),
      );
    for (const n of f.imports || [])
      link(owner, "imports", node("Import", [path, n], n, path));
    for (const [a, r, b] of f.relationships || [])
      link(a === "<root>" ? owner : module(path, a), r, module(path, b));
  }
  return {
    nodes,
    edges,
    relations: [...relations].sort(),
    limited,
    findingId: (key) => ids.get(JSON.stringify(["Finding", key])),
  };
}

function neighborhood(graph, relation, query, type, focus, depth) {
  const edges = graph.edges.filter((e) => !relation || e.relation === relation);
  const adjacent = new Map();
  for (const e of edges)
    for (const id of [e.source, e.target]) {
      if (!adjacent.has(id)) adjacent.set(id, []);
      adjacent.get(id).push(e);
    }
  const needle = query.trim().toLowerCase();
  const hits = [...graph.nodes.values()].filter(
    (n) =>
      (!relation || adjacent.has(n.id)) &&
      (!type || type === n.type) &&
      (!needle || (n.label + " " + n.detail).toLowerCase().includes(needle)),
  );
  const root = graph.nodes.get(focus) || hits[0];
  const visible = new Set(root ? [root.id] : []);
  const selected = new Map();
  let frontier = [...visible],
    limited = false;
  outer: for (let i = 0; i < depth; i++) {
    const next = [];
    for (const id of frontier)
      for (const e of adjacent.get(id) || []) {
        const other = e.source === id ? e.target : e.source;
        if (
          selected.size >= 160 ||
          (!visible.has(other) && visible.size >= 80)
        ) {
          limited = true;
          break outer;
        }
        if (!visible.has(other)) {
          visible.add(other);
          next.push(other);
        }
        selected.set(e.id, e);
      }
    frontier = next;
  }
  return {
    root,
    hits,
    limited,
    edges: [...selected.values()],
    elements: [
      ...[...visible].map((id) => ({ data: graph.nodes.get(id) })),
      ...[...selected.values()].map((data) => ({ data })),
    ],
  };
}

export default function Graph({ files, packages, findings, review, initial }) {
  const graph = useMemo(
    () => project(files, packages, findings, review),
    [files, packages, findings, review],
  );
  const [focus, select] = useState(() => graph.findingId(initial) || ""),
    [depth, expand] = useState(1),
    [query, search] = useState(""),
    [relation, filter] = useState(""),
    [type, kind] = useState(""),
    [layout, arrange] = useState("breadthfirst");
  const view = useMemo(
    () => neighborhood(graph, relation, query, type, focus, depth),
    [graph, relation, query, type, focus, depth],
  );
  const box = useRef(null),
    instance = useRef(null);
  useEffect(() => {
    if (!view.root) return;
    const cy = cytoscape({
      container: box.current,
      elements: view.elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            label: "data(short)",
            color: "#edf4ff",
            "font-size": 11,
            "text-margin-y": -6,
            "text-background-color": "#101a27",
            "text-background-opacity": 0.85,
          },
        },
        {
          selector: "#" + view.root.id,
          style: {
            "border-width": 4,
            "border-color": "#ffffff",
            width: 42,
            height: 42,
          },
        },
        {
          selector: "edge",
          style: {
            "curve-style": "bezier",
            "line-color": "#506984",
            "target-arrow-shape": "triangle",
            "target-arrow-color": "#92a8c0",
            label: "data(relation)",
            color: "#bbccde",
            "font-size": 10,
            "text-background-color": "#101a27",
            "text-background-opacity": 1,
            "text-rotation": "autorotate",
          },
        },
      ],
      layout: {
        name: layout,
        roots: [view.root.id],
        directed: false,
        padding: 48,
        spacingFactor: 1.5,
      },
      minZoom: 0.03,
      maxZoom: 4,
    });
    instance.current = cy;
    cy.on("tap", "node", (e) => select(e.target.id()));
    const observer = new ResizeObserver(() => {
      cy.resize();
      cy.fit(undefined, 48);
    });
    observer.observe(box.current);
    return () => {
      observer.disconnect();
      cy.destroy();
      instance.current = null;
    };
  }, [view, layout]);
  return (
    <>
      <section>
        <div className="row">
          <input
            type="search"
            placeholder="Search names or paths"
            aria-label="Search graph"
            value={query}
            onChange={(e) => {
              search(e.target.value);
              select("");
            }}
          />
          <select
            aria-label="Node type"
            value={type}
            onChange={(e) => {
              kind(e.target.value);
              select("");
            }}
          >
            <option value="">All node types</option>
            {Object.keys(palette).map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
          <select
            aria-label="Relationship"
            value={relation}
            onChange={(e) => {
              filter(e.target.value);
              select("");
            }}
          >
            <option value="">All relationships</option>
            {graph.relations.map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
          <select
            aria-label="Search results"
            value={
              view.hits.slice(0, 100).some((n) => n.id === view.root?.id)
                ? view.root.id
                : ""
            }
            onChange={(e) => select(e.target.value)}
          >
            <option value="">{view.hits.length} results · first 100</option>
            {view.hits.slice(0, 100).map((n) => (
              <option key={n.id} value={n.id}>
                {n.type} · {n.label} · {n.detail}
              </option>
            ))}
          </select>
        </div>
        <p>
          {graph.nodes.size} nodes · {graph.edges.length} relationships ·{" "}
          {view.hits.length} search matches. Search selects a starting node.
          Click a neighbor to recenter.
        </p>
        {(graph.limited ||
          review?.truncated ||
          Object.values(files).some((f) => f.calls_truncated)) && (
          <p role="status">
            Graph coverage is incomplete because an inventory, advisory or
            display limit was reached.
          </p>
        )}
        {view.root ? (
          <>
            <h2>
              {view.root.type} · {view.root.label}
            </h2>
            <p>{view.root.detail}</p>
            <div className="row">
              <button disabled={depth === 1} onClick={() => expand(depth - 1)}>
                Collapse
              </button>
              {depth} hops
              <button disabled={depth === 4} onClick={() => expand(depth + 1)}>
                Expand
              </button>
              <select
                aria-label="Layout"
                value={layout}
                onChange={(e) => arrange(e.target.value)}
              >
                <option value="breadthfirst">Hierarchy</option>
                <option value="circle">Circle</option>
                <option value="grid">Grid</option>
              </select>
              <button onClick={() => instance.current?.fit(undefined, 48)}>
                Fit view
              </button>
            </div>
            <div
              ref={box}
              className="network"
              role="img"
              aria-label="Relationship graph. Text connections follow."
            />
            {view.limited && (
              <p>
                View capped at 80 nodes or 160 edges. Narrow the relationship
                filter.
              </p>
            )}
            <h3>Visible connections</h3>
            {!view.edges.length && <p>No linked records.</p>}
            {view.edges.map((e) => (
              <div className="row" key={e.id}>
                {[e.source, e.target].map((id, i) => (
                  <span key={i}>
                    {i === 1 && " → " + e.relation + " → "}
                    <button onClick={() => select(id)}>
                      {graph.nodes.get(id).label}
                    </button>
                  </span>
                ))}
              </div>
            ))}
          </>
        ) : (
          <p>No matching nodes.</p>
        )}
      </section>
      <p>
        Reported locations and advisory links describe recorded evidence.
        Function calls show syntax only. Package names can match several
        versions. These edges do not establish reachability or exposure.
      </p>
    </>
  );
}
