const $ = (s) => document.querySelector(s);
const view = $("article"),
  notice = $("[role=alert]"),
  scope = $("#scope");
const pages = [
  "Overview",
  "Repositories",
  "Explorer",
  "Findings",
  "Dependencies",
  "Graph",
  "Assistant",
  "Knowledge",
  "Reports",
  "Settings",
];
let token = "",
  sid = 0,
  page = pages[0],
  timer,
  generation = 0;
const esc = (v) =>
  String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
const options = (a) => a.map((x) => `<option>${esc(x)}</option>`).join("");
const panel = (title, body) =>
  `<section><h2>${esc(title)}</h2>${body}</section>`;
const details = (title, body) =>
  `<details><summary>${esc(title)}</summary>${body}</details>`;
const dump = (x) => `<pre>${esc(JSON.stringify(x, null, 2))}</pre>`;
const table = (cols, rows) =>
  rows.length
    ? `<table><thead><tr>${cols.map((x) => "<th>" + esc(x) + "</th>").join("")}</tr></thead><tbody>${rows.map((r) => "<tr>" + r.map((x) => "<td>" + esc(x) + "</td>").join("") + "</tr>").join("")}</tbody></table>`
    : "<p>No entries in this selection.</p>";
const path = () => "/snapshots/" + sid;
function message(s) {
  notice.hidden = !s;
  notice.textContent = s;
}
window.onunhandledrejection = (e) => message(e.reason.message);
async function api(
  url,
  body,
  method = body === undefined ? "GET" : "POST",
  download = false,
) {
  const headers = { "X-Console": "1", Authorization: "Bearer " + token };
  const original = token;
  if (body !== undefined && !(body instanceof File)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const res = await fetch("/api/v1" + url, { method, headers, body });
  if (original !== token) throw Error("Session changed");
  if (!res.ok) {
    if (res.status === 401 && token) login();
    const data = await res.json().catch(() => ({}));
    throw Error(
      typeof data.detail === "string"
        ? data.detail
        : "Request failed · " + res.status,
    );
  }
  const result = await (download ? res.blob() : res.json());
  if (original !== token) throw Error("Session changed");
  return result;
}
function login() {
  generation++;
  clearTimeout(timer);
  token = "";
  sid = 0;
  page = pages[0];
  $("nav").innerHTML = scope.innerHTML = "";
  scope.hidden = $("#exit").hidden = true;
  view.innerHTML =
    '<section class="login"><small>WORKSPACE ACCESS</small><h1>Review console</h1><form><label>Workspace ID</label><input name="workspace" required value="local" maxlength="48"><label>Username</label><input name="username" required maxlength="48" autocomplete="username"><label>Password</label><input type="password" name="password" required autocomplete="current-password"><label>Authenticator or recovery code if enabled</label><input name="code" type="password" autocomplete="one-time-code" maxlength="64"><button class="primary">Sign in</button></form></section>';
  $("form").onsubmit = async (e) => {
    e.preventDefault();
    const result = await api(
      "/login",
      Object.fromEntries(new FormData(e.target)),
    );
    token = result.token;
    if (result.enroll_only) {
      await api("/logout", {});
      login();
      message(
        "Complete required authenticator enrollment in the Next.js console.",
      );
      return;
    }
    render();
  };
}
$("#exit").onclick = async () => {
  try {
    await api("/logout", {});
  } finally {
    login();
  }
};
scope.onchange = () => {
  sid = Number(scope.value);
  render();
};
function filter(rows, display) {
  view.insertAdjacentHTML(
    "beforeend",
    '<input id="filter" type="search" placeholder="Filter records" aria-label="Filter records"><div id="results"></div>',
  );
  const update = () => {
    const q = $("#filter").value.toLowerCase();
    const hits = rows.filter((r) =>
      JSON.stringify(r).toLowerCase().includes(q),
    );
    $("#results").innerHTML =
      "<p>" +
      hits.length +
      " matches · showing up to 200</p>" +
      display(hits.slice(0, 200));
  };
  $("#filter").oninput = update;
  update();
}
function download(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
async function render() {
  const g = ++generation;
  message("");
  clearTimeout(timer);
  $("nav").innerHTML = pages
    .map((x) => `<button class="${x === page ? "active" : ""}">${x}</button>`)
    .join("");
  $("nav").onclick = (e) => {
    if (e.target.matches("button")) {
      page = e.target.textContent;
      render();
    }
  };
  $("#exit").hidden = false;
  view.innerHTML = "<p>Loading workspace…</p>";
  const [list, cfg] = await Promise.all([api("/snapshots"), api("/settings")]);
  if (g !== generation) return;
  const ready = list.filter((x) => x.state === "COMPLETED");
  if (!ready.some((x) => x.id === sid)) sid = ready[0]?.id || 0;
  scope.hidden = !sid;
  scope.innerHTML = ready
    .map(
      (x) =>
        `<option value="${x.id}">${esc(x.name + " / " + x.revision)}</option>`,
    )
    .join("");
  scope.value = sid;
  const data = sid ? await api(path()) : null;
  if (g !== generation) return;
  view.innerHTML = "<h1>" + page + "</h1>";
  const activity = panel(
    "Snapshot history",
    table(
      ["Repository", "Revision", "Created UTC", "Status"],
      list.map((x) => [x.name, x.revision, x.created, x.state]),
    ),
  );
  const admin = cfg.role === "admin";
  if (page === "Settings") {
    view.innerHTML += panel("Runtime configuration", dump(cfg));
    return;
  }
  if (page === "Repositories" || (!sid && page === "Overview")) {
    if (admin)
      view.innerHTML +=
        panel(
          "Import repository snapshot",
          '<p>ZIP, TAR or TAR.GZ · 8 MB maximum · use paths relative to the repository root</p><form id="upload"><input required placeholder="Repository" maxlength="100"><input required placeholder="Revision" maxlength="100"><input type="file" required accept=".zip,.tar,.tgz,.tar.gz"><button class="primary">Import</button></form>',
        ) +
        panel(
          "Import or sync GitHub",
          '<form id="git"><input required name="repository" placeholder="owner/repository"><input required name="ref" value="HEAD" aria-label="Git ref"><button>Fetch snapshot</button></form>',
        );
    view.innerHTML += activity;
    if (admin) {
      view.innerHTML += list
        .map((x) =>
          details(
            x.name + " / " + x.revision,
            `<pre>${esc(x.digest)}</pre><button data-id="${x.id}">${["QUEUED", "PARSING"].includes(x.state) ? "Cancel" : "Delete"}</button>`,
          ),
        )
        .join("");
      $("#git").onsubmit = async (e) => {
        e.preventDefault();
        const result = await api(
          "/git",
          Object.fromEntries(new FormData(e.target)),
        );
        await render();
        message(
          result.unchanged ? "Already imported or queued" : "Snapshot queued",
        );
      };
      $("#upload").onsubmit = async (e) => {
        e.preventDefault();
        const [name, revision, file] = e.target.elements;
        await api(
          "/snapshots?" +
            new URLSearchParams({ name: name.value, revision: revision.value }),
          file.files[0],
        );
        render();
      };
      document.querySelectorAll("[data-id]").forEach(
        (b) =>
          (b.onclick = async () => {
            const url = "/snapshots/" + b.dataset.id;
            if (b.textContent === "Cancel") await api(url + "/cancel", {});
            else if (
              confirm(
                "Delete this snapshot, records and review history permanently?",
              )
            )
              await api(url, undefined, "DELETE");
            render();
          }),
      );
    }
    if (list.some((x) => ["QUEUED", "PARSING"].includes(x.state)))
      timer = setTimeout(() => {
        if ($("form:focus-within") || $("#upload input")?.value) return;
        render();
      }, 2500);
    return;
  }
  if (!data) {
    view.innerHTML += panel(
      "No completed snapshots",
      "Open Repositories to import a ZIP.",
    );
    return;
  }
  const { files, packages, warnings } = data.inventory;
  const findings = data.records.filter((x) => x.kind === "finding"),
    knowledge = data.records.filter((x) => x.kind === "knowledge");
  if (page === "Overview") {
    const stats = {
      Repositories: new Set(list.map((x) => x.name)).size,
      "Snapshot files": Object.keys(files).length,
      "Imported findings": findings.length,
      "Package entries": packages.length,
      "Knowledge records": knowledge.length,
    };
    view.innerHTML +=
      '<div class="grid">' +
      Object.entries(stats)
        .map(([k, v]) => panel(k, "<output>" + v + "</output>"))
        .join("") +
      "</div>";
    view.innerHTML +=
      panel(
        "Internal priority · selected snapshot",
        ["Critical", "High", "Medium", "Low", "Informational"]
          .map((k) => {
            const n = findings.filter((f) => f.priority === k).length;
            return `<p class="row">${k}<progress max="${findings.length || 1}" value="${n}"></progress>${n}</p>`;
          })
          .join("") + "<p>Includes review context and closed records.</p>",
      ) + activity;
    if (warnings.length)
      view.innerHTML += details("Inventory warnings", dump(warnings));
  }
  if (page === "Explorer")
    filter(Object.entries(files), (rows) =>
      rows
        .map(([p, f]) =>
          details(
            p + " · " + f.language + " · " + f.lines + " lines",
            table(["Symbol", "Start", "End"], f.symbols) +
              dump({
                imports: f.imports,
                chunks: f.chunks,
                hash: f.hash,
                findings: findings
                  .filter((x) => x.path === p)
                  .map((x) => x.title),
              }),
          ),
        )
        .join(""),
    );
  if (page === "Dependencies")
    filter(packages, (rows) =>
      panel(
        "Package inventory",
        table(
          ["Manifest", "Ecosystem", "Package", "Version", "Origin"],
          rows.map(([p, e, n, v, l]) => [
            p,
            e,
            n,
            v,
            p.split("/").pop() === "go.sum"
              ? "Checksum"
              : l
                ? "Locked"
                : "Declared",
          ]),
        ),
      ),
    );
  if (["Findings", "Knowledge"].includes(page)) {
    if (admin) {
      view.innerHTML += panel(
        "Import " + (page === "Knowledge" ? "reference JSON" : "SARIF 2.1.0"),
        '<form id="records"><input type="file" required><button>Import</button></form>',
      );
      $("#records").onsubmit = async (e) => {
        e.preventDefault();
        const file = e.target.elements[0].files[0];
        if (file.size > 8000000) throw Error("File too large");
        const { added } = await api(
          path() + "/records",
          JSON.parse(await file.text()),
        );
        await render();
        message(added + " new records");
      };
    }
    filter(page === "Knowledge" ? knowledge : findings, (rows) =>
      rows
        .map((f) =>
          details(
            [
              f.priority,
              f.title,
              f.path && f.path + ":" + f.line,
              f.path && f.status,
            ]
              .filter(Boolean)
              .join(" · "),
            "<p>" +
              esc(f.source) +
              "</p>" +
              esc(f.text) +
              "<p>" +
              esc(f.fix) +
              "</p>" +
              (f.path
                ? dump({
                    risk: f.risk,
                    remediation: f.remediation,
                    reviews: f.reviews,
                  })
                : "") +
              (f.path && cfg.role !== "viewer"
                ? `<form data-key="${f.key}"><select>${options(["Potential", "Evidence-supported", "Inconclusive", "Dismissed", "Accepted risk", "Resolved"])}</select><input required placeholder="Review rationale"><input type="file" aria-label="Source for evidence review"><button>Save review</button></form>`
                : ""),
          ),
        )
        .join(""),
    );
    $("#results").onsubmit = async (e) => {
      e.preventDefault();
      const [status, note, input] = e.target.elements;
      const url = path() + "/review/" + e.target.dataset.key;
      const item = findings.find((x) => x.key === e.target.dataset.key);
      const context = { ...item.risk.context };
      if (input.files.length) {
        if (input.files[0].size > 512000) throw Error("File too large");
        const hash = await crypto.subtle.digest(
          "SHA-256",
          await input.files[0].arrayBuffer(),
        );
        context.checked_file_sha256 = Array.from(new Uint8Array(hash), (n) =>
          n.toString(16).padStart(2, "0"),
        ).join("");
      }
      await api(url, {
        context,
        previous_id: item.reviews.at(-1)?.id || 0,
        status: status.value,
        note: note.value,
      });
      render();
    };
  }
  if (page === "Graph") {
    const edges = [
      ...findings.map((x) => [x.path, "reported", x.title]),
      ...packages.map(([p, , n]) => [p, "lists", n]),
      ...Object.entries(files).flatMap(([p, f]) => [
        ...f.imports.map((n) => [p, "imports", n]),
        ...f.symbols.map(([n]) => [p, "defines", n]),
      ]),
    ];
    filter(edges, (rows) =>
      panel(
        "File relationships · first 20 matches",
        '<svg viewBox="0 0 800 ' +
          (rows.slice(0, 20).length * 42 + 5) +
          '">' +
          rows
            .slice(0, 20)
            .map(
              ([p, r, n], i) =>
                `<g transform="translate(0 ${25 + i * 42})"><title>${esc(p + " " + r + " " + n)}</title><text>${esc(p.slice(-34))}</text><circle cx="310" cy="-4" r="5"/><line x1="315" y1="-4" x2="490" y2="-4"/><text x="365" y="-10">${r}</text><circle cx="495" cy="-4" r="5"/><text x="510">${esc(n.slice(0, 32))}</text></g>`,
            )
            .join("") +
          "</svg>",
      ),
    );
  }
  if (page === "Assistant") {
    const history = await api(path() + "/history");
    if (g !== generation) return;
    view.innerHTML += panel(
      cfg.chat
        ? "Local model · unverified summaries"
        : "Evidence search · inference disabled",
      '<form><input required maxlength="400" placeholder="Search imported records"><select>' +
        options(
          cfg.embedding
            ? ["sparse", "dense", "hybrid", "graph"]
            : ["sparse", "graph"],
        ) +
        '</select><button class="primary">Search</button></form>',
    );
    view.innerHTML +=
      '<button id="trace">Export recent traces</button>' +
      history
        .map((t) =>
          panel(
            t.query,
            esc(
              t.answer?.summary ||
                (t.hits.length ? "Retrieved evidence" : "Inconclusive"),
            ) +
              (t.answer
                ? "<p>References " + esc(t.answer.citations.join(", ")) + "</p>"
                : "") +
              "<ol>" +
              t.context.map((c) => "<li>" + esc(c) + "</li>").join("") +
              "</ol>" +
              details("Retrieval trace", dump(t)),
          ),
        )
        .join("");
    $("#trace").onclick = () =>
      download(new Blob([JSON.stringify(history)]), "traces.json");
    $("form").onsubmit = async (e) => {
      e.preventDefault();
      const [q, m, b] = e.target.elements;
      b.disabled = true;
      try {
        await api(path() + "/search", { query: q.value, mode: m.value });
        render();
      } finally {
        b.disabled = false;
      }
    };
  }
  if (page === "Reports") {
    view.innerHTML += panel(
      "Snapshot exports",
      '<p>Assessment includes all review states. CycloneDX includes locked entries only.</p><div class="row">' +
        ["json", "md", "html", "pdf", "sarif", "cdx"]
          .map(
            (f) =>
              `<button data-format="${f}">${f === "cdx" ? "CycloneDX" : f.toUpperCase()}</button>`,
          )
          .join("") +
        "</div>",
    );
    document.querySelectorAll("[data-format]").forEach(
      (b) =>
        (b.onclick = async () => {
          const f = b.dataset.format;
          download(
            await api(path() + "/report/" + f, undefined, "GET", true),
            "assessment." + (f === "cdx" ? "cdx.json" : f),
          );
        }),
    );
  }
}
login();
