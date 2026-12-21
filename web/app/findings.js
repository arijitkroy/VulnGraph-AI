"use client";
import { useState, useRef } from "react";
import { openEvidence, proposal, scannerSuggestion } from "./proposal";

export const bands = ["Critical", "High", "Medium", "Low", "Informational"];
const statuses = [
  "Potential",
  "Evidence-supported",
  "Inconclusive",
  "Dismissed",
  "Resolved",
  "Accepted risk",
];
const dimensions = {
  exposure: ["unknown", "isolated", "internal", "external"],
  criticality: ["unknown", "standard", "important", "essential"],
  reachability: ["unknown", "unreachable", "reachable"],
};
function Choice({ label, options, ...props }) {
  return (
    <label>
      {label}
      <select {...props}>
        {options.map((v) => (
          <option key={v} value={v}>
            {v || "All"}
          </option>
        ))}
      </select>
    </label>
  );
}

function Source({ finding: f, expected, file, setFile, save }) {
  const [edit, change] = useState(""),
    [patch, preview] = useState(""),
    [error, warn] = useState("");
  const sequence = useRef(0);
  async function select(input) {
    const request = ++sequence.current;
    warn("");
    setFile(null);
    preview("");
    change("");
    if (!input) return;
    try {
      const data = await openEvidence(input, expected, f);
      if (request === sequence.current) {
        setFile(data);
        change(data.text);
      }
    } catch (e) {
      if (request === sequence.current) warn(e.message);
    }
  }
  return (
    <section>
      <h2>Local source review</h2>
      <p>
        Select the original {f.path}. This editor reads files locally. Only the
        digest is included with your review. A patch may expose sensitive lines
        and context.
      </p>
      <input
        type="file"
        aria-label="Original file"
        onChange={(e) => select(e.target.files[0])}
      />
      {error && <p role="alert">{error}</p>}
      {file && (
        <>
          <p>
            SHA-256 matches the snapshot. Review lines {f.line}–
            {f.end_line || f.line}. A matching file does not prove the finding.
          </p>
          <div className="code-pair">
            <label>
              Original
              <textarea spellCheck={false} readOnly value={file.text} />
            </label>
            <label>
              Unverified replacement
              <textarea
                spellCheck={false}
                maxLength={512000}
                value={edit}
                onChange={(e) => {
                  change(e.target.value);
                  preview("");
                  warn("");
                }}
              />
            </label>
          </div>
          <p>
            An empty replacement removes the selected lines. Optional scanner
            suggestions must be reviewed before export.
          </p>
          <label>
            Load suggestion from original SARIF{" "}
            <input
              type="file"
              accept=".sarif,.json"
              onChange={async (e) => {
                const request = ++sequence.current;
                try {
                  const suggestion = await scannerSuggestion(
                    e.target.files[0],
                    f,
                    file,
                  );
                  if (sequence.current === request) {
                    change(suggestion);
                    preview("");
                    warn("");
                  }
                } catch (err) {
                  if (sequence.current === request) warn(err.message);
                }
              }}
            />
          </label>
          <div className="row">
            <button
              onClick={() => {
                try {
                  preview(proposal(file, f.path, edit));
                  warn("");
                } catch (e) {
                  warn(e.message);
                }
              }}
            >
              Preview diff
            </button>
            <button
              onClick={() => {
                change(file.text);
                preview("");
                warn("");
              }}
            >
              Reset proposal
            </button>
            {patch && (
              <button
                className="primary"
                onClick={() =>
                  save(
                    new Blob([patch], { type: "text/plain" }),
                    "unverified-" + f.key.slice(0, 12) + ".patch",
                  )
                }
              >
                Export unverified patch
              </button>
            )}
          </div>
          {patch && <pre>{patch}</pre>}
        </>
      )}
    </section>
  );
}

function Record({ f, data, api, path, submit, busy, save, canReview }) {
  const [file, setFile] = useState(null);
  const { risk, validation: v } = f;
  const context = risk.context;
  const prior = f.reviews.at(-1);
  const cves = Object.keys(f.catalog).filter(
    (id) => id.startsWith("CVE-") && !f.unconfirmed.includes(id),
  );
  return (
    <>
      <p>
        {f.source} {f.version} · scanner level {f.level} · {f.text}
      </p>
      <h3>Validation</h3>
      <p>
        {v
          ? "Reported locations match the snapshot inventory."
          : "Legacy record. Reimport the original SARIF for extended checks."}
      </p>
      {v && (
        <p>
          Repository {v.repository_matched ? "matched" : "not supplied"} ·
          revision {v.revision_matched ? "matched" : "not supplied"} · archive
          hash {v.archive_matched ? "matched" : "not supplied"}
        </p>
      )}
      {f.locations?.map((loc, i) => (
        <p key={i}>
          {loc.path} · lines {loc.line}–{loc.end_line} · scanner SHA-256{" "}
          {loc.hash_matched ? "matched" : "not supplied"}
        </p>
      ))}
      {f.overlaps && (
        <p>
          Same rule and scanner in an overlapping range group. Related record{" "}
          {f.overlaps}
        </p>
      )}
      {f.unconfirmed.length > 0 && (
        <p>
          Missing or withdrawn in synchronized sources ·{" "}
          {f.unconfirmed.join(", ")}
        </p>
      )}
      {Object.entries(f.catalog).map(([id, records]) =>
        records.map((r) => (
          <p key={id + r.source}>
            {id} · {r.source} · {r.modified} ·{" "}
            {r.withdrawn ? "Withdrawn" : "Listed"}{" "}
            {r.cvss != null ? " · Advisory CVSS " + r.cvss : ""}{" "}
            {r.reference?.startsWith("https://") && (
              <a href={r.reference} target="_blank" rel="noopener noreferrer">
                Reference
              </a>
            )}
          </p>
        )),
      )}
      <details>
        <summary>
          Internal score · {risk.points}/100 · {f.priority}
        </summary>
        <p>
          {risk.evidence}. Unknown context adds zero points. This score is
          separate from published CVSS.
        </p>
        <table>
          <tbody>
            {Object.entries(risk.factors).map(([key, value]) => (
              <tr key={key}>
                <td>{key}</td>
                <td>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p>
          Thresholds for Low through Critical · {risk.thresholds.join(", ")}
        </p>
      </details>
      <h3>Remediation · unverified</h3>
      {f.dependency && (
        <p>
          {f.dependency.manifest} · {f.dependency.name} {f.dependency.version} ·{" "}
          {f.dependency.locked ? "Locked" : "Declared"}
        </p>
      )}
      {f.patch_references.map((r, i) => (
        <p key={i}>
          {r.source} · {r.identifier} · Published fixes {r.versions.join(", ")}.
          Check the release line and compatibility before selecting an upgrade.
        </p>
      ))}
      <p>{f.remediation.next_step}</p>
      <p>{f.fix}</p>
      {f.remediation.guides.map((g) => (
        <section key={g.classification}>
          <h2>
            {g.classification} · {g.topic}
          </h2>
          <p>
            {g.cause} {g.impact}
          </p>
          {g.change}
          <p>Compatibility · {g.compatibility}</p>
          <p>Manual review · {g.verify}</p>
          <a href={g.reference} target="_blank" rel="noopener noreferrer">
            Guidance
          </a>
        </section>
      ))}
      {canReview && (
        <>
          <Source
            finding={f}
            expected={data.inventory.files[f.path].hash}
            {...{ file, setFile, save }}
          />
          <form
            key={prior?.id || 0}
            onSubmit={submit((fields) =>
              api(path + "/review/" + f.key, {
                status: fields.status,
                note: fields.note,
                previous_id: prior?.id || 0,
                context: {
                  exposure: fields.exposure,
                  criticality: fields.criticality,
                  reachability: fields.reachability,
                  applicable_cve: fields.cve || null,
                  checked_file_sha256:
                    file?.hash || context.checked_file_sha256,
                },
              }),
            )}
          >
            <Choice
              label="Decision"
              name="status"
              options={statuses}
              defaultValue={f.status}
            />
            {Object.entries(dimensions).map(([name, options]) => (
              <Choice
                key={name}
                label={name}
                name={name}
                options={options}
                defaultValue={context[name]}
              />
            ))}
            {cves.length > 0 && (
              <label>
                Reviewer-confirmed applicability
                <select name="cve" defaultValue={context.applicable_cve || ""}>
                  <option value="">None established</option>
                  {cves.map((id) => (
                    <option key={id}>{id}</option>
                  ))}
                </select>
              </label>
            )}
            <input
              name="note"
              placeholder="Review rationale, excluding secrets"
              required
              maxLength={1200}
            />
            <button className="primary" disabled={busy}>
              Save review
            </button>
          </form>
          <p>
            Evidence-supported decisions and CVE applicability require a checked
            source file. Document what you verified in the rationale.
          </p>
        </>
      )}
      <details>
        <summary>Audit history · {f.reviews.length}</summary>
        <pre>{JSON.stringify(f.reviews, null, 2)}</pre>
      </details>
      <p>Record key · {f.key}</p>
    </>
  );
}

function Compare({ ready, data, submit, path, api, save, Filter, busy }) {
  const [comparison, setComparison] = useState(null);
  const earlier = ready.filter(
    (x) =>
      x.id < data.id && x.name === data.name && !!x.origin === !!data.origin,
  );
  if (!earlier.length) return null;
  return (
    <details>
      <summary>Compare reports with an earlier snapshot</summary>
      <p>
        Comparison uses the rule, scanner, path, line range and normalized
        message. A missing report does not establish resolution.
      </p>
      <form
        onSubmit={submit(async ({ baseline }) =>
          setComparison(
            await api(path + "/findings/compare?baseline=" + baseline),
          ),
        )}
      >
        <select name="baseline" aria-label="Earlier snapshot">
          {earlier.map((r) => (
            <option key={r.id} value={r.id}>
              #{r.id} · {r.revision}
            </option>
          ))}
        </select>
        <button disabled={busy}>Compare</button>
      </form>
      {comparison && (
        <>
          <h3>
            {comparison.previous_revision} → {comparison.revision}
          </h3>
          <p>
            {Object.entries(comparison.counts)
              .map(([k, n]) => k + " " + n)
              .join(" · ")}
          </p>
          <button
            onClick={() =>
              save(
                new Blob([JSON.stringify(comparison, null, 2)]),
                "report-comparison.json",
              )
            }
          >
            Export comparison
          </button>
          <details>
            <summary>Reporting tools and versions</summary>
            <pre>{JSON.stringify(comparison.scanners, null, 2)}</pre>
          </details>
          <Filter rows={comparison.items}>
            {(rows) =>
              rows.map((r) => (
                <details key={r.fingerprint}>
                  <summary>
                    {r.change} · {r.rule} · {r.path}:{r.line}
                  </summary>
                  <pre>{JSON.stringify(r, null, 2)}</pre>
                </details>
              ))
            }
          </Filter>
        </>
      )}
    </details>
  );
}

export default function Findings({ findings, Filter, ...props }) {
  const [band, priority] = useState(""),
    [status, decide] = useState(""),
    [cwe, choose] = useState(""),
    [active, only] = useState(false),
    [selected, select] = useState(null);
  const codes = Array.from(
    new Set(
      findings
        .flatMap((f) => f.identifiers || [])
        .filter((i) => i.startsWith("CWE-")),
    ),
  ).sort();
  const rows = findings
    .filter(
      (x) =>
        (!active || x.active) &&
        (!band || x.priority === band) &&
        (!status || x.status === status) &&
        (!cwe || x.identifiers?.includes(cwe)),
    )
    .sort((a, b) => b.risk.points - a.risk.points);
  return (
    <>
      <Compare {...props} Filter={Filter} />
      <section className="row">
        <Choice
          label="Priority"
          options={["", ...bands]}
          value={band}
          onChange={(e) => priority(e.target.value)}
        />
        <Choice
          label="Status"
          options={["", ...statuses]}
          value={status}
          onChange={(e) => decide(e.target.value)}
        />
        <Choice
          label="CWE"
          options={["", ...codes]}
          value={cwe}
          onChange={(e) => choose(e.target.value)}
        />
        <label>
          <input
            type="checkbox"
            checked={active}
            onChange={(e) => only(e.target.checked)}
          />{" "}
          Active only
        </label>
      </section>
      <Filter rows={rows}>
        {(items) =>
          items.map((f) => (
            <details
              key={f.key}
              open={selected === f.key}
              onToggle={(e) => {
                if (e.currentTarget.open) select(f.key);
                else select((key) => (key === f.key ? null : key));
              }}
            >
              <summary>
                {f.risk.points}/100 · {f.priority} · {f.title} · {f.path}:
                {f.line} · {f.status}
              </summary>
              {selected === f.key && (
                <>
                  <button onClick={() => props.discuss(f.key)}>
                    Discuss in Assistant
                  </button>
                  <Record f={f} {...props} />
                </>
              )}
            </details>
          ))
        }
      </Filter>
    </>
  );
}
