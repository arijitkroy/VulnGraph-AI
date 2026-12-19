import { createTwoFilesPatch } from "diff";

export async function openEvidence(file, expected, finding) {
  if (!file || file.size > 512000)
    throw Error("Select the original file, up to 512 KB.");
  const bytes = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hash = Array.from(new Uint8Array(digest), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
  if (hash !== expected)
    throw Error("The selected file differs from the snapshot.");
  const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    bytes,
  );
  if (/\r(?!\n)/.test(raw) || (/\r\n/.test(raw) && /(^|[^\r])\n/.test(raw)))
    throw Error("Mixed or CR-only line endings are unsupported.");
  const lines = raw.split(/\r?\n/);
  const start = finding.line - 1,
    end = finding.end_line || finding.line;
  if (end > lines.length || end - start > 500)
    throw Error("This editor supports up to 500 reported lines.");
  return {
    raw,
    lines,
    start,
    end,
    hash,
    text: lines.slice(start, end).join("\n"),
    eol: raw.includes("\r\n") ? "\r\n" : "\n",
  };
}

export function proposal(file, path, replacement) {
  if (
    !/^[\w@.+/-]+$/.test(path) ||
    path.startsWith("/") ||
    path
      .split("/")
      .some((p) => ["", "..", ".", ".git"].includes(p.toLowerCase()))
  )
    throw Error("Export requires a simple relative repository path.");
  if (replacement === file.text || replacement.includes("\0"))
    throw Error("Enter a changed text proposal.");
  const after = [
    ...file.lines.slice(0, file.start),
    ...(replacement === "" ? [] : replacement.split("\n")),
    ...file.lines.slice(file.end),
  ].join(file.eol);
  const diff = createTwoFilesPatch(
    "a/" + path,
    "b/" + path,
    file.raw,
    after,
    undefined,
    undefined,
    { context: 3, maxEditLength: 1200, timeout: 600 },
  );
  if (!diff || !diff.includes("\n@@ "))
    throw Error("No patch produced. Check the change size and line endings.");
  return diff;
}

// Offer only a single, unambiguous scanner replacement within the selected span.
export async function scannerSuggestion(input, finding, file) {
  if (!input || input.size > 8000000)
    throw Error("Choose the original SARIF file (maximum 8 MB).");
  const doc = JSON.parse(await input.text());
  const choices = new Set();
  for (const run of doc.runs) {
    if (
      run.tool.driver.name !== finding.source ||
      run.columnKind === "unicodeCodePoints"
    )
      continue;
    for (const result of run.results || []) {
      const loc = result.locations?.[0]?.physicalLocation;
      if (
        (result.ruleId ?? run.tool.driver.rules?.[result.ruleIndex]?.id) !==
          finding.title ||
        loc?.region?.startLine !== finding.line
      )
        continue;
      const uri = (a) =>
        decodeURIComponent(
          a?.uri ?? run.artifacts?.[a?.index]?.location?.uri ?? "",
        ).replace(/^\.\//, "");
      if (uri(loc.artifactLocation) !== finding.path) continue;
      for (const fix of result.fixes || []) {
        if (fix.artifactChanges?.length !== 1) continue;
        const change = fix.artifactChanges[0];
        if (
          uri(change.artifactLocation) !== finding.path ||
          change.replacements?.length !== 1
        )
          continue;
        const edit = change.replacements[0],
          r = edit.deletedRegion;
        if (
          !r ||
          r.startLine !== finding.line ||
          !Number.isInteger(r.startColumn) ||
          !Number.isInteger(r.endColumn)
        )
          continue;
        const last = (r.endLine ?? r.startLine) - 1;
        if (!Number.isInteger(last) || last < file.start || last >= file.end)
          continue;
        if (
          r.startColumn < 1 ||
          r.startColumn > file.lines[file.start].length + 1 ||
          r.endColumn < 1 ||
          r.endColumn > file.lines[last].length + 1 ||
          (last === file.start && r.endColumn < r.startColumn)
        )
          continue;
        const insert =
          "insertedContent" in edit ? edit.insertedContent?.text : "";
        if (
          typeof insert !== "string" ||
          insert.length > 32000 ||
          insert.includes("\0") ||
          edit.insertedContent?.binary
        )
          continue;
        const updated =
          file.lines[file.start].slice(0, r.startColumn - 1) +
          insert.replaceAll("\r\n", "\n") +
          file.lines[last].slice(r.endColumn - 1);
        choices.add(
          [updated, ...file.lines.slice(last + 1, file.end)].join("\n"),
        );
      }
    }
  }
  if (choices.size !== 1)
    throw Error(
      "No unique supported scanner replacement. Edit the proposal manually.",
    );
  return [...choices][0];
}
