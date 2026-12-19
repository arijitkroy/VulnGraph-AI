import { zipSync } from "fflate";

// Never upload the VCS object database, dependency trees or arbitrary hidden files.
const excluded = new Set([
  "node_modules",
  "dist",
  "build",
  "target",
  "vendor",
  "__pycache__",
]);
const source =
  /\.(pyi?|jsx?|mjs|cjs|tsx?|mts|cts|java|c|h|hpp|cpp|cc|cxx|hxx|go|rs|php|cs)$/i;
const manifests = new Set([
  "package.json",
  "package-lock.json",
  "requirements.txt",
  "Cargo.toml",
  "Cargo.lock",
  "pyproject.toml",
  "uv.lock",
  "poetry.lock",
  "composer.json",
  "composer.lock",
  "go.mod",
  "go.sum",
  "pom.xml",
  "packages.config",
  "Directory.Packages.props",
  "build.gradle",
  "build.gradle.kts",
  "gradle.lockfile",
  "yarn.lock",
  "pnpm-lock.yaml",
  ".gitignore",
]);

export async function pack(files) {
  const entries = Object.create(null);
  let total = 0,
    count = 0;
  for (const file of files) {
    const parts = file.webkitRelativePath.split("/").slice(1);
    const name = parts.at(-1);
    if (
      !name ||
      parts.some(
        (p) =>
          !p ||
          excluded.has(p) ||
          (p.startsWith(".") && p !== ".gitignore") ||
          ["constructor", "prototype", "__proto__"].includes(p),
      )
    )
      continue;
    if (!source.test(name) && !manifests.has(name) && !/\.(cs|fs|vb)proj$/.test(name)) continue;
    total += file.size;
    if (++count > 3000 || total > 16000000 || file.size > 512000)
      throw Error(
        "Folder exceeds the file count, individual file or total size limit.",
      );
    entries[parts.join("/")] = new Uint8Array(await file.arrayBuffer());
  }
  if (!count) throw Error("No supported files selected.");
  const data = zipSync(entries, { level: 5 });
  if (data.byteLength > 8000000) throw Error("Compressed folder exceeds 8 MB.");
  return new File([data], "selection.zip", { type: "application/zip" });
}
