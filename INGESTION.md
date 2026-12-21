# Repository snapshots and incremental navigation

## Source selection

In the Next.js console, sign in as admin and open Repositories. Select the repository source based on which revision should be represented.

- **GitHub** accepts owner/repository and HTTPS github.com repository URLs. Enter HEAD, a branch, a tag or a full commit. The server uses the [GitHub commit endpoint](https://docs.github.com/en/rest/commits/commits#get-a-commit) to request a SHA and the [archive endpoint](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-zip) to fetch the pinned ZIP. The API host is fixed and the only permitted archive redirect host is codeload.github.com. The API token is never forwarded. No checkout, hooks, filters, submodule update or dependency installation takes place.
- **Private GitHub** requires GITHUB_REPOSITORY set to exactly one owner/repository and GITHUB_READ_TOKEN set to a read-only repository credential in the local service environment. Keep the credential out of the URL and request body. The credential is only supplied to the API container. Only the deployment operator can use that token. Confirm the selected workspace and all existing repository grants before importing private content.
- **Local folder** uses the browser's directory picker. It represents the current working files, including eligible untracked changes. No Git metadata is read. The browser selects supported extensions and manifest names, skips hidden entries except .gitignore and excludes common generated folders. It packages the selection with fflate 0.8.2. Server-side ignore rules apply after upload. Remove confidential files before selection. For unsupported browsers use an archive.
- **Archive** accepts stored or deflated ZIPs, uncompressed TARs or gzip-compressed TARs. Place files at the archive root to match relative SARIF paths. Only GitHub transport strips an enclosing directory. Local revision labels are supplied by the operator. Use consistent repository names and unique revisions. No local filesystem path is accepted by the API.

GitHub downloads are synchronous with a 60-second budget and a single concurrent fetch per API process. Parsing and indexing follow in the queue. Sync repeats the original ref lookup for the selected GitHub snapshot. Repeating an already completed or queued commit returns its ID without another archive download. Failed or cancelled snapshots must be removed before reimporting that same commit. A changed ref requires the full new ZIP. There is no automatic polling, Git pack synchronization or arbitrary remote transport.

## Boundaries and storage

Requests and compressed downloads are limited to 8,000,000 bytes. A TAR stream after decompression may occupy at most 24,000,000 bytes. Limits include 3,000 members, 16,000,000 eligible bytes, 512,000 bytes per file, 15,000 package entries, 4,000 structural chunks per source file and 12,000,000 bytes of serialized inventory. The browser folder picker refuses oversized eligible files. Server archive processing skips oversized individual files with a warning. Some small archives can exceed the metadata cap.

The importer rejects unsafe paths, symlink entries, TAR hard links and special TAR entries. It never extracts the archive to disk. Up to 256 .gitignore files smaller than 8 KiB are considered. An exclusion at any ancestor wins. This conservative rule does not implement all Git precedence and re-inclusion semantics. Only UTF-8 text is indexed. Syntax recovery flags and parser warnings require manual review.

The database retains archive hashes, source paths, declaration names and spans, imports, dependency metadata and change summaries. PostgreSQL also stores the entire queued archive temporarily. A captured import statement can contain sensitive literals. The console does not retain complete source bodies for browsing or model input.

## Structural coverage

Tree-sitter 0.25.2 and ten pinned language packages run in the parser child. Registration is in backend/structure.py. Structural coverage is partial across all languages. No adapter resolves dynamic calls, bindings or data flow.

Structure schema 3 retains up to 1,000 syntactic calls per source file with a parent chunk when available, a restricted target spelling up to 160 bytes and a line number. The graph labels calls by spelling. Qualifiers can be absent, and indirect expressions or unsupported syntax can be omitted. Existing snapshots require fresh ingestion to acquire this metadata. A schema change prevents reuse of older parsed files.

| Language | Examples of recognized declarations |
|---|---|
| Python | Functions, methods, classes, supplementary standard AST imports |
| JavaScript and TypeScript | Functions, classes, methods, simple arrow bindings and TS interfaces |
| Java and C# | Named types, methods and constructors |
| C and C++ | Function definitions with supported declarators, named structs and classes |
| Go | Function and method declarations and named types |
| Rust | Functions, structs, enums, traits and simple implementation types |
| PHP | Named classes, methods and functions |

Headers ending in .h use C. TSX has a separate grammar. Complex names, macros, aliases and import forms can be missed. Each declaration is a separate group with a parent pointing at the enclosing group's first chunk. Top-level statements can have module groups. Nested spans intentionally overlap. CHUNK_BYTES defaults to 8192, bounded to 1024–65536. Splitting prefers newline boundaries and preserves UTF-8 characters. Source line numbers are one-based and inclusive. Byte ranges use an exclusive end. IDs include path, kind, name, byte offset and content hash. Parse error flags indicate recovery rather than a confidence probability.

Dependencies receive separate normalized declaration chunks. Their hashes cover the parsed tuple, with null source positions. Supported inputs include npm package and modern package-lock data, common Yarn and pnpm lock formats, simple Python requirements, pyproject, Poetry and uv, Cargo, Composer, go.mod, go.sum, Maven POM, Gradle literals and gradle.lockfile, NuGet project entries and central version declarations. Checksum records do not establish installed versions. XML DTDs are forbidden. Variable substitution, conditional dependencies, workspace resolution and full lockfile grammar coverage are unavailable.

## Incremental indexing

The baseline is the latest lower completed snapshot ID with the same name and source category (GitHub or operator upload). It may be from another branch. File path, SHA-256 and parser schema including chunk size must match for reuse. The new inventory omits removed files, retains unchanged records and reparses changed files. The Overview shows the exact baseline and path lists. Older snapshots remain independently accessible.

The distributed worker creates a separate Qdrant collection for symbol navigation. It indexes declaration name, language, kind and path terms. Repeated labels share one point per snapshot and expand back to matching declarations at query time. It copies matching vectors from the baseline when present, skipping points already written for this snapshot. Content changes with identical navigation labels intentionally reuse vectors. These are metadata vectors only.

Sparse indexing is the default. EMBED_SYMBOLS=1 with an encoder configured explicitly permits sending the navigation labels and symbol queries to that encoder. The evidence assistant remains separate. Increment MODEL_REVISION when changing weights. After changing the index configuration use Assistant → Reindex snapshot. Reindexing cannot recreate missing AST metadata for old snapshots because source bodies are discarded. Reimport the original material as a fresh snapshot to regenerate parser output. Deletion removes snapshot-scoped points asynchronously.

## API additions

All paths use the authenticated /api/v1 prefix and existing write headers.

| Route | Parameters |
|---|---|
| POST /git | JSON repository and optional ref, admin only |
| POST /snapshots | Raw archive bytes, name and revision query parameters |
| GET /snapshots/{id}/chunks | Optional q, language, offset and limit up to 200 |
| POST /snapshots/{id}/symbols | Distributed only, query parameter named query, empty JSON body, up to 50 results |

For independent evaluation compare two authorized revisions against a separately prepared inventory. Check ref pinning, changed and removed files, nested symbols, split boundaries, ignored paths, malformed files, duplicate labels and deletion. Compare with a fresh import of the same material. Record changes in parser or embedding settings before comparing results. No such checks were executed during development.
