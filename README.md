# OpenMind v6

Privacy-first, user-controlled memory tools for **OpenCode V2** on Windows, Linux, and macOS — project-scoped BM25 recall, an SSRF-guarded web listener/analyzer, image and PDF reading with OCR, and optional AES-256-GCM encryption.

> The npm package name is still `openmind-v5` until the registry rename lands (see [V6-ROADMAP.md](./V6-ROADMAP.md)). Local-folder installs are unaffected.

OpenMind installs as a single OpenCode plugin that registers 16 tools and a bounded memory-injection hook. It never saves sessions. Durable memory is opt-in and is limited to explicit project preferences. Users can permanently delete one item, matching unwanted items, the entire backing store, or restore a previous export.

The store can be encrypted with AES-256-GCM. A password is verified like `sudo`, with a 5-attempt rate limit that locks access for 5 minutes after repeated failures.

For how the plugin is wired into OpenCode and where each security boundary lives, see [ARCHITECTURE.md](./ARCHITECTURE.md).

## The /listen Command

OpenMind v6 ships a `/listen` slash command for web listening, learning, and analysis. The setup script copies it into your OpenCode config directory (`commands/`), so it is available after install.

1. Type `/listen https://example.com` (or just `/listen` and let the model ask for the URL).
2. OpenMind fetches that single page over HTTPS/HTTP and analyzes it: title, meta tags, Open Graph data, heading outline, links, images, code snippets, tables, lists, visible text, and a detected technology stack (React, Vue, Next.js, Tailwind, and more).
3. Add `permanent: true` (or say "remember this") to also save a summary of the findings to OpenMind memory for this project.

`/listen` is SSRF-guarded — private IPs, loopback addresses, cloud metadata endpoints, `.local`/`.internal` domains, and link-local IPv6 are all blocked before any request is made — and it honors `robots.txt` (set `OPENCODE_MEMORY_IGNORE_ROBOTS=1` to opt out on a host you own).

Only the URL you give is fetched: links are listed, never followed, and JavaScript is never executed, so a client-rendered page will legitimately come back with little text. The model is told to report that rather than filling the gap.

### What `/listen` Extracts

- **Metadata**: title, description, author, keywords, canonical, robots
- **Open Graph**: og:title, og:description, og:image, og:type, etc.
- **Structure**: full heading hierarchy (H1–H6)
- **Content**: paragraphs and body text, trimmed to the first 10,000 characters (2,000 with `depth: "quick"`)
- **Navigation**: all external links with anchor text
- **Media**: image sources and alt text
- **Code**: `<pre><code>` blocks
- **Data**: tables and lists
- **Tech stack**: automatic detection of React, Vue, Angular, Next.js, Nuxt, Svelte, Tailwind, Bootstrap, jQuery, WordPress, Drupal, Joomla, Shopify, Gatsby, Astro, Cloudflare, Nginx, Apache, Vercel

`depth: "quick"` returns metadata, tech stack, and text only. The whole report is capped (24,000 characters, 512 KB response in quick mode, 5 MB in full mode) under one shared 30-second deadline that covers `robots.txt`, redirects, and the page.

## Easiest Install

For non-technical users, use [SETUP.md](./SETUP.md).

Windows: double-click `install.cmd`.

Linux/macOS: run:

```bash
sh ./install.sh
```

This installs the plugin dependency, registers the plugin with OpenCode, **and copies the `/listen`, `/imgread`, `/upload`, `/remember`, `/recall`, `/forget`, and `/stats` slash commands** into your OpenCode config directory. Then restart OpenCode.

To install only the slash commands into the current project instead of your global config:

```bash
node install.mjs --commands project
```

## Install From npm

After publishing this package to npm:

```bash
opencode plugin openmind-v5 --global
```

Restart OpenCode after installation. This registers the plugin only. To get the `/listen` and `/imgread` slash commands as well, run `node install.mjs` once, or copy the files in the package's `commands/` directory into `.opencode/commands/` (OpenCode reads both `command/` and `commands/`).

## Install From a Local Folder

Linux/macOS:

```bash
git clone <repo-url> opencode-memory-extension
cd opencode-memory-extension
npm install
node install.mjs
```

Windows PowerShell:

```powershell
git clone <repo-url> opencode-memory-extension
cd opencode-memory-extension
npm install
node install.mjs
```

Or register the plugin by hand without the setup script:

```bash
opencode plugin "$(pwd)" --global --force
```

## Manual Config

OpenCode stores global config under its config directory. You can also add the plugin manually.

Linux/macOS example:

```json
{
  "plugin": [
    ["./path/to/opencode-memory-extension", {
      "autoInject": true,
      "injectLimit": 8
    }]
  ]
}
```

Windows example:

```json
{
  "plugin": [
    ["C:\\Users\\you\\code\\opencode-memory-extension", {
      "autoInject": true,
      "injectLimit": 8
    }]
  ]
}
```

## Tools

- `memory_remember`: explicitly save a project memory (identical or near-identical text updates the existing memory instead of duplicating). Supports `scope`, `task`, and `expires` (a future duration such as `30m`, `12h`, `7d`, or an ISO date/epoch) for temporary facts.
- `memory_update`: update text, tags, source, or the pinned flag of an existing memory by id
- `memory_recall`: search memories with BM25-style ranking; prefix a token with `-` to exclude memories containing it (a query made only of exclusions still returns the project's other memories, ordered by pin and recency). Narrow by time with `last` (`7d`), `after` or `before`. Ranking modes: `keyword` (BM25, default), `semantic` (embedding-based via the local MiniLM embedder), and `hybrid` (BM25 + embedding fused via reciprocal rank fusion).
- `memory_list`: list recent memories; accepts the same `last` / `after` / `before` window and a `pinned: true|false` hard filter (also available on `memory_recall`)
- `memory_tags`: list the tags in use for this project, most frequent first, with counts — the fastest way to find the vocabulary before a tagged recall
- `memory_stats`: report store health and shape: path, encryption state, size, store format and pending migrations, the active key-derivation function (Argon2id or scrypt) with any pending KDF upgrade, entry counts (total, visible here, pinned, stranded), oldest/newest visible memory, tag histogram, and whether the search index is built (document and term counts). It distinguishes an empty store from a locked one from memories stranded under another project path
- `memory_unlock`: verify the store password to enable encryption or access an encrypted store (5-attempt rate limit). Takes `passwordFile` (preferred) or `password`
- `memory_forget`: permanently delete a memory by id
- `memory_prune`: preview then permanently delete unwanted memories by id, text, tag, `task`, `scope`, `expired` (time-to-live elapsed), or a recency window (`last`, `after`, `before`)
- `memory_delete_store`: permanently delete all memories and remove the storage file
- `memory_reassign`: list and rebind **stranded** memories — records that no longer belong to the current worktree. Two kinds are recovered in bulk: memories whose recorded project directory no longer exists (renamed, moved, or deleted project), and legacy records that belong to no project at all. Memories owned by a *different project that still exists* are never taken over in bulk; they are only rebindable one at a time by naming their ids. Stranded memories are invisible to every other tool, so this is the recovery path.
- `memory_export`: show/export stored memories. `scope: "visible"` (default) exports the current worktree's memories; `scope: "all"` exports every record in the store, including legacy global-scope entries that no project can see (they are reported separately as `legacyGlobal`). The output is bounded (default 200 entries / 32,000 chars, overridable with `maxEntries` / `maxChars`) so a large store cannot exhaust the model's context; a truncated export reports `truncated` and `total`.
- `memory_import`: restore memories from a `memory_export` payload (`data` JSON text or `file`). Dry run by default — pass `confirm: true` to write. Every entry is re-sanitized and capped, `onConflict` chooses between `skip` (default), `overwrite` and `new-id`, and entries recorded against another project are refused unless you pass `reassignToCurrent: true`, and legacy global records are re-homed into the importing project (they belong to nobody, so leaving them global would make them invisible and bulk-adoptable by another project). Imported entries carry the `imported` tag and are framed as untrusted data at injection time.
- `image_read`: read an image or PDF so the model can actually *see* it — attaches the real image to the conversation and reports format, dimensions, and OCR'd text. Accepts a local path or an http(s) URL. Only image files are read; everything else is refused without revealing contents. URLs are SSRF-guarded (private, loopback, link-local, and cloud-metadata hosts are blocked).
- `memory_upload`: upload a file into project memory and save it as a project memory. Images and PDFs are read with OCR (like `image_read`); other files are read as text. The saved memory is framed as untrusted data at injection time.
- `listen_analyze`: fetch and comprehensively analyze one public website: metadata, Open Graph data, headings, links, images, code, tables, lists, full text, and detected tech stack. SSRF-guarded, honors `robots.txt`, and runs under size, deadline, and content-type limits. Backed by the `/listen` slash command.

### How recall ranks

Ranking is BM25 over a weighted bag: text counts more than tags, tags more than source, and the recorded project path is never indexed (it is a path, not content). Recall is deliberately forgiving:

- tokens are matched verbatim *and* stemmed, so `test` finds `tests` while identifiers like `redis` stay exact;
- a query term matches a longer indexed term by prefix (`kubern` → `kubernetes`);
- a one-character typo in words of five or more characters still matches (`webhok` → `webhook`), scored lower than an exact hit.

`memory_recall` only ever returns memories belonging to the current worktree.

Token bags and a term-to-memory index are built in memory on first need and
dropped whenever the store changes, so a query scores only the memories that
contain one of its terms. The index is an accelerator, not a second source of
truth: ranking is unchanged, the plain scanner is kept as the reference
implementation for the tests, and a store too large to index (over 20,000
entries, or over 2,000,000 indexed terms) uses the scanner instead of paying the
memory cost. `memory_stats` says which mode is in use.

## Image Reading

`image_read` removes the common LLM image limitations at the CLI:

- **Real image attachment** — the downscaled PNG is returned as an attachment, so the model sees the picture instead of a text description of it (capped at 8 MB per image; pass `attach: false` for metadata-only).
- **PDFs** — rasterized page by page with `pdftoppm`/`pdftocairo`, `mutool`, or `gs`, then attached and OCR'd. `pages` selects how many pages (1–5).
- **Web URLs** — downloads public images automatically (requires `python3`), streamed against a 25 MB cap and a 30-second deadline.
- **Large images** — downscales over the `max` cap (default 1400) so the model can ingest them.
- **Fine text / OCR** — runs `tesseract` directly (no Python needed) and returns the extracted text. `python3` + Pillow is the fallback path when tesseract itself is unavailable.
- **Vector images** — dumps SVG markup as text.
- **Format support** — PNG, JPEG, GIF, BMP, WEBP, TIFF, SVG, PDF.

Examples the model can act on:

```text
Read the screenshot at ./assets/login.png and tell me what it shows.
What text is on this QR code image? /data/qr.png
Summarize the first two pages of the attached spec PDF.
Read the diagram at https://example.com/architecture.svg, no OCR needed.
```

`image_read` is deliberately refuse-by-default: it reads only image files and never echoes arbitrary file contents, so it cannot be misused as a file-exfiltration channel. If `python3` (with Pillow) is not installed, OpenMind falls back to JavaScript: it reads only the first 64 bytes to report type and dimensions, attempts OCR via `tesseract`, and URL reading is unavailable. Without any of `python3`+Pillow, `tesseract`, or a PDF rasterizer, a PDF cannot be shown and the tool says so instead of pretending.

## Known limitations

Stated plainly so nothing here is a surprise:

- No JavaScript rendering. A single-page app fetched over plain HTTP returns its shell, not its content; `/listen` reports that explicitly.
- No link following and no crawling. Exactly one URL is fetched per call.
- No proxy or custom-CA support in the fetcher; corporate TLS interception will fail the request.
- `robots.txt` is honored on a best-effort basis and fails open on network errors, which is the de-facto standard but not an access-control boundary.
- Extraction is regex-based HTML parsing, not a browser DOM: malformed markup and content assembled only by script will be missed.
- Injection is keyword-relevance ranked, not semantic. It cannot tell that "the deploy script" and "ship.sh" mean the same thing.
- Memories are private to the worktree they were saved in. There is no cross-project search; use `memory_export` with `scope: "all"` to move things deliberately, or set a shared `namespace`. `memory_reassign` will not hand one project's memories to another in bulk — only orphans whose project directory is gone.
- OCR quality depends entirely on `tesseract`; a scanned, skewed, or low-contrast document will extract poorly.
- A single attachment is capped at 8 MB and PDFs at 5 pages per call — call again for more.


## Security and VAPT

OpenMind is checked by ESLint and a GitHub Actions workflow on every push. The verification suites themselves are not published in this repository; `npm test` runs lint plus a syntax check. The properties below are what those checks cover, and what the code is written to guarantee:

- **Input injection / fuzzing** — newline-forged records, prototype-pollution tags, oversized text, regex metacharacters in queries.
- **Tampered and corrupt stores** — the plugin never crashes or leaks partial data.
- **Symlink attacks** — atomic writes replace the file instead of writing through a link.
- **Cross-process concurrency** — parallel writers never corrupt the JSONL format. A lockfile records the owner pid and host: it is stolen only when it is older than the grace period *and* the owner is provably gone, and a holder only ever removes a lockfile carrying its own token.
- **Store isolation** — two stores open at once share no vault state, key cache, or password, and deleting a store clears its lockout counters and leaves no lockfile behind.
- **Context budget** — injection is capped by total characters, not just a memory count, so one oversized memory cannot crowd out the rest; an entry that does not fit is skipped instead of ending the pass.
- **Ranking integrity** — the project path is never indexed as searchable content, and field weights keep tag hits below text hits.
- **Encryption** — AES-256-GCM authentication rejects tampered ciphertext; locked stores never disclose contents; 5-attempt lockout that only counts failures from the interactive `memory_unlock` path. The derived-key cache is scoped per store file and cleared when the password changes or the store is deleted.
- **Command injection** — `image_read` spawns the helper with an argument array (no shell); flag-like, control-character, and oversized targets are rejected up front.
- **SSRF for image URLs** — URL hosts are DNS-resolved once and any private/loopback/link-local answer (including `169.254.169.254`) blocks the fetch. The vetted address is then **pinned**: the connection dials that IP directly, so a short-TTL record cannot answer `127.0.0.1` on a second lookup. Host name, `Host` header, TLS SNI and certificate verification all still use the original name, redirects re-screen and re-pin per hop, ports are allowlisted, and proxies are disabled so the pin cannot be bypassed.
- **SSRF for web listening** — `listen_analyze` resolves the hostname with DNS and blocks private, loopback, link-local, reserved, `.local`, `.internal`, and cloud-metadata addresses before any request is made. Only `http`/`https` protocols are allowed.
- **Web fetch limits** — response cap (5 MB full / 512 KB quick), one shared 30-second deadline across `robots.txt`, redirects and the page, a strict HTML content-type gate, and bounded decompression of `gzip`/`deflate`/`br` bodies.
- **No catastrophic regex backtracking** — `robots.txt` patterns are matched as globs with a linear scan rather than a regex (a `*`-heavy rule is a measured ReDoS otherwise, and capping the star count does not fix it), and HTML containers are walked with `indexOf` rather than `[\s\S]*?`, which is quadratic on unclosed tags.
- **robots.txt** — a named group beats the wildcard group, patterns support `*` and trailing `$`, `Allow` wins ties, and the file is fetched under its own short deadline with a fail-open default.
- **Prompt injection** — a `/listen` page's prose is never stored. Only facts *about* the page are saved, with newlines, markup, and invisible formatting characters (including RTL overrides) stripped. Injected memories are fenced, the fence delimiter is escaped so a memory cannot close it, and web-derived entries carry an explicit UNTRUSTED warning that survives tag updates.
- **No content leak** — refused file types and corrupt images report a safe message, never the file bytes.
- **Errors are values** — a failing store returns a readable tool result instead of throwing out of the tool and breaking the turn.
- **Permissions** — store files `0600`; store directories are `0700`, tightened on every write even if they already existed more permissively. Temp files are created with `mkstemp` or exclusive `0600` creation, never from a predictable name.

## Encryption and Password

The store is plaintext by default for compatibility. Ask OpenCode to unlock the store with a password:

```text
Unlock the memory store with my password.
```

> **Passing a password as a tool argument sends it to your model provider** and it is normally kept in the session transcript and logs. Nothing that protects your memories needs to travel through an LLM, so prefer one of the two options below. `sudo`-style interactive unlocking is kept for convenience, not because it is the safe path.

The safe options:

```json
{
  "plugin": [
    ["opencode-memory-extension", {
      "passwordFile": "~/.config/opencode/memory.pw",
      "autoInject": true
    }]
  ]
}
```

or the environment variable `OPENCODE_MEMORY_PASSWORD_FILE=~/.config/opencode/memory.pw` (also `OPENCODE_MEMORY_PASSWORD` for a raw secret). With either of these the store is unlocked at session start with no tool call at all, and the secret never enters the conversation. `passwordFile` refuses to proceed on non-Windows if the file is group- or world-readable.

`memory_unlock` also accepts `passwordFile` directly if you want the model to unlock on demand without ever seeing the secret. Two deliberate limits apply:

- A password file must be a regular file of at most 4096 bytes with mode `0600` on non-Windows systems. Every failure reports the same message, so the tool cannot be used to probe whether an arbitrary path exists or what its permissions are.
- Encrypting a store that is not encrypted yet, using a password file, requires an explicit `confirm: true`. Without it the tool only unlocks an already-encrypted store, so pointing it at a file cannot silently re-key your memories.

An unusable `passwordFile` in the plugin config never prevents the plugin from loading. The store comes up locked and the reason is reported in the session, rather than every OpenMind tool disappearing.

On a new store this sets the password and encrypts it; on an existing plaintext store it migrates the contents to the encrypted format in place.

- Encrypted files start with the `OPENMIND_ENC_V4` header, then an `argon2id,m=<M>,t=<T>,p=<P>` line recording the key-derivation parameters used for that file, then `salt:iv:authTag:ciphertext` (AES-256-GCM, keyed by Argon2id). Recording the parameters means a future KDF change never invalidates an existing store. Older `OPENMIND_ENC_V3` files (scrypt) and `OPENMIND_ENC_V2` files (weaker scrypt) are still readable and are transparently re-keyed to Argon2id on the next successful unlock.
- Wrong passwords are counted. After 5 failed attempts, access is locked for 5 minutes. `memory_unlock` reports the number of attempts remaining. Only the interactive unlock counts as an attempt: an ambient `OPENCODE_MEMORY_PASSWORD` that fails to decrypt does not burn the budget.
- While locked, read and write tools answer with instructions to run `memory_unlock` instead of exposing data.

To avoid typing the password each session, set it once in the environment or plugin config:

```bash
export OPENCODE_MEMORY_PASSWORD="your-password"
```

Or in the plugin config:

```json
{
  "plugin": [
    ["opencode-memory-extension", {
      "password": "your-password",
      "autoInject": true,
      "injectLimit": 8
    }]
  ]
}
```

To keep the password out of the config file entirely, point at a `0600` file:

```json
{
  "plugin": [
    ["opencode-memory-extension", {
      "passwordFile": "~/.config/opencode/memory.pw",
      "autoInject": true
    }]
  ]
}
```

`passwordFile` (or `OPENCODE_MEMORY_PASSWORD_FILE`) reads the password from disk and refuses to proceed if the file is group- or world-readable on non-Windows systems. Note: the password is kept in memory for the life of the OpenCode process, and its SHA-256 (never the password itself) is used as the derived-key cache key, which is scoped per store file and dropped when the password changes or the store is deleted. It is never written to the store.

`password` (inline, in config or passed to `memory_unlock`) is supported but see the warning above.

## Scopes

- `project`: the only scope. A memory belongs to the worktree it was saved in and is visible only in that project.

There is deliberately no `global` or `session` scope. Only project-scoped memories are stored; legacy global or session records created by earlier versions are ignored and never surfaced to a project. They are not lost, though — `memory_export` with `scope: "all"` includes them, and `memory_reassign` can adopt them into the current worktree.

### Session-scoped project identity (v6.3.3)

By default the OpenCode plugin instance pins the project it was created against, so a session that OpenCode later moves to another checkout still resolves to the original project.

Opt in with the plugin option:

```jsonc
{
  "plugins": [
    { "type": "local", "path": "/path/to/opencode-memory", "options": { "useSessionProject": true } }
  ]
}
```

With `useSessionProject: true`, the project key is resolved from the session's own project (its OpenCode id when available, else a stable path identity for the session directory) instead of the instance project. Recall, list, update, forget, prune, and injection all follow the same resolution.

### Moving or renaming a project

With **stable project identity** (v6.3), a memory no longer records a raw path that can go stale: the project key is a stable identity (`op:<opencode-project-id>` when the instance knows it, else a `pid:<sha256-of-realpath-prefix>` derived from the canonicalized path), with aliases tracked in the store so a rename or move keeps the memories.

Before v6.3 the memory recorded the absolute worktree path it was saved under, and rename/move made it **stranded** (invisible to recall/list/update/forget/prune until `memory_reassign` adopted it). `memory_reassign` remains the recovery path, and now also resolves short ids.

```text
Show me any stranded OpenMind memories.
Reassign all stranded memories to this project.
```

It lists candidates without changing anything, then rebinds them to the current worktree on confirmation. After that they behave like any other project memory.

Two rules keep this from becoming a cross-project takeover:

- **Orphans (bulk).** A memory is an orphan only when its recorded project directory *no longer exists* — that project is gone, so its memories can be recovered in bulk. Legacy records with no project at all count as orphans too, and adopting one turns it into an ordinary project-scoped memory.
- **Live projects (explicit only).** A memory whose project directory still exists belongs to a live project. It is never listed as an orphan and never moved by a blanket confirm. To move one deliberately, pass `includeForeign: true` to review it and then name its id: `memory_reassign({ ids: ["<id>"], confirm: true })`.

If you open the same project from several paths on purpose, set `namespace` (or `OPENCODE_MEMORY_NAMESPACE`) instead. That makes every path map to one shared project key:

```json
{
  "plugin": [
    ["opencode-memory-extension", {
      "namespace": "my-monorepo",
      "autoInject": true
    }]
  ]
}
```

Namespace changes the stored key format to `ns:<name>`; memories saved before the change are not migrated automatically.

## Backup and restore

`memory_export` writes JSON to the tool output, so the simplest backup is to save that output. Restore it with `memory_import`:

```text
Save this export to ~/openmind-backup.json
Import ~/openmind-backup.json into this project
```

The import is a dry run unless you pass `confirm: true`, and it reports exactly what it would write:

- **Bounded.** The payload is capped at 8 MB and 5000 entries per call; an oversized payload is refused rather than silently truncated.
- **Re-sanitized.** Every entry goes back through the same validation and caps as a fresh write (8,000-char text, 2,000-char source, 50 tags of 64 chars).
- **Project-scoped.** Entries recorded against a different project are refused by default. Pass `reassignToCurrent: true` to adopt them into the current worktree deliberately.
- **Collision policy.** `onConflict` is `skip` (default), `overwrite`, or `new-id`. `overwrite` may only replace a record this project owns; a foreign id is always given a fresh id, so an import can never delete or take over another project's memory.
- **Re-sanitized fields.** Text (8,000), source (2,000) and tags (50 × 64) are capped; control characters, bidi overrides and structural brackets are stripped from tags and timestamps, so an imported tag or date cannot forge a line that looks like another project's memory.
- **Marked untrusted.** Imported entries get the `imported` tag, which is sticky through `memory_update` and makes the injection block frame them as untrusted quoted data, exactly like `/listen` content. This is a framing aid, not a sandbox: the same text saved through `memory_remember` is treated as ordinary user data.

- **Bounded.** The export is bounded the same way the import is: `maxEntries` (default 200, cap 1000) caps how many memories are returned, and `maxChars` (default 32000, cap 2000000) caps the serialized JSON. An oversized export is truncated with `truncated: true` plus a `total` count, instead of dumping the whole store into one tool result.

`memory_stats` is the quickest way to check the result: it reports the store path, size, encryption state, and how many memories are visible here versus stranded under another path.

## Injection budget

Saved memories are injected into the system prompt on every turn. Three settings control how much:

- `injectLimit` (default 8, max 25): how many memories are injected.
- `injectMaxChars` (default 4000, max 40000): hard cap on total characters injected per turn.
- `injectItemMaxChars` (default 400): per-memory clip applied before the budget is spent.

Each memory is clipped to `injectItemMaxChars` before the budget is spent, so several short preferences always beat one long note. With the defaults an 8000-character memory contributes 400 characters instead of 8000. A memory that still does not fit is skipped, and the remaining budget is offered to the memories after it.

Selection order is pinned first, then relevance to the current user message (keyword overlap, stemmed both sides), then most recently updated. Without the relevance step the same fixed set would be injected on every turn forever.

Whenever at least one memory was considered, one line is appended *outside* the memory fence:

```
[OpenMind: injected 2 of 5 saved memories for ~/project, 3 not shown (budget).]
```

It is plain system text, not quoted memory content, so it cannot be used to smuggle anything into the fence. It exists because a silent injection failure is indistinguishable from an empty store: a full budget, a dropped set and nothing saved all used to look the same from the outside. A project with no saved memories stays silent. Turn it off with `"injectionFooter": false` or `OPENMIND_INJECTION_FOOTER=0`.

## Storage

### File format

The store is JSONL. Its first line is a version marker (`{"openmind":6}`), followed by one JSON record per line. Encrypted stores wrap the same envelope in the ciphertext instead, so a reader always knows the format before parsing entries.

Upgrades happen automatically and in place: a v5 plaintext store gains the marker on its next write, a v5 encrypted store is upgraded on the first successful unlock, and the legacy v2 key-derivation format is migrated on load. `memory_stats` reports the current format and any pending migrations.

A store written by a *newer* plugin is refused rather than parsed: every tool returns a short "newer format" message, and the file is left byte-identical. Best-effort parsing of an unknown format would drop fields and then save the truncated result, which is how memory gets silently destroyed by a downgrade.

Default memory file locations:

- Linux: `$XDG_DATA_HOME/opencode-memory/memories.jsonl`, or `~/.local/share/opencode-memory/memories.jsonl`
- Windows: `%APPDATA%\opencode-memory\memories.jsonl`
- macOS: `~/.local/share/opencode-memory/memories.jsonl`

You can override the directory with `OPENCODE_MEMORY_DIR`:

Linux/macOS:

```bash
export OPENCODE_MEMORY_DIR="$HOME/.opencode-memory"
```

Windows PowerShell:

```powershell
$env:OPENCODE_MEMORY_DIR = "$env:USERPROFILE\.opencode-memory"
```

Or set it in plugin config:

```json
{
  "plugin": [
    ["opencode-memory-extension", {
      "directory": "~/.opencode-memory",
      "autoInject": true,
      "injectLimit": 8
    }]
  ]
}
```

## Examples

Ask OpenCode:

```text
Remember for this project that I prefer concise final answers.
Remember for this project that tests should be run with npm test.
What do you remember about this project?
Search my memories for "tests" but exclude anything about Windows.
Forget memory 4dbf8c53-...
Delete all memories tagged temporary.
Delete all OpenMind memory and its storage file.
```

## Architecture

OpenMind is a single-file plugin (`index.js`) that default-exports an OpenCode V2 definition (`{ id, setup }`) and registers its tools through `ctx.tool.transform`, injects memories through `ctx.session.hook("context")`, and exports `OPENCODE_MEMORY_FILE`/`OPENCODE_MEMORY_PROJECT` through `ctx.shell.hook("create.before")`. The historical V1 factory (`MemoryPlugin`) is kept as the internal core so the test suite can drive the same logic directly. A `lib/imgread.py` helper does the image/PDF/OCR work and is spawned with an argument array (no shell). [ARCHITECTURE.md](./ARCHITECTURE.md) covers the full design: storage and encryption format, cross-process locking, BM25 ranking and the injection budget, and the network-I/O guards shared by `listen_analyze` and `image_read`.

## Development

```bash
npm install
npm test
npm pack
```

`npm test` runs ESLint and a syntax check; the image helper needs `python3` with Pillow for resize/attachment, and uses `tesseract` plus a PDF rasterizer (`pdftoppm`/`mutool`/`gs`) when they are installed. `npm pack` creates a `.tgz` package that can be shared or published. Do not commit `node_modules/`, generated `.tgz` files, or `.env`; all are already ignored by `.gitignore`. The image helper lives in `lib/imgread.py` and is referenced relative to the plugin location, so it works in any clean clone without absolute paths.

`install.mjs` accepts `--commands global` (default), `--commands project`, or `--commands none` to control where the slash commands go.
