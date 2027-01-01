# OpenMind v6 — audit findings and improvement backlog

Audit target: `openmind-v5@5.2.0` (`index.js`, 2879 lines), commit `7509899`.
Method: source read of the whole plugin + empirical reproduction with throwaway harnesses.
Every "REPRODUCED" claim below has a runnable case; `npm test` (12 suites) passes on
the current tree, i.e. none of these are caught by the existing suite.

---



## Status (as of 7.7.0)

**Shipped in 6.0.0 — P0 #1, #2, #3, #4, #5 and #20.** All five correctness bugs are
fixed and each one is pinned by a regression test, so a reintroduction is caught before release.

| Item | Fix |
|---|---|
| #1 injection key mismatch | The tool path and the injection path now resolve the project key through one helper, so a memory written by the tools is injected back. Corrected root cause: the plugin instance is loaded *per location*, and that location is the **project** the instance serves, not necessarily the session's directory. |
| #2 sanitizer bypass | Dedupe updates, `memory_update` and `memory_reassign` all rebuild the record through `sanitizeEntry`. |
| #3 negation-only recall | A query with no positive terms filters by exclusion and ranks by pinned/recency. |
| #4 reassign mislabels live projects | Orphans are inferred from a *missing project directory*, not from path difference. A live project's memories are never taken by a bulk rebind; one can only be moved by naming its id explicitly. |
| #5 dead `global` scope | Legacy globals are counted separately and returned by `memory_export { scope: "all" }`, and `memory_reassign` adopts them into the current project. |
| #20 test gaps | The regression suite covers (a) save-then-inject across directories, (b) source/tag caps through dedupe and update, (c) negative-only queries, (d) reassign ownership, (e) global-scope visibility, plus moved-session isolation and preview/confirm consistency. |

**Behaviour changes worth knowing (breaking):**

- `memory_reassign` previews and confirms share one selection, so `metadata.count`
  always describes what the matching `confirm` would move. A preview that names
  `ids` now reports the selected count instead of the whole orphan set.
- `includeForeign` renders only an id, the owning project and a ≤120-character
  excerpt, capped at 25 items. It is a review aid, not a content dump.
- `memory_export { scope: "all" }` is still a full-store dump, but it now carries a
  `scope` and a cross-project `warning` field. It is a recovery/diagnostic escape
  hatch, not the normal migration path.

**Shipped in 6.1.0 — P1 #6 (`memory_import`) and P3 #17, plus features the audit
implied but did not list.** (#18, injection transparency, landed in 6.2.0.) All four are agent-facing: they
answer "what do I actually have in memory, and how do I get it back?".

| Feature | Tool | Why it matters |
|---|---|---|
| Store inventory | `memory_stats` | Path, size, encryption state, total/visible/pinned/stranded counts, oldest and newest visible memory, tag histogram. Distinguishes an empty store from a locked one from memories stranded under a stale path, without printing another project's path. |
| Tag inventory | `memory_tags` | The vocabulary, with counts, most frequent first. Makes `memory_recall({tags})` usable without guessing tag names. |
| Time windows | `last` / `after` / `before` on `memory_recall` and `memory_list` | "What did I decide last week?" An unparseable bound is an error, never a silently ignored filter (a silently dropped window returns the whole store and looks like a success). |
| Import / restore | `memory_import` | The inverse of `memory_export`, and the only supported way to restore a backup. Dry-run by default; 8 MB / 5000-entry caps; everything re-sanitized; project-scoped by default. |

Two security decisions in this release are worth recording:

- **`onConflict: "overwrite"` may only replace a record this project owns.** The
  first implementation keyed replacement off the payload's own `project` field,
  which is attacker-controlled; importing one crafted entry with another
  project's id deleted that project's memory. Found by red-team review during
  this release, reproduced, fixed, and pinned by two regression tests. Foreign
  ids are now always given a fresh id.
- **Imported text is untrusted text.** It gets an `imported` tag, and the
  injection fence now treats `imported` like `listen`: sticky through
  `memory_update`, and framed as quoted data the model must not obey.
- **Inline fields are sanitized, not just capped.** An independent red-team pass
  found that `tags` and `createdAt`/`updatedAt` were the only import fields
  rendered inline that were still stored verbatim, so a newline in either one
  forged an extra line that looked like a memory owned by another project
  (`- <uuid> [admin] pinned (project=/root/...)`) — the id-token rule protected
  only ids. Tags and timestamps now have control characters, bidi overrides and
  structural brackets/parentheses stripped, timestamps must parse and fit in 40
  characters, and ids are rendered through the same cleaner. `pinned` must be a
  real boolean.
- **Import cannot create a global record.** A global belongs to no project, is
  invisible everywhere, and is the one record kind another project's
  `memory_reassign` adopts *in bulk*. Accepting one from a payload was therefore
  a way to plant text a different worktree later picks up. Globals are re-homed
  into the importing project, which is also the only way they become reachable.
- **The file-read error is singular.** Directory, missing, unreadable and
  oversized all return the same message with no real size, so `file` cannot be
  used as a filesystem or file-size oracle. `memory_stats` no longer uses
  `Math.min(...stamps)`, which threw a `RangeError` on stores above roughly
  125k entries — i.e. exactly when the tool becomes useful.

`@opencode-ai/plugin` also moved from `dependencies` to `devDependencies`. It was
never imported by `index.js`, but it transitively pinned vulnerable `toml`/`zod`
versions into every user install; `npm audit --omit=dev` is now clean, and
`npm install --omit=dev` installs nothing at all.

**Open follow-ups (not in 6.0.0):**
1. **Stable project identity (#7) — shipped in 6.3.0.** The project key is now a
   stable identity (`op:<opencode-project-id>` or `pid:<sha256-of-canonicalized-path>`)
   with rename/move aliases tracked per store, instead of a raw absolute path.
2. **Export size cap — shipped in 6.3.2.** `memory_export` is now bounded by
   `maxEntries` (default 200, cap 1000) and `maxChars` (default 32000, cap 2000000);
   truncated exports report `truncated` and `total`. Import was already capped
   (8 MB / 5000 entries); export now gets the same context-protection.
3. **Cross-project visibility.** `memory_export { scope: "all" }` plus an explicit-id
   `memory_reassign` is, together, a two-call primitive for moving another project's
   memory. That is inherent to having any cross-project recovery path; the wording
   now says so instead of claiming it is impossible. A capability model (per-project
   opt-in for cross-project reads) would close it properly.
4. **Namespace orphan recovery.** In namespace mode (`ns:team`) no record looks like
   a filesystem path, so every foreign record is classified live and bulk recovery
   finds nothing. Needs its own notion of "the namespace no longer exists".
5. **`useSessionProject` is not configurable — shipped in 6.3.3.** The option is now
   documented and implemented: with `useSessionProject: true` the session's project
   wins over the instance project.
6. **Injection transparency, store versioning and the index** are no longer
   open: they shipped in 6.2.0 (below).

**Shipped in 6.2.0 — P2 #16 (store format + migrations), #18 (injection
transparency) and #12 (search index).** This release is about making the store
inspectable and recall cheaper without changing a single ranking result.

**Shipped in 6.3.0 — #7 (stable project identity) plus the accessibility sweep.**
The highest-value remaining correctness item closed: the project key is no
longer a raw absolute path that goes stale on rename/move.

| Feature | Where | Why it matters |
|---|---|---|
| Stable project identity | `resolveProjectKey`, `stablePathIdentity`, `IDENTITY_FILE` | The key is `op:<opencode-project-id>` when the instance knows it, else `pid:<sha256(realpath)[:24]>`, with aliases tracked per store. Renames/moves keep memories because the identity is path-derived and aliased; legacy raw-path stores are read through the alias map on next write. |
| Short ids + scope labels | `shortId`, `scopeLabel` | Lists/recall/results show short ids and scope labels; mutators accept full or short ids. |
| Slash commands + help tools | `commands/`, `memory_help`, `memory_inspect` | `/remember`, `/recall`, `/forget`, `/stats` plus agent-facing cheat sheet and single-memory inspection. |
| Versioned store | `index.js` (`STORE_VERSION`, `packStoreBody`, `STORE_MIGRATIONS`) | The JSONL format is now self-describing: a plaintext marker line, or an `entries` envelope inside the ciphertext. A reader can tell "current", "older but upgradeable" and "written by a newer plugin" apart *before* it parses entries. |
| Migration ladder | `pendingStoreMigrations`, `upgradeVault` | v5 plaintext, v5 encrypted and legacy-v2-KDF files all upgrade on load/next write, and `memory_stats` reports what is pending. Each step is one named function, so the next format bump does not become a rewrite. |
| Future-version refusal | `storeRefusal` at every guard site | A store that declares a version this build does not know is left **byte-identical** — no read, no write, no migration. The alternative (best-effort parsing) silently drops fields and then saves the truncated result. |
| Injection footer | `memoryFooter`, `injectionFooter` option | One line, outside the memory fence: `[OpenMind: injected 2 of 5 saved memories for ~/project, 3 not shown (budget).]` It distinguishes "nothing saved", "everything dropped" and "injected" instead of showing silence for all three. Emitted only when something was considered, and only when `considered > 0`. |
| Search index | `buildMemoryIndex`, `bm25WithIndex`, `ensureIndex` | Token bags and a term → entries postings map, built once per store version and dropped by `saveVault` (and by the plaintext append shortcut). Prefix expansion becomes a binary search; scoring touches only documents that contain a query expansion. `memory_stats` reports `indexDocs` / `indexTerms`. |

**Shipped in 6.3.1 — agent usability sweep.** Short ids are now honored by every
mutating tool (`memory_update`, `memory_forget`, `memory_prune` resolve through the
shared `resolveMemoryId` before touching the vault), and a new `memory_upload` tool
turns a readable file (image/PDF via OCR, or any text file) into a saved project memory,
framed as untrusted data like web-derived text.

---

**Shipped in 6.4.0 — KDF upgrade: scrypt → Argon2id.** The encrypted-store KDF
moved from scrypt (`n=2^17, r=8, p=1`, format v3) to Argon2id (`m=64 MiB, t=3, p=1`,
format v4). The new format carries the Argon2id parameters in its header, and a
store written by the scrypt tier is transparently re-keyed to Argon2id on the next
successful unlock, so existing users keep working with no action.

**Shipped in 6.4.1 — stats KDF reporting.** `memory_stats` now reports the active
key-derivation function (Argon2id or scrypt, `none` for plaintext) and whether a KDF
upgrade is pending, closing the diagnostics gap the re-key left behind.

**Shipped in 6.4.2 — security hardening.** Post-red-team patch: the Argon2id header
parser now clamps `m`/`t`/`p` to absolute bounds (fixing an unbounded-derivation and a
unit error that would have broken the next legitimate KDF bump), and the unlock path no
longer treats re-key write I/O failures as wrong-password outcomes.

**Shipped in 6.5.0 — semantic / hybrid recall.** `memory_recall` gained the `mode`
argument (`keyword` default, `semantic`, `hybrid`). Semantic ranking embeds query and
candidate texts with the local Xenova MiniLM feature-extractor behind a lazy, in-process
backend; hybrid mode fuses the embedding ranking with the BM25 ranking via reciprocal
rank fusion. Without a reachable embedder the tool reports unavailability rather than
degrading silently.

**Shipped in 6.7.0 — security audit gate.** SAST (Bandit on `lib/`, ESLint + syntax),
DAST/VAPT (security / vapt / vapt2 / dast suites) and the full local suite sweep all
pass on the v6.6.0 tree; no patches were required. Released behind a green security
gate.

**Shipped in 7.0.0 — feature release: listen cache, agent scope, dedupe.** All three
backlog features closed: `listen_analyze` gained a bounded per-URL result cache
(depth-aware hits, cached results flagged, no re-fetch on repeat), memories became
agent-namespaced when the saving context names an agent (P1 #9), and near-duplicate
merging now also accepts stemmed token overlap (v7.0 consolidation).

**Shipped in 7.0.1 — patch: CI build fix.** The CI `Load check` failed on Node 22
(`node:crypto` has no `argon2` export; the plugin requires Node >= 24 since the v6.4
Argon2id KDF), and the package lockfile had drifted behind the version bumps. CI matrix
moved to Node 24 and the lockfile was resynced; release tooling now ships behind a green
build.

**Shipped in 7.2.0 — listen content-hash dedupe.** The `listen_analyze` permanent-save
path now skips the write when an existing visible memory already carries the same
content digest as the freshly built summary (P3 #19 tail), complementing the v7.0.0
bounded per-URL cache with store-level content-hash dedupe.

**Shipped in 7.3.0 — memory_stats project breakdown.** `memory_stats` now reports the
per-project breakdown of the visible memories (`projects (visible): <project>=<count>`)
alongside the existing counts and timestamps (P1 #8 tail).

**Shipped in 7.4.0 — per-workspace scope.** `memory_remember` now honours the
`scope` argument (`project` default, `global`, or `workspace`) instead of silently
falling back to project scope; `workspace`-scoped memories are bound to the workspace
they were saved under and stay invisible to other workspaces (P1 #9 tail).

**Shipped in 7.5.0 — per-project bytes.** `memory_stats` now reports the total
bytes of the visible memories grouped per project (`projects bytes (visible): <size>`),
completing the P1 #8 stats tail (entry count, bytes, project breakdown, oldest/newest).

**Shipped in 7.5.2 — listen cache eviction.** `listen_analyze` now evicts the
oldest bounded-cache entry on overflow instead of clearing the whole cache, so a
long-running session keeps its most recent analyses rather than starting from an
empty cache on every overflow (P3 #19 follow-up).

**Shipped in 7.5.3 — task/challenge isolation.** Every injected memory block now
carries a scope guardrail (bind an entry to the task it was saved for, ask which
files belong to which task when unclear, never reuse a hint across tasks), and
`memory_recall` / `memory_list` warn when results mix project- and workspace-scoped
entries, which may belong to different tasks.

**Shipped in 7.5.4 — explicit task/challenge labels.** `memory_remember` accepts a
`task` label (max 64 chars), stored on the entry and shown in recall, list and
injection output (`task:<name>`); `memory_recall {task}` filters to one task. This
turns the v7.5.3 isolation guidance into a durable, filterable field.

**Shipped in 7.5.5 — task label lifecycle.** `memory_update {task}` can fix or clear
a label (empty string clears), `memory_list {task}` filters by label, and
`memory_stats` reports a per-task breakdown including the untagged remainder.

**Shipped in 7.5.6 — task-scoped archive and cleanup.** `memory_export {task}`
exports only one task's memories (payload records the filter; works with
`scope: "all"` to archive a task across projects), and `memory_prune {task}`
deletes one task's memories after the usual preview/confirm gate. Label a
challenge, archive it, then delete it in one call.

**Shipped in 7.5.7 — scope filter for recall and list.** `memory_recall {scope}`
and `memory_list {scope}` accept `project|global|workspace`, so a session can
narrow to workspace-scoped (per-challenge) memories without mixing in project
facts. Visibility rules still apply: a global memory is never surfaced to a
project-scoped reader.

**Shipped in 7.5.8 — scope-aware prune and stats.** `memory_prune {scope}` narrows
deletion to one memory scope (and acts as a selector on its own for "delete all
visible workspace memories"); `scope` is an AND constraint when combined with
other selectors. `memory_stats` now reports a per-scope breakdown (visible).

**Shipped in 7.5.9 — task/scope-aware dedupe.** `memory_remember` no longer
merges a near-identical memory across different explicit task labels or different
scopes. The same text can be a valid fact in two challenges; cross-task merges
previously collapsed/relabeled them. Same-task (or unlabeled-compatible) dedupe
is unchanged.

**Shipped in 7.5.10 — memory-scope filter for export.** `memory_export` accepts
`memoryScope` (`project|workspace|global`) to export only one memory scope. Named
`memoryScope` to avoid collision with export `scope` (visible|all visibility
breadth). Composes with `task`.

**Shipped in 7.5.11 — scope lifecycle via `memory_update`.** `memory_update`
accepts `scope: "project"|"workspace"` to move a visible memory between project
and workspace scopes (setting/clearing the workspace owner), without delete +
re-save. `scope: "global"` is refused so a memory cannot silently vanish from
the caller's project view.

**Shipped in 7.5.12 — filtered tag views and filter-aware empty states.**
`memory_tags` accepts `task` and `scope` filters (same vocabulary as recall/list).
`memory_recall`, `memory_list`, and `memory_tags` report the active task/scope
filters when they return no matches, so an over-narrow filter is obvious.

**Shipped in 7.5.13 — task override on import.** `memory_import` accepts `task`
to relabel every imported entry for one challenge (overriding the label in the
payload), applied after ownership checks so it cannot affect where a record
lands. Preview and metadata report the override.

**Shipped in 7.6.0 — time-to-live for temporary memories.** `memory_remember`
and `memory_update` accept `expires` (a future duration such as `30m`, `12h`,
`7d`, or an ISO date/epoch), stored as an absolute ISO `expiresAt` timestamp.
Expired entries stay owned by the project (so export/import still back them up)
but are hidden from `memory_recall`, `memory_list`, `memory_tags`, `memory_stats`
active counts, and injection; stats reports `expired` and points to
`memory_prune {expired:true}` for preview/confirmed cleanup. `expires` composes
with `task`/`scope` selectors as an AND constraint.

**Shipped in 7.7.0 — pinned filters and time-window pruning.** `memory_recall`
and `memory_list` accept `pinned: true|false` as a hard filter, composable with
`task`, `scope`, and time windows, and reported in filter-aware empty states.
`memory_prune` accepts `last`/`after`/`before` using the same window semantics as
recall/list: standalone to sweep by recency, or as an AND constraint alongside
`task`/`scope`/`expired`/text selectors, always behind the preview/confirm gate.

---

**Shipped in 6.3.3 — session-scoped project identity.** The plugin now accepts a
`useSessionProject` option that makes the session's own project win over the
plugin instance's pinned project.

---

**Shipped in 6.3.2 — export cap.** `memory_export` is now bounded in output size,
closing the last open context-exhaustion follow-up from the audit: with a large store
the export used to be unbounded while import was already capped.

- `memory_export { maxEntries }` — default 200 entries, hard cap 1000; an export over
  that returns the first N and reports `truncated: true` with `total`.
- `memory_export { maxChars }` — default 32000 serialized characters, hard cap 2000000;
  entries are dropped from the tail until the payload fits.
- A truncated export reports `truncated` and `total` in both the payload and the tool
  metadata, so an agent can ask for a bigger window instead of silently losing data.

---

### #12 was implemented without SQLite, deliberately

The roadmap said "SQLite/FTS5". The released design is an in-memory inverted
index, because FTS5 was the wrong tool for this store:

- **It would leak plaintext.** An index has to be readable to be useful, so an
  on-disk index next to an encrypted store would contain the memory text in the
  clear. Putting the index inside the ciphertext means re-encrypting and rewriting
  the entire index on every single save — worse than the scan it replaces.
- **It adds a corruption path to the one file that must not corrupt.** A stale or
  half-written index is a new failure mode with a new recovery story, for a store
  whose worst case is "the user's memories are gone". The in-memory index cannot
  outlive the data it describes.
- **`node:sqlite` is experimental and version-gated**, so the plugin's only real
  dependency would become the Node build the user happens to run.
- **The ranking is not plain BM25.** This code indexes each token verbatim *and*
  stemmed, weights text/tags/source differently, and scores against the
  *filtered* subset (tag/window/visibility filters first, so `n`, `avgLen` and
  `df` are subset-relative). FTS5's `bm25()` would silently change results.

The index keeps the observable contract exactly: `bm25Documents` is retained as
the reference implementation, `bm25WithIndex` narrows which documents are scored
(never how they are scored), and the differential test asserts identical entries,
order and scores across 400+ generated queries. Stores above `INDEX_MAX_DOCS`
fall back to the scanner rather than doubling their memory footprint.

---

## P0 — Correctness bugs (all reproduced)

### 1. Injection is keyed to the plugin directory, not the session directory — memories are saved but never injected

This is the headline defect: the product's core promise ("remember across sessions")
silently does not work in OpenCode V2.

- Tool write path: `index.js:2822` resolves the session's real directory via
  `directoryFor(toolCtx.sessionID)` → `ctx.session.get({sessionID})` (`index.js:2801-2813`),
  and keys the memory with it.
- Injection path: `index.js:2757-2761` builds the context from the *plugin's* load
  location (`_input.directory` / `_input.worktree`) — the directory the plugin was
  loaded from, not the directory the session is in.

Memory and injection therefore key on two different paths. `experimental.chat.system.transform`
only receives `{sessionID, model}` (confirmed in `@opencode-ai/plugin` `index.d.ts:265-270`),
so the session directory must be resolved through `ctx.session.get()` — exactly what the
tool path already does.

Reproduced: a memory saved with a session directory different from the plugin's
load directory produces `INJECTED SYSTEM BLOCKS: []`. Passing `directory` on the
transform input does not help — the handler never reads it.

Fix: resolve the session directory in the V2 `context` hook and thread it into the
transform handler; add a regression test that uses two different directories.

### 2. `sanitizeEntry` is bypassed on two write paths

`sanitizeEntry` (`index.js:1216-1239`) is the single place that enforces
`text ≤ 8000`, `source ≤ 2000`, `tags ≤ 50 × 64`. Two paths mutate entries directly:

- `saveMemory` dedupe branch, `index.js:2097-2104` — assigns `existing.text/tags/source`
  raw. Reproduced: `source` of 5000 chars and a 200-char tag persisted verbatim.
- `memory_update`, `index.js:2205` — `memory.source = args.source?.trim() || null`,
  no 2000-char cap. Reproduced: 5000-char source persisted.

A 64-char tag is a plausible prompt-injection carrier, and `source` is rendered at
injection time, so both are attacker-influenced surfaces.

Fix: run every mutation through `sanitizeEntry` (re-derive the entry, don't patch fields),
or apply the caps at the point of assignment.

### 3. A query made only of negated terms returns nothing

`filterMemories`, `index.js:1587-1638`: when `positive.length === 0` and
`negative.length > 0`, the query falls through to the BM25 branch with an empty token
list, every score is `0`, and the `.filter(doc => doc.score > 0)` at line 1627 discards
everything. Reproduced: `query: "-windows"` → `"No matching memories found."`

Negation is documented as a first-class feature in the tool description
(`index.js:2221`: "Prefix a token with `-` to exclude memories containing it").

Fix: when there are no positive terms, filter by exclusion alone and rank by
pinned/recency.

### 4. `memory_reassign` labels live memories of *other* projects as orphans

Orphan predicate, `index.js:2486-2488`:
`memory.scope !== "global" && memory.project && memory.project !== current`.
"Orphan" is inferred purely from *path difference*, so every memory belonging to a
different project is presented as an orphan and offered for rebinding. Reproduced: a
memory written in project B is listed as orphaned when called from project A.

With `confirm: true` this is a cross-project takeover primitive: a project can absorb
another project's memories. The tool's own description claims orphans are records
"that no longer matches the worktree you are in" — which is indistinguishable from
"belongs to a different project".

Fix: distinguish *moved* from *foreign*. Requires a stable project identity
(see P2 #4) — a path hash alone cannot answer it. Until then, the tool must not
present foreign-project memories as orphans.

### 5. `scope: "global"` is a dead scope

- `visibleToProject` (`index.js:1436-1439`) returns `false` for `scope === "global"`,
  so global records are invisible to every project.
- `memory_export` with `scope: "all"` filters `memory.scope !== "global"`
  (`index.js:2537`), so they are not exported either.
- `memory_reassign` skips them (`index.js:2487`).
- `memory_remember` accepts a `scope` argument, ignores it, and stores
  `scope: "project"` (`index.js:2115`), printing a note that it was downgraded.

Legacy `scope: "global"` records are stored, invisible, and unexportable. Reproduced:
a legacy global record does not appear in `memory_list` nor in `memory_export scope=all`.

Fix: either implement global scope (visible to every project, never deleted by a
project-scoped prune) or remove the argument and migrate legacy records to project
scope. Right now the API promises a scope that does not exist.

---

## P1 — API / correctness-of-design gaps

6. **No import/restore path.** `memory_export` exists (`index.js:2524`); there is no
   `memory_import`. A user who clears the store has no supported way to restore an
   export — and `memory_delete_store` is one confirmed call away. Add `memory_import`
   (file or inline JSON, dry-run by default, per-entry id collision policy, runs
   `sanitizeEntry` on everything it reads).

7. **No stable project identity.** Project scope is a raw absolute path
   (`makeProjectKey`, `index.js:1420-1426`). Renaming or moving a project orphans
   every memory; opening the same repo from a different path creates a second
   invisible memory space. This is the root cause of #4. Use a stable id (git
   common-dir hash / worktree id) with the path kept as a display hint.

8. **Unbounded store growth.** No entry-count cap, no TTL, no aging. Every
   `memory_remember` appends forever; `memory_recall` scores the entire history on
   every query. Add a soft cap with eviction of least-useful, least-recent entries,
   plus a `memory_stats` tool (entry count, bytes, project breakdown, oldest/newest).

9. **No per-agent or per-workspace scope.** `memory_remember` receives
   `context.agent` but ignores it. Global and agent-specific preferences are
   common enough to warrant first-class scopes (see #5).

10. **`memory_remember` silently ignores `scope`.** Either honour it or remove it
    from the schema — a silently-ignored argument is worse than a missing one.

11. **Query surface is lexical only.** BM25 over a hand-rolled stemmer is decent but
    cannot answer "what did I decide about auth?" when the memory says "login
    strategy". No fuzzy/near-duplicate clustering beyond `isDuplicate`, no
    date/temporal filters, no "recently changed" filter.

---

## P2 — v6 headline features (environment-verified)

### 12. Replace hand-rolled BM25 with a real full-text index: `node:sqlite` + FTS5

The current implementation re-tokenizes and re-scores the entire store on every
recall (`bm25Documents`, `index.js:1524-1585`), builds the vocabulary by scanning
every term in the corpus, and does fuzzy expansion with an O(|vocab|) prefix/edit-distance
scan per query term.

`node:sqlite` is available on this host and fully featured — verified on Node v24.21.0:
`DatabaseSync` present, **FTS5**, **trigram tokenizer**, and **json1** all working.
FTS5 gives: a real inverted index (no full-corpus rescan), prefix queries
(`token*`), BM25 ranking built in, `trigram` for substring/fuzzy matching,
`snippet()`/`highlight()` for previews, and `json1` for querying structured columns
(tags, scope, pinned) inside the index.

Plan: keep the JSONL store as the source of truth (portability + existing backup
story) and maintain a derived SQLite FTS index rebuilt from it, or migrate to a
SQLite primary store with a JSONL export path. Must handle: index corruption →
rebuild from JSONL; lock contention with the existing file lock; encrypted stores
(plaintext index on disk would leak memory text — index must live inside the
encrypted container or be rebuilt in a temp file and deleted).

### 13. Semantic / hybrid recall — **shipped in v6.5.0**

Started: the recall tool now accepts a `mode` (`keyword` default, `semantic`,
`hybrid`), ranks through a local embedding seam (`embedTexts` / `setSemanticEmbedder`),
computes cosine similarity, and fuses the embedding ranking with the BM25 ranking
via reciprocal rank fusion (`reciprocalRankFusion`) for hybrid mode.

Remaining for the milestone: wire the actual local embedding model behind the seam,
then ship. Keyword behaviour is unchanged and pinned by the existing suites.

Add embedding-backed recall, combined with FTS/BM25 via reciprocal rank fusion
(RRF), which needs no score calibration between the two rankers. Storage: a small
vector column (or a sidecar file) alongside each memory, plus a `memory_recall`
mode flag (`keyword | semantic | hybrid`). Embeddings must be computed locally
(no network, no provider key) — a small ONNX/transformers model is the sane
default; an optional remote embedder behind an explicit opt-in flag if desired.
Must remain compatible with the encrypted store (vectors are derived data and leak
text; keep them inside the encrypted payload or regenerate).

### 14. KDF upgrade: scrypt → Argon2id — **shipped in 6.4.0**

Current KDF: Argon2id (`m=64 MiB, t=3, p=1`), header `OPENMIND_ENC_V4`, AES-256-GCM,
5-attempt / 5-minute lockout.

Shipped: `crypto.argon2` / `crypto.argon2Sync` are present on Node v24.21.0, so the
KDF runs in-process with no native dependency. The store format moved to
`OPENMIND_ENC_V4` with versioned Argon2id parameters; scrypt-tier stores
(`OPENMIND_ENC_V3` / `OPENMIND_ENC_V2`) are transparently re-keyed to Argon2id on
the next successful unlock (decrypt with the old KDF, re-encrypt with the new one).

### 15. Publish to npm

The package is **not published**: `npm view openmind` → 404 and
`npm view openmind-v5` → 404 (checked 2026-10-21). The remote is
`git@github.com:Mithil0605/openmind.git`. Publishing removes the
`opencode plugin <absolute-path> --global --force` install requirement from
`install.mjs` and makes version upgrades possible for other users. Decide the
package name (`openmind` is likely taken; `opencode-memory-extension` or
`openmind-v6`), ship a `bin` CLI (`openmind init|doctor|export|import|reindex`)
and a `postinstall` that does not touch global config silently.

### 16. Store format v6 + migrations

Introduce an explicit store version and a migration runner
(`V1 flat JSON → V2 legacy lines → V3 encrypted → v6 index`), so upgrades are
testable and rollback is possible. Include a `migration` test that materializes
each historical fixture and asserts the v6 result.

---

## P3 — Observability and ergonomics

17. **`openmind doctor` / `memory_stats`**: report store path, encryption state,
    entry count, project key, index health, lock file state, last injection
    time, and whether the *session* key matches the *store* key (would have caught
    bug #1 immediately).

18. **Injection transparency**: when memories are injected, include a one-line
    provenance footer (count, project key, how many were budgeted out). Today a
    silent zero-injection is indistinguishable from "nothing to remember".

19. **`listen_analyze` caching**: no content-hash cache, no URL dedupe — repeated
    fetches of the same page create near-duplicate memories that dedupe
    imperfectly. Cache by URL+content hash; skip saving when the digest matches
    an existing entry.

20. **Test-suite gaps that let the P0 bugs through**: there is no test that
    (a) saves under one directory and injects under another, (b) asserts the
    2000-char source cap and 64-char tag cap through `memory_update` and the
    dedupe path, (c) exercises a negative-only query, (d) asserts
    `memory_reassign` does not touch another project's live memories,
    (e) asserts global-scope visibility. Add all five as regressions.

---

## Suggested v6 sequencing

| Milestone | Contents | Why first |
|---|---|---|
| **v6.0 (correctness)** — shipped | P0 #1–#5 + regression tests #20 | The store works; the *feature* does not. Ship the injection fix first — it is the difference between "OpenMind remembers" and "OpenMind saves". |
| **v6.1 (visibility + restore)** — shipped | #6 `memory_import`, #17 `memory_stats`, tag inventory, time windows, `imported` trust tag | Restores what export could only back up, and answers "what is actually in memory?" without reading the JSONL. |
| **v6.2 (index)** — shipped | P2 #12 (inverted index, not FTS5 — see above) + P2 #16 (format/migrations) + #18 | Turns recall from O(corpus) rescan to a real index, and makes the store self-describing. Import (#6) and stats (#17) already landed, so this is purely the storage change. |
| **v6.3 (scope + lifecycle)** — shipped | #7 stable project identity, plus the v6.2 accessibility wins (short ids, scope labels, `/remember` `/recall` `/forget` `/stats`, `memory_help`, `memory_inspect`) and `memory_reassign` short-id resolution | #7 routes the project key through a stable identity (`op:<id>` or `pid:<hash>`) with rename/moves aliased instead of a raw absolute path that goes stale. #5 (global scope done properly), #8 (caps/TTL + export cap) and #9 (agent scope) remain open. |
| **v6.3.1 (agent usability)** — shipped | short ids for `memory_update` / `memory_forget` / `memory_prune`, plus new `memory_upload` | Closing the last gap between "the agent can save" and "the agent can use" what it saved: every mutator accepts a short id, and an uploaded file becomes a first-class memory. |
| **v6.3.2 (export cap)** — shipped | bounded `memory_export` (default 200 entries / 32k chars, overridable via `maxEntries` / `maxChars`) + truncation metadata | Closes the last open context-exhaustion gap from the audit: an export used to be unbounded while import was capped. |
| **v6.4 (KDF)** — shipped | Argon2id re-key (`OPENMIND_ENC_V4`, `m=64 MiB, t=3, p=1`) + transparent re-key from scrypt on unlock | Closes the last open cryptographic-upgrade follow-up from the audit: the scrypt tier is replaced by memory-hard Argon2id, existing stores re-key on the next successful unlock. |
| **v6.4.1 (stats KDF)** — shipped | `memory_stats` reports the active KDF + pending-upgrade flag | Closes the diagnostics gap left by the v6.4.0 KDF re-key. |
| **v6.4.2 (security)** — shipped | Argon2id KDF bounds clamp + unlock error scoping | Post-red-team patch before the npm publish: clamped KDF params and corrected unlock failure handling. |
| **v6.5 (semantic)** — shipped | recall `mode` (keyword/semantic/hybrid) + RRF fusion + local MiniLM embedder | Semantic ranking and hybrid fusion shipped; local embedder is lazy-loaded in-process, unavailability is reported rather than silently degrading. |
| **v6.7 (security gate)** — shipped | Bandit + security/VAPT/DAST suites green | Security audit pass (SAST Bandit, DAST/VAPT security/vapt/vapt2/dast) on the v6.6.0 tree; all green, no patches required. |
| **v7.0 (features)** — shipped | listen_analyze URL cache (P3 #19) + agent scope (P1 #9) + stemmed near-dup merge | All three backlog features shipped and released as v7.0.0. |
| **v7.0.1 (patch)** — shipped | CI node-24 + lockfile sync | Patch release: CI `Load check` green on Node 24, lockfile in sync with package.json. |
| **v7.2 (content-hash dedupe)** — shipped | listen_analyze permanent-save digest skip (P3 #19) | Completes the listen caching story: cache hit skips save via savedId; fresh analyses dedupe by content digest. |
| **v7.3 (stats breakdown)** — shipped | memory_stats per-project breakdown | Adds `projects (visible)` grouping to the stats output and metadata. |
| **v7.4 (workspace scope)** — shipped | memory_remember honours scope: workspace binding | Completes P1 scope handling: project/global/workspace with workspace-scoped visibility. |
| **v7.5 (per-project bytes)** — shipped | memory_stats per-project byte breakdown | Adds `projects bytes (visible)` grouping to the stats output and metadata. |
| **v7.5.2 (listen eviction)** — shipped | listen_analyze bounded cache evicts oldest | Replaces full-cache clear with oldest-entry eviction on overflow; regression-tested via the cache seams. |
| **v7.5.3 (task isolation)** — shipped | injection scope guardrail + mixed-scope recall note | Reduces cross-task/challenge bleed: the agent is told to ask which files belong to which task and not to reuse hints across tasks. |
| **v7.5.4 (task labels)** — shipped | memory_remember task label + memory_recall task filter | Durable per-challenge label rendered in recall/list/injection, filterable at recall time. |
| **v7.5.5 (task lifecycle)** — shipped | memory_update task, memory_list task filter, stats task breakdown | Closes the label lifecycle: fix/clear a label, list by task, and see the task distribution. |
| **v7.5.6 (task archive/cleanup)** — shipped | memory_export task filter + memory_prune task filter | Round-trip a single task: archive it to JSON, then delete it after confirmation, without touching other tasks. |
| **v7.5.7 (scope filter)** — shipped | memory_recall/memory_list scope filter | Narrow recall/list to project/workspace/global scope for cleaner per-challenge views. |
| **v7.5.8 (scope prune+stats)** — shipped | memory_prune scope filter + stats scope breakdown | Scope-aware cleanup (AND-narrowing) and scope distribution in stats. |
| **v7.5.9 (task-aware dedupe)** — shipped | dedupe guards on task+scope | Prevents cross-task/scope collapse of identical facts; preserves same-task dedupe. |
| **v7.5.10 (export memoryScope)** — shipped | memory_export memoryScope filter | Export a single memory scope (project/workspace/global) without naming collision with export breadth `scope`. |
| **v7.5.11 (scope lifecycle)** — shipped | memory_update scope (project/workspace) | Re-home a memory between project and workspace scope in place; global refused to avoid hiding it. |
| **v7.5.12 (tag filters + empty hints)** — shipped | memory_tags task/scope filters + filter-aware no-match messages | Inspect tag vocabulary per task/scope; empty recall/list/tags name the active filter. |
| **v7.5.13 (import task override)** — shipped | memory_import task label override | Restore an archive of another challenge into a named task without rewriting the payload. |
| **v7.6.0 (TTL)** — shipped | expires on memory_remember/memory_update + memory_prune {expired} | Time-bound leads and temporary facts expire automatically and can be cleaned up safely. |
| **v7.7.0 (precision selection)** — shipped | pinned filters on recall/list + time-window pruning | Narrow what you see by pin state and sweep stale facts by recency under preview/confirm. |
| **v6.3.3 (session identity)** — shipped | `useSessionProject` plugin option: session-scoped project key | Closes the last open project-identity gap: the instance project no longer silently wins over a deliberately moved session. |
| **v6.4 (security + reach)** | P2 #14 Argon2id re-key, P2 #15 npm publish, #13 semantic recall | Argon2id is a cheap, high-value hardening; publishing makes the fixes usable by others. |
