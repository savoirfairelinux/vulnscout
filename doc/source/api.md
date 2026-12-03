# REST API

VulnScout exposes a REST API served by the Flask backend, available at `http://localhost:7275/api/` by default.
Successful responses return JSON unless a download, stream, HTML page, or empty response is noted below.
Most routes are registered directly on the Flask application; the agent routes use a blueprint without an additional URL prefix.
Project, variant, scan, assessment, finding, and file IDs are UUIDs.
Vulnerability IDs are strings such as `CVE-2024-1234` or `GHSA-xxxx-xxxx-xxxx`; operation and queue IDs are opaque strings, not UUIDs.

The backend also exposes a machine-readable OpenAPI document at `GET /api/openapi`.
For compatibility, the same document is also available at `GET /api` and `GET /api/openapi.json`.
An interactive Swagger UI is available at `GET /api/openapi/ui` and is preconfigured to load the canonical spec from `/api/openapi`.
The navigation bar's **API documentation** link opens it in a new tab.
Swagger UI assets are bundled with the backend using a pinned dependency; viewing the API documentation needs no CDN or external validator.
This JSON document is generated from the registered Flask routes. Every registered `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` operation under `/api` is included; descriptions and explicitly annotated metadata come from route docstrings.
The specification includes reusable domain schemas, required request fields,
multipart file controls, collection shapes, explicit success statuses, and
stream/download media types. Bodyless responses have no content schema.
Vulnerability, operation, and queue identifiers remain strings rather than being
inferred as UUIDs from their names. Agent operations describe their localhost
restrictions; they use no cookie or conversation header.
Schemas remain extensible where responses carry computed enrichment or external
SBOM/VEX fields. These are documentation contracts, not additional runtime validation.
Swagger UI loads the canonical *spec URL*, not a separately curated specification;
the UI's spec and asset URLs also respect a WSGI deployment prefix.

---

## Version & Status

### Get Server Version

```
GET /api/version
```

Returns the running VulnScout version.

**Response:**
```json
{ "version": "1.2.3" }
```

The value comes from the `VULNSCOUT_VERSION` environment variable (`"unknown"` when unset).

### Get Initial Scan Status

```
GET /api/scan/status
```

Returns the progress of the container entrypoint import script. Most API routes return `503` with `{"error":"Scan not finished"}` until import finishes.
Exceptions are this endpoint, `/api/version`, the four OpenAPI URLs above, `/api/events/stream`, `/api/agent/queue/stream`, and the independently registered agent blueprint (`/api/agent`, provider, sign-in, and model routes). The AI queue and conversation routes are gated. Agent routes still apply their own access and availability checks.

**Response:**
```json
{
  "status": "running",
  "maxsteps": 8,
  "step": 3,
  "message": "Merging SBOMs"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `status` | string | `"running"` or `"done"` |
| `maxsteps` | int | Total number of import steps |
| `step` | int | Current step number |
| `message` | string | Human-readable progress label |

---

## Config

### Get Current Config

```
GET /api/config
```

Returns the active project and variant based on the `PROJECT_NAME` / `VARIANT_NAME` environment variables, or the first project in the database.

**Response:**
```json
{
  "project": { "id": "...", "name": "..." },
  "variant": { "id": "...", "name": "...", "project_id": "..." },
  "product_name": "",
  "author_name": "vulnscout",
  "client_name": "",
  "contact_email": "",
  "grype_memlimit": ""
}
```

Fields may be `null` if no project or variant exists.

### Update Mutable Config

```
PATCH /api/config
```

Accepts a JSON object containing any of `product_name`, `author_name`, `client_name`, `contact_email`, and `grype_memlimit`.
Values must be strings or `null` (clears the value); whitespace is trimmed. Unknown keys return `400`.
Nonempty email values must have email syntax. `grype_memlimit` accepts a Go memory value such as `4GiB`, `512MiB`, or `1073741824`, or `off`/`disabled`.

```json
{ "author_name": "Example team", "grype_memlimit": "4GiB" }
```

**Response:** `200` with the same complete configuration shape as GET; `400` for invalid input; `500` if persistence to `config.env` fails.
Validated settings also update the process environment.

### Read or Set the NVD API Key

```
GET /api/config/nvd-api-key
PUT /api/config/nvd-api-key
```

GET returns `200` with `{"has_key":false,"masked_key":""}` or a masked configured key.
PUT accepts `{"api_key":"your-key"}`; an empty string removes the key.
A nonempty key is checked using an NVD API probe. Explicit credential rejection returns `400`; network failure returns `503`.
Other non-200 probe responses may still save the key with a `warning`.

**PUT response:** `200` with `{"status":"ok","has_key":true,"masked_key":"masked-value"}` and optional `warning`.
Invalid/missing key input returns `400`; persistence failure returns `500`. The key is saved to `config.env` and the process environment.

### Global Native-Package Scan Defaults

```
GET /api/config/native-packages
PUT /api/config/native-packages
```

GET returns the global native-package scan defaults. PUT replaces them with:

```json
{
  "exclude_native": true,
  "native_package_exceptions": ["cmake-native", "g++-native", "gcc-native"]
}
```

`exclude_native` must be a boolean. The exception list must contain strings, each at most 255 characters and ending in `-native`. Names are trimmed, lowercased, deduplicated, and sorted. An empty list excludes all native packages when `exclude_native` is true; false scans all native packages while retaining the exception list.

These defaults apply to projects without saved scan preferences; saved project preferences override them. Values persist in the top-level `global` node of `project-scan.json` under `VULNSCOUT_CACHE_DIR`, alongside a `projects` node keyed by exact project names. Existing flat mappings are upgraded on save without dropping project entries.

**Response:** `200 OK` with the saved preferences; `400` for invalid input; `500` if the configuration cannot be read or saved.

---

## Projects

### Read or Save Project Scan Preferences

```
GET /api/projects/<project_id>/scan-configuration
PUT /api/projects/<project_id>/scan-configuration
PUT /api/projects/scan-configurations
```

Single-project PUT replaces native-package preferences using the same `exclude_native` boolean and
`native_package_exceptions` list, normalization, and limits as the global defaults above.
GET returns saved preferences or the global defaults when none are saved.
Both single-project methods return `200` with these fields plus `native_packages`, the available `-native` package names from the project's latest SBOMs.

The batch PUT accepts a nonempty JSON object keyed by project UUID and saves all selected preferences atomically:

```json
{
  "11111111-1111-1111-1111-111111111111": {
    "exclude_native": true,
    "native_package_exceptions": ["cmake-native"]
  }
}
```

Its `200` response is the normalized preferences keyed by the same UUIDs, without `native_packages`.
All three operations return `400` for invalid identifiers/preferences, `404` for missing projects, and `500` for configuration read/write failures.

### List Projects

```
GET /api/projects
```

Returns all projects.

**Response:** JSON array of project objects.

### Create Project

```
POST /api/projects
```

**Request body:**
```json
{ "name": "my-project" }
```

**Response:** `201 Created` — serialized project. `409 Conflict` if the name is already taken.

### Rename Project

```
PATCH /api/projects/<project_id>/rename
```

**Request body:**
```json
{ "name": "new-name" }
```

**Response:** Serialized project. `409 Conflict` if the name is already taken.

### Delete Project

```
DELETE /api/projects/<project_id>
```

Deletes the project and all its associated data (variants, scans, findings).

**Response:**
```json
{ "message": "Project deleted." }
```

---

## Variants

### Preview or Copy Custom Assessments

```
POST /api/variants/copy-assessments/preview
POST /api/variants/copy-assessments
```

Both accept:

```json
{
  "source_variant_id": "11111111-1111-1111-1111-111111111111",
  "target_variant_id": "22222222-2222-2222-2222-222222222222",
  "match_mode": "exact",
  "version_precision": 1,
  "copy_condition": "no_custom"
}
```

Source and target variants must belong to the same project. Only custom assessments are copied,
using active SBOM packages and findings actually observed in the target's active scans.
`match_mode` is `exact` (name/version, default),
`ignore_minor_version` (name plus leading version components), or `ignore_version` (name only).
`version_precision` defaults to 1, must be integer-convertible, and is clamped to at least 1.
`copy_condition` is `no_custom` (default), `different_status`, or `different_value`; the latter two also allow a copy when the newest target custom assessment differs in simplified status or copied content, respectively.
Copies create new custom rows; they do not overwrite existing rows.

**Preview response:** `200` with `count`, `skipped`, `message`, `mode`, and either:

- `entries` for exact matching, with `source_assessment_id`, `source_finding_id`, `target_finding_id`, `vulnerability_id`, `source_package`, `target_package`, `already_has_custom`, `selected`, and `assessment_details`.
- `groups` for other modes, with source assessment/finding/package details and a `candidates` array containing target finding/package IDs, `already_has_custom`, and `selected`.

The copy request optionally includes `selections`, an array of
`{"source_assessment_id":"uuid","target_finding_id":"uuid"}` pairs from the preview.
Without it, eligible candidates are recomputed and copied automatically.
**Copy response:** `200` with `{"copied":2,"skipped":0,"message":"Copied 2 assessments to target."}`.
Invalid payloads, IDs, modes, or selections return `400`; missing variants return `404`.

### List All Variants

```
GET /api/variants
```

Returns all variants across all projects.

### List Variants for a Project

```
GET /api/projects/<project_id>/variants
```

**Response:** JSON array of variant objects. `404` if project not found.

### Create Variant

```
POST /api/projects/<project_id>/variants
```

**Request body:**
```json
{ "name": "x86_64" }
```

**Response:** `201 Created`. `409 Conflict` if the name already exists within the project.

### Rename Variant

```
PATCH /api/variants/<variant_id>/rename
```

**Request body:**
```json
{ "name": "aarch64" }
```

**Response:** Serialized variant. `409 Conflict` if the name is already taken within the project.

### Delete Variant

```
DELETE /api/variants/<variant_id>
```

**Response:**
```json
{ "message": "Variant deleted." }
```

---

## Context

### Get Merged Context

```
GET /api/context?project_id=<project_id>&variant_id=<variant_id>
```

Returns the merged project and variant context, including uploaded codebase reference metadata
(`files`: `id`, `original_name`, `description`; no server filesystem paths). Both UUID parameters are required,
and the variant must belong to the selected project.

The agent-facing keys are plain text: `threat_model` and `risks` are rendered from the variant's STRIDE model.
Approved host folders are listed under `mounts` as `{"alias": "<alias>", "file_id": "mount:<alias>"}`.
There is no source selector or external path setting.
The `editor` object carries system and STRIDE data, uploaded attachment metadata and the revision timestamp.

### Get or Update Project Context

```
GET /api/projects/<project_id>/context
PUT /api/projects/<project_id>/context
```

The `PUT` request accepts a JSON object with a `description` field.

### Update Variant Context

```
PUT /api/variants/<variant_id>/context
```

Two body shapes are accepted.

**Editor shape** (body contains `stride`) is the full draft saved by the AI Context page:
`variant_description`, `environment`, `other_info`,
`system` (`scope`, `actors`, `entry_points`, `trust_boundaries`) and
`stride` (`components`, `interactions`, `threats`, `risks`).
An editor save replaces all editable fields; it does not merge rows. Within `stride`,
an omitted table or `[]` clears that table. Neither `stride` nor a table may be `null`.
A nonempty `stride` object must contain at least one of the four named tables.
To clear all rows, use only recognized table names; extra keys are ignored only on populated models.
If both System and STRIDE would be cleared, unknown keys at the top level or in `system` are rejected.
Clients that previously sent `stride: null` with System text must send `stride: {}` to
save System with no rows, or include the existing rows to keep them.
Validation failures leave the saved context unchanged and return `400` with
`{"error": ..., "fields": {"<path>": "<message>"}}`.
A blank required STRIDE field reports `is required` (for example
`"interactions[0].destination_id": "is required"`); a threat needs a category and at least one target
(`"threats[0].target_ids": "is required"`). A non-empty id that matches no row reports
`references an unknown id`.

**Text-only shape** (no `stride`) accepts `variant_description`, `environment`
and `other_info`. Each is replaced by the sent value (omitted means null). It never changes the
directory, system or STRIDE data. The threat model and risks are read-only here:
a non-null `threat_model` or `risks` returns `400` with a
`fields` entry for each.

### Read an AI Context Draft

```
GET /api/variants/<variant_id>/context/draft
```

Returns `200` with the pending AI threat-model draft and its status against the saved context.
A valid variant without a pending draft returns `204 No Content`, whether or not its context
has been saved before. This is a normal empty state.
Invalid IDs return `400`; unknown variants return `404`; storage failures return `500`.
Frontend and MCP clients treat only `204` as no draft and surface real errors.

### Import or Export Context

```
GET /api/context/export
POST /api/context/import
```

Export accepts either a `project_id` and `variant_id` pair, a comma-separated `variant_ids` filter, or no filter to
export all context. Import accepts an exported context JSON document and applies all valid entries atomically.

Export format `3.0` carries `system` and `stride_model` per variant, alongside the text fields,
and lists the variant's uploaded codebase references by `original_name` and `description` in `files`. The file
contents are not exported, and import ignores `files`. Host attachments are not transferred;
approve and attach relevant host folders separately on the destination variant.
Exports mark variants with no saved editable context as `context_configured: false`;
import ignores those entries without changing the destination. Editor saves, including
deliberate clears, are exported with `context_configured: true`. Variants with only
Context text from a text-only save are exported without the marker. When present, the marker
must be a JSON boolean; strings, numbers and `null` fail the entry.
For an unmarked entry (including older exports), Context text alone replaces the three
Context text fields without changing the destination's System or STRIDE. Nonblank System
text or populated STRIDE rows instead request a full replacement.
Every successful entry, including a text-only import, also replaces the destination
project description. All variants in that project share the new description.
An unmarked, completely blank variant fails without changing the
destination, even if the project has a description or files are listed. To deliberately
clear the destination with such an entry, set `context_configured: true` on that variant.
Every unmarked or configured entry needs a valid `stride_model` object, even for text-only imports.
In a full replacement, `{}` clears all tables, and an omitted table or `[]` clears that
table. An explicitly `null` model or table, or an unknown table name without any recognized
rows, fails the entry without changing its context.
`1.0` files, which only carry `threat_model` and `risks` text, are reported under `failed`.
Files exported as `2.x` still import, but their removed source selector and external paths are discarded.
For `2.0`, each risk's `threat_id` becomes `threat_ids: [threat_id]`, with id `R<n>` in row order and an empty description.

```json
{
  "version": "3.0",
  "exported_at": "2026-01-01T12:00:00+00:00",
  "projects": [{
    "project_name": "demo",
    "project_description": "Required. Describes the project.",
    "variants": [{
      "variant_name": "x86",
      "variant_description": "text or null",
      "environment": "text or null",
      "other_info": "text or null",
      "system": {"scope": "", "actors": "", "entry_points": "", "trust_boundaries": ""},
      "stride_model": {
        "components": [
          {"id": "C1", "name": "Updater", "description": "", "trust_zone": ""},
          {"id": "C2", "name": "Server", "description": "", "trust_zone": ""}
        ],
        "interactions": [
          {"id": "I1", "name": "Download", "source_id": "C1", "destination_id": "C2",
           "interface": "HTTPS", "data": "firmware", "trust_boundary": ""}
        ],
        "threats": [
          {"id": "T1", "category": "tampering", "description": "Image swapped", "target_ids": ["I1"]}
        ],
        "risks": [
          {"id": "R1", "description": "Rogue update", "threat_ids": ["T1"], "likelihood": "high", "impact": "medium", "mitigation": "", "residual": ""}
        ]
      },
      "files": [{"original_name": "updater-src.zip", "description": "text or null"}]
    }]
  }]
}
```

Rules checked on import, with the same messages as the editor save:

- IDs are `C<n>`, `I<n>`, `T<n>` and `R<n>`, unique per table. Interactions refer to components, threats to components or
  interactions, and risks to one or more threats.
- Required: the project description, a component `name`, an interaction `source_id` and `destination_id` (two different
  components), a threat `category` (`spoofing`, `tampering`, `repudiation`, `information_disclosure`,
  `denial_of_service` or `elevation_of_privilege`) with at least one non-repeated `target_ids` entry, and a risk with at
  least one non-repeated `threat_ids` entry (its `description` is optional). `likelihood` and `impact` are `low`, `medium`,
  `high` or `null`.
- At most 500 rows per table and 20,000 characters per text field.

`version` and `exported_at` are ignored on import, and a bare list of projects is accepted. The response lists
`imported`, `ignored` (unknown project/variant or unconfigured source context) and `failed`
(with the validation reason) entries. Failed entries are skipped; the imported ones are committed together.

### Manage Codebase References

```
POST /api/variants/<variant_id>/context/files
DELETE /api/variants/<variant_id>/context/files/<file_id>
```

Upload uses `multipart/form-data` with a required `file` and an optional `description`.
These legacy APIs remain available, but the AI Context page only exposes server directories.
Uploaded files belong to one variant and are saved immediately.
ZIP, TAR and TAR.GZ/TGZ archives are validated before storage and limited to 500,000 entries.
Each archive member is capped at 10 MiB, and total expanded archive content is capped at 100 MiB.
Unsafe paths, duplicate file paths, encrypted ZIP members, links,
sparse files and special entries are rejected. Archives are never extracted or executed.
Upload/delete updates the variant context timestamp, marking older pending AI assessments outdated.
Context JSON import/export does not include uploaded file contents; export lists them by name and description, and imports leave existing uploads intact.
Upload returns `201` with the file's `id`, `original_name`, and `description`; delete returns an empty `204` response.
Invalid uploads/UUIDs return `400`, missing variants/references `404`, and upload storage failures `500`.

### Attached Host Folders

```
GET /api/variants/<variant_id>/context/mounts
DELETE /api/variants/<variant_id>/context/mounts/<alias>
GET /api/variants/<variant_id>/context/files/mount:<alias>/source
```

Only `./vulnscout ai-context attach` on the host can authorize a folder.
The REST API cannot enumerate unattached host paths or grant access to them. `GET .../mounts` returns
`{"helper": {"available", "message"}, "mounts": [...]}` with each folder's `status`
(`available` or `unavailable`), `message`, `attachment_id` and `approval_revision` (UUIDs).
To detach the exact approval shown in a listing, pass `?approval_revision=<uuid>` on `DELETE`.
If the alias was removed, reused or approved for a different directory, the server returns
`409` without deleting anything; refresh the list before retrying. `attachment_id` alone
checks only the row identity, not same-path reapproval. Omitting both detaches the current alias
unconditionally (`404` if absent). A successful `DELETE` returns
`{"alias", "detached": true, "warning": str|null}`; access ends immediately even if the helper
could not be updated. The backend records pending cleanup in the same transaction
and retries it when the helper is reachable. Cleanup is scoped to the deleted
attachment ID, not just its alias. `GET /api/context` lists only `alias` and `file_id` for each mount;
absolute host paths are available only through the operator endpoints.

Host-folder management, browsing and source reads are restricted to local operator requests.
Browser requests must be same-origin; remote clients and cross-origin browser requests receive
`403`. This does not change local Agent or MCP access.

The source route supports `operation=children|list|read|search_file|search`. Recursive host listings return `engine="python"` and mark results
`truncated` with a `message` when a budget, an I/O error or an unreadable path format
limits coverage. `skipped_paths` counts files omitted because their paths cannot
be passed to the read operation.
When the 64 KiB JSON limit cuts a listing short, use `next_offset` to resume
after the last file returned.

Errors: `400` invalid alias, path or parameters (including a `pattern` over 512 characters or
with more than 16 `*`/`?` wildcards); `403` access denied;
`404` unknown variant, alias or folder; `409` folder unavailable;
`503` helper not running.
See [Attached host folders](ai-assessments.md#attached-host-folders).

### Browse Codebase Source

```
GET /api/variants/<variant_id>/context/files/<file_id>/source
```

For an upload, the file UUID must belong to that variant. For an approved host folder,
use its `mount:<alias>` ID. All sources accept `list` (recursive, default), `read` and `search`.
Recursive text search on host folders is deprecated, but retained for existing clients:
it stops at 100 MiB read, 500,000 entries or 20 seconds. Prefer `children` and `search_file` on mounts.

| Operation | Parameters | Result |
|-----------|------------|--------|
| `search` | Case-sensitive literal `query` (1–200 characters), optional path `pattern` (default `*`), `max_results` (1–100, default 100); optional `folder` on mounts only | `matches` with path, line and text; `truncated`, `searched_files`, `skipped_binary_files` |
| `children` | Mounts only: `folder` (relative, default root), `cursor` (opaque continuation), `limit` (1–200, default 50) | `children` with root-relative `path` and `type` (`directory` or `file`), `visited_entries`, `complete`, `next_cursor`; no total |
| `list` | `folder` (mounts only), `pattern` (case-sensitive glob relative to folder, default `*`), `offset` (default 0), `limit` (1-200, default 200) | `files` with `path`/`size`, `total`, `next_offset` |
| `read` | Exact `path`, `start_line` (1-based, default 1), `max_lines` (1-200, default 200); optional match `position` on a mount | Plain reads return UTF-8 `content`, `start_line`, `end_line`, `total_lines`, `next_line`. For positioned reads see below. |
| `search_file` | Mounts only: exact `path`, literal `query` (1-200 characters), optional `cursor` | `matches` with `path`, 1-based `line`, short `text` and opaque `position`; `bytes_scanned`, `complete`, `next_cursor` |

For mount listings, the 64 KiB wire limit includes the full paths and pagination
metadata. A page may contain fewer than `limit` rows; resume at the returned `next_offset`.

For nearby lines, use `read` with a match's `position` and the same variant, source and path.
Leave `start_line` at its default. This window uses at most 4 KiB on either side of the match start
and at most `min(max_lines, 21)` lines, even for files over 10 MiB. It returns `content` with
1-based `start_line`, `match_line` and `end_line`, not a whole-file line count or continuation.
`truncated_before`/`truncated_after` indicate omitted file content; `partial_first_line` and
`partial_last_line` flag clipped lines. Positions are not search cursors. Search again if stale.

Search opens one regular file, without inventorying siblings. CVE IDs match whole tokens.
Each page scans up to 1 MiB in chunks with a one-second scanning budget, at most 100 matches
and a 64 KiB serialized response. Continue even after empty pages; only `complete=true` indicates EOF.
Restart after a stale cursor. Invalid UTF-8 or NUL encountered during scanning invalidates the lookup.

Use `children` to navigate without opening descendants or making a snapshot. Each page stops
after at most 256 directory records (including exclusions), or earlier at its item/response limit.
Pages are not sorted. Follow `next_cursor` even if `children` is empty and `complete` is false.
`entries_filtered` is true only if policy omitted a real entry visited on this page; neither it nor
`visited_entries` counts `.` or `..`. It says nothing about unvisited entries. Reuse the cursor only
for the same variant, source and folder. Restart on directory change. Read known paths without listing first.

For `mount:<alias>` reads, `partial_line: true` means only a prefix of the
requested line fits in the serialized response. Its suffix is omitted;
`next_line` points to the following line, not the omitted suffix.

Every response includes `file_id` and `original_name`. Follow pagination for further evidence.
Binary/non-UTF-8 files return 400 for reads.
Missing references/members return 404; unavailable stored files return 500 with an explicit error.
Individual files use their original name as the listed path. No arbitrary host path is accepted.

Within an approved mount, a regular file named exactly `.config` with one hard link
is eligible for listing, reading, searching and shell snapshots. Directories named `.config` are never
traversed. Other hidden/sensitive names and special files remain excluded. Directory operations visit
at most 500,000 entries and return at most 64 KiB of serialized JSON. The 10 MiB whole-file
read limit does not apply to single-file search.
An unavailable host folder or an exceeded budget is reported as incomplete evidence.
Uploads are not extracted or executed.

### Run an Isolated Codebase Shell

```
POST /api/variants/<variant_id>/context/shell
```

For local operator requests, submit JSON with an approved `file_id` (`mount:<alias>`),
`command`, and an optional relative `folder`. The JSON body
is limited to 64 KiB (`413` when exceeded), including streamed requests. Uploads are not
supported; any `file_id` other than an approved mount is rejected.
The response includes command output, exit code, timeout and truncation
flags, and snapshot metadata. The host helper and a local container engine must be
available. Commands run in a separate, network-isolated container against a filtered
read-only snapshot; see [AI Agent Development](agent-chat.md#architecture-and-access-boundaries)
for limits and security caveats.

---

## Packages

### List Packages

```
GET /api/packages
```

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Filter by variant |
| `project_id` | UUID | Filter by project |
| `compare_variant_id` | UUID | Second variant for comparison (requires `variant_id`) |
| `operation` | string | `"difference"` (default) or `"intersection"` — comparison mode |
| `format` | string | `"list"` (default) or `"dict"` (keyed by `name@version`) |
| `variant_ids` | string | Comma-separated variant IDs; union (default) or intersection |
| `include_outdated` | boolean-like string | `1`, `true`, or `yes` includes historical packages alongside active packages |
| `outdated_only` | boolean-like string | Same true values; returns historical packages only |

**Response:** JSON array of package objects enriched with `variants` and `sources` fields.

When `compare_variant_id` is provided together with `variant_id`, difference means packages in the **compare** variant but not the base `variant_id`; intersection includes both.
Pairwise comparison takes precedence over `variant_ids`, then single `variant_id`, then `project_id`.
Outdated queries require a variant/project scope (`400` otherwise). Outdated entries have `outdated: true`, `variant_id`, `finding_ids`, and `vulnerability_ids`; their dict keys append `@<variant_id>` to `name@version`.

### Package Dependencies

```
GET /api/package-dependencies
```

**Query parameters:** at least one of `variant_id`, `project_id` or `variant_ids` is required.

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Filter by variant |
| `project_id` | UUID | Filter by project |
| `variant_ids` | string | Comma-separated variant IDs |
| `compare_variant_id` | UUID | Second variant for comparison (requires `variant_id`) |
| `operation` | string | `"difference"` (default for comparison), `"intersection"` or `"union"` (default for `variant_ids`) |
| `counts` | string | `"1"` to return only per-package `in`/`out` totals |

**Response:** `{"documents": [...]}` where each active SBOM document lists its `variant_id`, `variant_name`, `dependencies_recorded`, `packages` and directed `edges` (`package_id` depends on `dependency_id`), or `{"counts": {"name@version": {"in": n, "out": n}}, "unrecorded": ["name@version", ...]}` when `counts=1` (`in`: packages it depends on, `out`: packages that depend on it). `dependencies_recorded` is `false` for documents imported before dependency support, and `unrecorded` lists packages found only in such documents, whose relationships are unknown rather than zero. An edge is listed under the dependent package's document; its dependency may appear in another document of the same scan (SPDX 2 `DocumentRef-` links). Package selection follows the same comparison rules as `GET /api/packages`.

Each document also includes `build_targets` (empty when compiler metadata is
absent). For West-generated Zephyr SPDX 3 JSON-LD, each entry contains the build's
SPDX `id`, target `name`, associated public `package_ids`, and `languages`.
Each language entry contains `language`, `flags`, and `defines`; the latter two
are arrays of the original strings from `compile:flags:<language>` and
`compile:defines:<language>`, without splitting arguments or removing quotes.
Repeated parameter entries remain separate and ordered. Targets, source
documents, and variants are never flattened into package-wide compiler options.
Declarations of the same build SPDX ID in different companion documents remain
separate under their declaring documents, including conflicting flags or defines.
Only targets associated with packages in the selected scope are returned.

### Package Compiler Metadata

`GET /api/package-compiler-metadata` accepts the same project, variant, and
comparison scope parameters as package dependencies, but returns no dependency
graph. Its `documents` contain `id`, `source_name`, `format`, `variant_id`,
`variant_name`, `package_ids`, and `build_targets` in the format described above.
Only targets with recorded flags or defines are included. Use `summary=1` to
omit `build_targets` and retrieve lightweight package availability per document,
or `package_id=name@version` to retrieve details for a particular package.
An empty result is `{"documents": []}`. Source format and document names allow
clients to apply the SBOM table's source filters consistently.

---

## Vulnerabilities

### List Vulnerabilities

```
GET /api/vulnerabilities
```

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Filter by variant |
| `project_id` | UUID | Filter by project |
| `compare_variant_id` | UUID | Second variant for comparison |
| `variant_ids` | string | Comma-separated variant IDs; union (default) or intersection |
| `operation` | string | Pairwise `"difference"` (compare minus base, default) or `"intersection"`; multi-variant `"union"` (default) or `"intersection"` |
| `format` | string | `"list"` (default), `"dict"` (keyed by vulnerability ID), or `"compact"` |

**Response:** JSON array of vulnerability objects enriched with `packages_current`, `variants`, `first_scan_date` and `found_by`.

`dict` returns an object instead. `compact` returns a reduced array without texts, URLs, or CPEs, sets `details_loaded: false`, and reduces CVSS entries to version, score, and attack vector.
Pairwise comparison takes precedence over `variant_ids`, then single variant, then project.

> **Note:** When `variant_id` or `project_id` is provided, findings from tool scans (Grype, NVD, OSV) are automatically filtered to only include packages present in the variant's active SBOM. This prevents stale or cross-variant vulnerabilities from appearing. SBOM-scan findings are always included unconditionally.

### Get Single Vulnerability

```
GET /api/vulnerabilities/<id>
```

**Response:** Vulnerability object. `404` if not found.

Optional `variant_id` applies variant-scoped effort/CVSS and observation text selection; `project_id` scopes texts to a project when no variant is supplied.
With `variant_id` and `agent_scoped=1`, the vulnerability must be in that variant's active scope (`404` otherwise), and packages are scoped accordingly. Malformed UUID filters return `400`. Missing vulnerabilities currently return plain-text `Not found`.

### Get Variant-Specific Vulnerability Data

```
GET /api/vulnerabilities/<id>/variant-snapshots
GET /api/vulnerabilities/<vuln_id>/variant-active-packages
```

Both accept an optional `project_id` UUID to restrict variants (`400` for a malformed UUID).

Snapshots return `200` with an array of `{"variant_id":"uuid","effort":{"optimistic":"PT1H","likely":"PT2H","pessimistic":"PT4H"},"custom_cvss":[]}`.
Each entry contains the scoped effort and custom CVSS metric objects for an observing variant with available scoped data.
A missing vulnerability returns plain-text `Not found` with `404`.

Active-packages returns `200` with an array of:

```json
[
  {
    "variant_id": "11111111-1111-1111-1111-111111111111",
    "active_packages": ["pkg@1.0::supplier"],
    "findings": [
      { "finding_id": "22222222-2222-2222-2222-222222222222", "package": "pkg@1.0::supplier", "outdated": false }
    ]
  }
]
```

`active_packages` contains the vulnerability's packages still present in each variant's active SBOM.
`findings` describes actually observed variant/finding pairs; `outdated` compares package name/version with the active SBOM.
No findings (including an unknown vulnerability) returns an empty array.

### Update Vulnerability

```
PATCH /api/vulnerabilities/<id>
```

Update effort estimates and/or CVSS scoring for a vulnerability.

**Request body:**
```json
{
  "effort": {
    "optimistic": 1,
    "likely": 2,
    "pessimistic": 4
  },
  "cvss": {
    "base_score": 7.5,
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "version": "3.1"
  },
  "variant_id": "11111111-1111-1111-1111-111111111111"
}
```

Effort values are integer **hours** or ISO 8601 duration strings (converted to whole hours, discarding sub-hour precision).
All three effort fields are required and must satisfy `optimistic <= likely <= pessimistic`.
CVSS updates require all of `base_score`, `vector_string`, and `version`; `author` and `origin` are optional.
With `variant_id`, writes affect that variant. Without it, updates apply to every variant observing the vulnerability, falling back to unscoped data if none does.

**Response:** Updated vulnerability object.

Success returns `200`; invalid effort/CVSS/UUID input returns `400`, and a missing vulnerability returns plain-text `Not found` with `404`.

### Batch Update Vulnerabilities

```
PATCH /api/vulnerabilities/batch
```

**Request body:**
```json
{
  "vulnerabilities": [
    { "id": "CVE-2024-1234", "effort": { "optimistic": 1, "likely": 2, "pessimistic": 4 } },
    { "id": "CVE-2024-5678", "cvss": { "base_score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1" } }
  ]
}
```

**Response:**
```
{
  "status": "success",
  "vulnerabilities": [...],
  "count": 2
}
```

Batch update items support `variant_id` and the same complete effort/CVSS objects as the single update.
Items are processed independently: `200` if any succeed, `400` if none succeed. Failures add `errors` and `error_count`; these keys are absent when there are no failures.

### Evaluate a Match Condition

```
POST /api/vulnerabilities/match-condition
```

Evaluates a condition expression against supplied objects and returns the matching IDs.

**Request body:**
```json
{
  "condition": "severity.cvss.base_score >= 7",
  "items": [{ "id": "CVE-2026-0001", "data": { "severity": { "cvss": { "base_score": 8.1 } } } }]
}
```

### Search Vulnerability Descriptions

```
POST /api/vulnerabilities/search-descriptions
```

Searches the supplied vulnerability IDs for each term. Optional `variant_id` or `project_id` query parameters scope
observation descriptions to active scans.

**Request body:**
```json
{
  "vulnerability_ids": ["CVE-2026-0001"],
  "terms": ["buffer overflow"]
}
```

---

## Assessments

### List Assessments

```
GET /api/assessments
```

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Filter by variant |
| `project_id` | UUID | Filter by project |
| `format` | string | `"list"` (default) or `"dict"` |

`format=compact` also returns a reduced positional-array representation for the Explorer, rather than full assessment objects.
Single-variant filtering takes precedence over project filtering.

### Get Single Assessment

```
GET /api/assessments/<assessment_id>
```

**Response:** Assessment object, `404` if not found. Its `targets` array holds
every `(variant_id, package)` pair the assessment covers, each annotated with
`outdated`:

```json
{
  "id": "uuid",
  "vuln_id": "CVE-2024-1234",
  "status": "not_affected",
  "status_notes": "",
  "justification": "vulnerable_code_not_present",
  "impact_statement": "",
  "workaround": "",
  "origin": "custom",
  "responses": [],
  "timestamp": "2024-01-01T00:00:00+00:00",
  "targets": [
    { "variant_id": "uuid", "package": "pkg@1.0::supplier", "outdated": false }
  ]
}
```

Single-assessment responses also include flattened `packages`, `variant_id` (null for multi-variant scope), `variant_ids`, `source`, `last_update`, `project_id`, `assessment_fingerprint`, and `reviews`.
Targets include `project_id`. `simplified_status` is not part of this serializer. Use the fingerprint when writing an independent review below.

### List Assessments for a Vulnerability

```
GET /api/vulnerabilities/<vuln_id>/assessments
```

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `format` | string | `"list"` (default) or `"dict"` |
| `project_id` | UUID | Restrict results to variants of one project |

**Response:** array of assessment objects in the shape above, newest first.

### Read the Historical Assessment Trend

```
GET /api/vulnerabilities/assessment-trend
```

Accepts the same project, variant, and comparison parameters as the
vulnerabilities list. Returns chronological compact assessment rows
`[id, vulnerability, package, variant, timestamp, status]`, one per
assessment and exact finding target in the selected ever-observed evidence.
Pending AI assessments are excluded. Rows are assessment events, not an
as-of inventory of exposures.

### List Assessments for Review

```
GET /api/reviews/assessments
```

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Restrict results to one variant |
| `project_id` | UUID | Restrict results to variants of one project |
| `origin` | string | Restrict results to one origin (e.g. `custom`, `ai`) |

**Response:** array of assessment objects, each enriched with a `vuln_texts`
array holding the vulnerability texts of its CVE for front-end tooltips.
Custom targets have `outdated: true` when the exact previously observed
finding is absent from that variant's current published evidence. AI context
staleness is reported separately as `context_outdated` for `origin=ai`.

### List Variants for a Vulnerability

```
GET /api/vulnerabilities/<vuln_id>/variants
```

Returns all distinct variants that have a finding for this vulnerability.

**Response:**
```json
[
  { "id": "...", "name": "x86_64", "project_id": "..." }
]
```

### Reconcile an Assessment

Brings an assessment to the requested state in a single transaction: its
targets are added or removed so it ends up covering exactly the given
packages and variants, and its content is updated at the same time.

```
POST /api/assessments/<assessment_id>/reconcile
```

**Request body:**
```json
{
  "vuln_id": "CVE-2024-1234",
  "packages": ["pkg@1.0::supplier"],
  "variant_ids": ["uuid"],
  "targets": [
    { "package": "pkg@1.0::supplier", "variant_id": "uuid" }
  ],
  "status": "not_affected",
  "status_notes": "",
  "justification": "vulnerable_code_not_present",
  "impact_statement": "",
  "workaround": "",
  "responses": [],
  "update_timestamp": true,
  "timestamp": "2024-01-01T00:00:00+00:00"
}
```

When present, `targets` is the authoritative exact list of package/variant
pairs. This preserves sparse scopes without implicitly creating the
cross-product of the flattened fields. An explicitly empty `targets` list
removes every target and deletes the now-empty assessment. Legacy clients may
omit `targets` and provide non-empty `packages` and `variant_ids`; those fields
retain their cross-product behavior. `vuln_id` must match the assessment's
vulnerability. `responses` is only applied when the key is present, so
omitting it preserves the stored VEX responses. `update_timestamp` defaults to
`true`.

**Response:**
```json
{
  "status": "success",
  "updated": [],
  "created": [],
  "deleted": []
}
```

`400` on an invalid payload, a `vuln_id` that does not match the assessment, or
a request that would delete a target from a pending AI assessment. `404` if
the assessment does not exist.

### Approve an AI Assessment

Converts a pending AI assessment to `custom` origin.

```
POST /api/assessments/<assessment_id>/approve
```

The body is optional. Without one (or with `{}`), approval does not edit the
suggestion's content. You may amend `status_notes`, `justification`, `impact_statement`
and `workaround` in the same transaction as approval. Omitted fields keep
their suggested values. To clear an optional text field, send an empty
string. A rationale field containing a NUL character returns `400` and leaves the
suggestion pending and unchanged. For `not_affected`, the edited result must
have a valid justification or a nonblank impact statement. The suggested
verdict and targets are fixed: do not send `status`, even if it matches the
stored verdict. For `not_affected`,
switching to or from `component_not_present` returns `400`: that justification
exports as `false_positive` in CycloneDX.

Editors send the pending suggestion's `approval_fingerprint` as
`expected_fingerprint`, including when confirming without edits. If any content
field (including CycloneDX `responses`) or variant/finding target pair changed
since the user opened the editor, approval returns `409` and leaves the newer
suggestion pending. The precondition is optional for existing clients.

If a legacy structured link becomes stale, approval is blocked until it is
reviewed. For historical targets that cannot be reassessed in the web UI,
inspect the saved target and `approval_fingerprint` from
`GET /api/assessments/<assessment_id>`. To reconfirm a saved link, compare
it to the current model with
`GET /api/assessments/<assessment_id>/risk-link-preview`, passing the exact
`variant_id`, `package`, `risk_id`, and (if present) `threat_id`. If you accept
the current reference, use the preview's `revision` as `confirmed_revision`.

In the body for `POST /api/assessments/<assessment_id>/approve` with
`Content-Type: application/json`, copy the fingerprint and exact target
identifiers from GET. Each `risk_links`
array replaces the **entire** link list for that target: omit links you want
to remove and project each retained link to `risk_id` and, if present,
`threat_id`. Do not copy GET-only fields such as descriptions or `stale`.
Add `confirmed_revision` only to links you reviewed against the preview.
Use `[]` to clear the target's list. Omitted targets retain their links,
which must still pass stale validation. Approval does not change the target set.

```json
{
  "expected_fingerprint": "<approval_fingerprint from GET>",
  "target_risk_links": [
    {
      "variant_id": "11111111-1111-1111-1111-111111111111",
      "package": "example@1.0.0",
      "risk_links": [
        {"risk_id": "R1"},
        {"risk_id": "R2", "threat_id": "T3", "confirmed_revision": "<revision from preview>"}
      ]
    }
  ]
}
```

**Request body (optional):**
```json
{
  "justification": "code_not_reachable",
  "impact_statement": "The vulnerable module is not built.",
  "status_notes": "Reviewed and edited before approval."
}
```

**Response:**
```json
{
  "status": "success",
  "assessments": [ { } ]
}
```

`400` if the assessment is not a pending AI assessment, the JSON body is not
an object, or the edits are invalid (including a supplied `status` field).
Invalid edits leave the pending suggestion unchanged.
`404` if it does not exist. `409` if another write changes the content
being validated, the fingerprinted targets change, or the row is no longer
pending at promotion time; reload the assessment and review it again.

### Reject an AI Assessment

Deletes a pending AI assessment. Approval and rejection are serialized for the
same assessment: a rejection cannot remove a row that has just been approved.

```
POST /api/assessments/<assessment_id>/reject
```

**Response:**
```json
{
  "status": "success",
  "deleted": ["uuid"]
}
```

`400` if the assessment is not a pending AI assessment. `404` if it does not
exist.

### Create Assessment

```
POST /api/vulnerabilities/<vuln_id>/assessments
```

**Request body:**
```json
{
  "packages": ["package-name@1.0.0"],
  "status": "affected",
  "variant_id": "11111111-1111-1111-1111-111111111111",
  "status_notes": "Confirmed by manual review",
  "impact_statement": "",
  "workaround": "",
  "responses": ["update"]
}
```

`variant_ids` (a list) may be given instead of `variant_id` to scope one
assessment to several variants. Set `"ai_generated": true` to create a pending
AI assessment (`origin` `"ai"`) instead of a `custom` one.
New AI assessments should cite evidence-backed modeled risks and threats
only in `status_notes`, and only when the citation and its supporting details
apply independently to every exact target. Notes are shared free text:
variant filtering and partial replacement do not rewrite them. The API
rejects non-empty `targets[].risk_links` with `400` but does not enforce
citation scope in free text. Structured links on custom assessments and
existing AI suggestions are unaffected.

One variant scope is required. Alternatively, supply a non-empty `targets` array of exact
`{"variant_id":"uuid","package":"name@version::supplier"}` pairs; it overrides flattened scope fields.
Packages must already exist and have an observed finding for this vulnerability in at least one selected variant; no package or finding is invented.
Selected variants must belong to one project. Unobserved cross-product pairs are omitted.
For `not_affected`, provide an accepted OpenVEX/CycloneDX justification; omit `justification` rather than sending an empty string for other statuses.
An optional ISO 8601 `timestamp` overrides creation time. Success returns `200`, invalid input `400`, database errors `500`.

**Response:**
```
{
  "status": "success",
  "assessments": [...],
  "assessment": { ... },
  "replaced": [ { "id": "...", "action": "trimmed", "variant_ids": ["..."] } ]
}
```

`replaced` is present only when an AI-generated write replaced a pending AI
assessment. Such a write replaces pending AI assessments on the same
vulnerability only on the (variant, package) targets it writes, in the same
transaction as the create, so a failed write leaves the old assessment
untouched. `action` is `"deleted"` when the old assessment had no other targets
left and `"trimmed"` when it also covered other targets (other variants or
packages) and keeps those; `variant_ids` lists the variants whose targets were
removed. Approved (`custom`) and
scan-imported assessments are never replaced.

### Batch Create Assessments

```
POST /api/assessments/batch
```

**Request body:**
```json
{
  "assessments": [
    { "vuln_id": "CVE-2024-1234", "packages": ["pkg@1.0"], "variant_ids": ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"], "status": "affected" },
    { "vuln_id": "CVE-2024-5678", "packages": ["pkg@2.0"], "variant_id": "11111111-1111-1111-1111-111111111111", "status": "not_affected", "justification": "code_not_reachable" }
  ]
}
```

Each item requires either `variant_id` or a non-empty `variant_ids` array. The
plural form takes precedence when both are present. One item creates one
assessment row covering every observed package/variant target; separate items
remain separate rows. If any item is invalid, nothing in the batch is written.

**Response:**
```json
{
  "status": "success",
  "assessments": [],
  "count": 2,
  "vuln_count": 2
}
```

On failure (`400` for an invalid payload, `500` for a database error) the same
shape is returned with `status` `"error"`, empty `assessments`, and the failures
listed:

```json
{
  "status": "error",
  "assessments": [],
  "count": 0,
  "vuln_count": 0,
  "errors": [ { "vuln_id": "CVE-2024-1234", "error": "variant_id is required" } ],
  "error_count": 1
}
```

### Update Assessment

```
PUT /api/assessments/<assessment_id>
PATCH /api/assessments/<assessment_id>
```

**Request body:**
```json
{
  "status": "not_affected",
  "status_notes": "False positive",
  "justification": "vulnerable_code_not_present",
  "impact_statement": "Component is not included in our build",
  "workaround": ""
}
```

Individual content fields are optional, but the JSON object must not be empty.
An existing `not_affected` assessment still requires a `justification` key when edited.
`update_timestamp` defaults to `true`; `false` preserves the timestamp, while an optional ISO 8601 `timestamp` selects it explicitly when updating.
`allowed_variant_ids` may restrict the edit to assessments whose complete current target set is within that non-empty UUID array (`409` on scope changes).
Targets must still reference observed package/vulnerability/variant combinations (`400` otherwise).
Editing a scan-imported assessment converts it to `custom`; editing pending AI keeps origin `ai` until explicit approval/rejection.
Changing status away from `not_affected`/`false_positive` clears justification and impact before other supplied fields are applied.

**Response:**
```
{
  "status": "success",
  "assessment": { ... }
}
```

### Delete Assessment

```
DELETE /api/assessments/<assessment_id>
```

Deletes the whole assessment and its targets. Pending AI assessments return `400`; use the reject endpoint instead. Missing assessments return `404`.

**Response:**
```json
{
  "status": "success",
  "message": "Assessment deleted successfully"
}
```

### Review Assessments (User-Created)

#### List Review Assessments

```
GET /api/assessments/review
```

Returns only user-created assessments (not scan-imported).

**Query parameters:** `variant_id`, `project_id`.

#### List Pending AI Assessments

```
GET /api/assessments/review/ai
```

Optional `variant_id` or `project_id` filters use UUIDs; a single variant takes precedence.
Returns `200` with an array of pending `origin: "ai"` assessments, their target/outdated metadata,
and `context_outdated` when project or variant context changed after assessment creation.
Malformed UUIDs return `400`. This endpoint does not approve suggestions.

#### List Custom CVSS and Time Estimates

```
GET /api/assessments/review/time-estimates
GET /api/assessments/review/custom-cvss
DELETE /api/assessments/review/time-estimates
DELETE /api/assessments/review/custom-cvss
```

GET accepts optional `variant_id` or `project_id` (variant takes precedence; malformed UUIDs return `400`).
Time estimates include nonzero records with `id`, `vuln_id`, nullable `variant_id`, integer-hour
`optimistic`/`likely`/`pessimistic`, corresponding `optimistic_iso`/`likely_iso`/`pessimistic_iso` duration strings,
and `vuln_texts`. Variant-scoped entries take precedence over an unscoped estimate for the same vulnerability.
Custom CVSS entries contain `id`, `vuln_id`, nullable `variant_id`, `version`, `vector_string`,
`base_score`, `author`, `origin`, and `vuln_texts`; scanner-authored records are excluded.
Scoped queries can include legacy unscoped data. Both return `200` arrays, including `[]`.

DELETE takes a nonempty JSON `ids` array of record UUIDs:

```json
{ "ids": ["11111111-1111-1111-1111-111111111111"] }
```

It deletes exactly those records atomically, not every record in a query scope.
Returns `200` with `{"status":"success","deleted":["11111111-1111-1111-1111-111111111111"]}`,
`400` for invalid IDs/body, or `404` if any record is absent (or is not custom CVSS for that endpoint).

#### Export Review Assessments

```
GET /api/assessments/review/export
```

Downloads one OpenVEX JSON document for a selected variant.

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `author` | string | Author name in the export (default: `"Savoir-faire Linux"`) |
| `variant_id` | UUID | Required. The single variant to export. |

**Response:** OpenVEX JSON file (`Content-Type: application/json`).

#### Import Review Assessments

```
POST /api/assessments/review/import
```

Upload an OpenVEX `.json` file into a selected variant. The uploaded filename is not used to select the target.

**Request:** Multipart form-data with the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `file` | file | OpenVEX `.json` document (required) |
| `variant_id` | UUID | Required target variant. |
| `timestamp_policy` | string | `"original"` (default) preserves statement timestamps; `"current"` uses import time |

**Response:**
```json
{
  "status": "success",
  "imported": 15,
  "skipped": 2,
  "errors": []
}
```

### Custom Data Import / Export

#### Export Custom Data

```
GET /api/assessments/review/export-custom-data
```

Exports handmade review assessments, pending AI assessments, custom CVSS scores,
and time estimates as a single JSON file. Pending AI assessments can be reviewed
from the **AI Assessments** tab after import.

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Restrict to selected variants; may be repeated. |
| `project_id` | UUID | Restrict to all variants in a project. |

**Response:** JSON file download (`Content-Disposition: attachment`) named `custom_data_<project-name>.json` when a project name is resolved, otherwise `custom_data.json`, containing:

```text
{
  "version": 2,
  "assessments": [...],
  "ai_assessments": [...],
  "cvss": [...],
  "time_estimates": [...]
}
```

Version 2 assessment records store their scope exclusively as exact target
pairs such as `{"variant": "x86", "package": "openssl@3.0"}`. Exported
records do not contain database variant UUIDs, so files can be transferred to
another VulnScout instance. CVSS and time-estimate records likewise identify
their variant by name. Legacy version 1 files remain importable; unsupported
future versions are rejected explicitly.

Returns `404` if there is no custom data to export.

#### Import Custom Data

```
POST /api/assessments/review/import-custom-data
```

Imports assessments, pending AI assessments, custom CVSS scores, and time
estimates from a custom-data JSON file. Imported AI assessments retain their
pending state and appear in the **AI Assessments** tab.

Accepts either:

- `multipart/form-data` with a `file` field containing a `.json` file and a required `project_id` form field.
- `application/json` body with the custom-data payload directly.

The JSON body must include the destination `project_id` UUID. Version 2 variant
names are resolved only within that project. Version 1 retains its legacy
variant ID/name resolution for existing backups.
The payload's optional `timestamp_policy` is `"current"` (default) or `"original"`; for multipart, it belongs inside the uploaded JSON, not a separate form field.
Do not supply `variant_id` query parameters: variants are selected from the file. Missing destination projects return `404`.

**Response:**
```json
{
  "status": "success",
  "assessments_imported": 12,
  "ai_assessments_imported": 4,
  "cvss_imported": 5,
  "time_estimates_imported": 3
}
```

Returns `400` for invalid format or unsupported content type.

#### Update an Existing Review Export

```
POST /api/assessments/review/export-update
```

Accepts multipart form-data: required `file` (a `.json` VulnScout custom-data or OpenVEX export),
required `project_id`, and one or more repeated `variant_id` fields belonging to that project.
OpenVEX requires exactly one variant; optional `author` defaults to the uploaded author or `Savoir-faire Linux`.
The uploaded format determines the output format. Current database records replace matching records,
records outside the selected variants are removed, and new records are appended while retaining matching order.
This updates the downloaded file, not the database.

**Response:** `200` JSON attachment using a sanitized uploaded filename; `400` for invalid format/body/scope,
`404` for a missing selected variant.

### Independent Reviews of Custom Assessments

These reviews are separate from the assessment itself, one per `(assessment, variant, finding)` target.
They never change the assessment's VEX verdict.

#### Read or Delete Reviews

```
GET /api/assessments/<assessment_id>/review
GET /api/assessments/<assessment_id>/reviews
DELETE /api/assessments/<assessment_id>/review
```

Singular GET and DELETE require query `variant_id` and either `finding_id` (UUID, takes precedence)
or `package` (exact package string ID). The resolved pair must be a target of that assessment.
Plural GET needs no query and returns every target's review.

**Responses:** singular GET returns `200` with `{"review":{...}}`; plural GET returns `{"reviews":[...]}`.
DELETE returns `200` with `{"status":"success","deleted":"<assessment_id>"}`.
Invalid IDs/targets return `400`; missing assessments or singular reviews return `404`.
Review objects have `id`, `assessment_id`, `variant_id`, `package`, VEX fields (`status`, `status_notes`,
`justification`, `impact_statement`, `workaround`, `responses`), `rationale`, `timestamp`,
`verdict` (`agrees` or `differs`, comparing VEX content), and `is_stale` (assessment changed since review).

#### Write a Target Review

```
PUT /api/assessments/<assessment_id>/review
```

Read the assessment first, then submit its current `assessment_fingerprint` as
`expected_assessment_fingerprint`, with a target and independently derived verdict:

```json
{
  "variant_id": "11111111-1111-1111-1111-111111111111",
  "package": "pkg@1.0::supplier",
  "expected_assessment_fingerprint": "fingerprint-from-assessment-response",
  "status": "not_affected",
  "justification": "vulnerable_code_not_present",
  "rationale": "The vulnerable implementation is absent from this target.",
  "responses": []
}
```

`finding_id` may replace `package`. `status` must be an OpenVEX status
(`under_investigation`, `not_affected`, `affected`, `fixed`); nonblank `rationale` is required.
`not_affected` requires an OpenVEX justification. Optional `status_notes`, `impact_statement`,
`workaround`, and `responses` are stored with the review; `responses` must be an array.
PUT creates or replaces the review for that target.

**Response:** `200` with `{"status":"success","review":{...}}`; `400` for invalid data/targets;
`404` for missing assessment; `409` if origin is not `custom` or the fingerprint no longer matches.
Fingerprint conflicts include `code: "assessment_changed"` and the current `assessment_fingerprint`; reread and reassess before retrying.

#### List Custom Assessments and Reviews

```
GET /api/custom-assessments
GET /api/assessment-reviews
```

Both accept repeated `variant_id` UUIDs or `project_id`; if both are supplied, variants must belong to that project.
Without a filter, results span all variants. Invalid identifiers/scope return `400`, and a missing explicitly
selected variant checked against a project returns `404`.

Custom-assessments accepts `has_review=true` (any reviewed scoped target) or `false`
(any unreviewed or stale scoped target), `order=timestamp_desc` (default) or `timestamp_asc`,
`limit` (integer >=1, default 50), and `offset` (integer >=0, default 0).
It returns a `200` array of custom assessment objects with scoped `packages`, `variant_ids`, `targets`,
`project_id`, `assessment_fingerprint`, `has_review`, and `target_reviews`
(`variant_id`, `package`, `has_review`, `is_stale`). Invalid pagination returns `400`.

Assessment-reviews additionally accepts `vulnerability_id` and returns `200` with an object keyed by
assessment ID, whose values are arrays of review objects (one per target). An empty scope returns `{}`.

---

## Documents

### Upload a Custom Template or Image Asset

```
POST /api/documents/templates
POST /api/documents/assets
```

Both require `multipart/form-data` with a single `file` field and save into the first writable template directory
(assets use its `assets/` subdirectory). Filenames are sanitized; uploading the same sanitized name replaces that file.

Templates allow `adoc`, `asciidoc`, `html`, `htm`, `md`, `markdown`, `csv`, `txt`, `json`, `xml`, `tex`, `j2`, `jinja`, and `jinja2`, up to 10 MiB.
**Template response:** `201` with `{"id":"custom.adoc","category":["custom"],"message":"Template imported."}`.

Assets allow genuine raster images matching `png`, `jpg`, `jpeg`, `gif`, or `webp`, up to 5 MiB.
SVG is not accepted by this upload endpoint.
**Asset response:** `201` with `{"name":"logo.png","message":"Asset uploaded."}`.

Both return `400` for missing/invalid upload or unsupported content, `413` when the applicable upload/request size limit is exceeded,
and `500` if no writable storage exists or saving fails. Discover saved resources through `GET /api/documents`.

### List Available Documents

```
GET /api/documents
```

Returns all available report templates and SBOM export formats.

**Response:**
```json
[
  { "id": "summary.adoc", "extension": "adoc | pdf | html", "is_template": true, "category": ["built-in"] },
  { "id": "CycloneDX 1.6", "extension": "json", "is_template": false, "category": ["sbom"] }
]
```

### Generate / Download Document

The list also includes image assets (`is_template: false`, `category: ["assets"]`).
`category` is always an array; `extension` may contain pipe-separated alternatives.

```
GET /api/documents/<doc_name>
```

Generate a report from a template or export an SBOM in the requested format.

**Path parameter:** `doc_name` — template name (e.g. `summary.adoc`) or SBOM format (e.g. `CycloneDX 1.6`, `SPDX 2.3`, `SPDX 3.0`, `OpenVex`).

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `ext` | string | Target output format / extension |
| `author` | string | Author name for the document |
| `client_name` | string | Client name for the document |
| `export_date` | string | Export date override |
| `ignore_before` | ISO datetime | Ignore vulnerabilities assessed before this date |
| `only_epss_greater` | float | Only include vulns with EPSS score above this value |
| `variant_id` | UUID | Restrict to one variant; takes precedence over `project_id` |
| `project_id` | UUID | Restrict to all variants of one project |

**Response:** File download with appropriate `Content-Type` and `Content-Disposition` headers. Supports JSON, XML, PDF, and HTML outputs depending on the template.

Without a scope filter, exports include global data. The same URL can download an asset by its name.

### Export Multiple Documents

```
POST /api/documents/export
```

Renders selected document formats for every variant in one project. `consolidated` creates one project-wide file per selection; `per_variant` creates one file per selection and variant. Both modes return a ZIP archive.

**Request body:**

```json
{
  "project_id": "11111111-1111-1111-1111-111111111111",
  "variant_ids": [
    "22222222-2222-2222-2222-222222222222"
  ],
  "mode": "per_variant",
  "documents": [
    { "name": "summary.adoc", "extension": "pdf" },
    { "name": "CycloneDX 1.6", "extension": "json" }
  ],
  "async": true
}
```

`variant_ids` selects one or more variants belonging to the project. When omitted, all project variants are exported. Reports support either output mode. SBOM selections require `per_variant` mode and cannot be mixed with reports in the same request. Document and extension pairs must match non-asset entries returned by `GET /api/documents`. Custom assets are resources used by report templates and cannot be exported directly.

With `"async": true`, returns `202 Accepted` with `{ "op_id": "export:<uuid>" }`. Watch `GET /api/events/stream` for a `done` operation, then download the retained ZIP from `GET /api/documents/export/<op_id>/download`. The archive is consumed on the first download and retained for up to one hour, subject to server limits. A repeat request or one after expiry normally returns `404` because the operation has been removed; request a new export rather than relying on `410` to identify those cases. An archive missing while its operation still exists can return `410`, and an unfinished export returns `409`. Without `async`, the response is a ZIP file (`Content-Type: application/zip`).

---

## Scans

### Import Scan Exports

```
POST /api/scans/import
```

Accepts an `application/json` scan export object, or a nonempty array of up to 200 exports from
`GET /api/scans/export`. Use exports from `/export-diff` or `/export-result`, not raw scanner/SBOM files.
Supported markers are `export_version: 1` and `export_format: "scan-diff"` or `"full-result"`.
Legacy full-result objects with neither marker remain accepted if they carry the required full-result fields.

Required metadata is `scan_id` (source UUID), `scan_type` (`import_sbom` or `vulnerability_scan`),
ISO 8601 `timestamp`, `project_name`, and `variant_name`. Names must resolve to an existing destination
project/variant; no destination UUID override is accepted.
`findings` is required; `packages` is required for SBOM imports.
Package entries use `package_name`, optional `package_version`, and optional `supplier`; findings add `vulnerability_id`.
Optional `scan_source`, `assessments`, and `newly_detected_assessments` preserve supported scan evidence.
The exported `diff` is ignored: the destination recomputes history against its own timeline.

Minimal empty-SBOM example (the named destination must already exist):

```json
{
  "export_version": 1,
  "export_format": "full-result",
  "scan_id": "11111111-1111-1111-1111-111111111111",
  "scan_type": "import_sbom",
  "timestamp": "2026-01-01T00:00:00Z",
  "project_name": "my-project",
  "variant_name": "default",
  "packages": [],
  "findings": []
}
```

The whole request is validated and written atomically. Imported scans receive new destination IDs.
Previously imported/existing duplicate scans are skipped; duplicate scan entries within one request return `409`.

**Response:** `201` with `imported_count`, `skipped_count`, and `scans` (one entry per imported scan:
`scan_id`, `source_scan_id`, `format` (`diff` or `full`), `project_name`, `variant_name`,
`package_count`, `finding_count`, `vulnerability_count`, `assessment_count`, `is_first`).
Top-level `scan_id`, `format`, and `is_first` describe the last imported scan (null when all are skipped);
top-level counts aggregate imported entries.
Errors: `400` malformed/unsupported payload, `404` missing destination, `409` conflicting entries,
`413` request-size limit, `500` persistence failure. No partial import is kept on failure.

### List Scans

```
GET /api/scans
```

Returns all scans with diff statistics compared to the previous scan of the same variant.

Optional `variant_ids` is a comma-separated UUID list. With it, `project_id` validates that all selected variants belong to that project; `project_id` alone does not filter this endpoint (use the project-scans URL).
Invalid filters return `400`, missing selected variants `404`.

**Response:** JSON array of scan objects including:
- `finding_count`, `package_count`, `vuln_count`
- `findings_added`, `findings_removed`, `findings_upgraded`
- `packages_added`, `packages_removed`, `packages_upgraded`
- `vulns_added`, `vulns_removed`
- `variant_name`, `project_name`, `is_first`
- `run_id`: operation queue id shared by the tool scans launched together, or `null`
- `run`: for a tool scan that shares its `run_id` with other tool scans of the same variant, the combined
  summary of that scan run (`id`, `scan_ids`, `sources`, `vuln_count`, `finding_count`, `assessment_count`,
  `newly_detected_vulns`, `newly_detected_findings`, `newly_detected_assessments`); `null` otherwise

### List Scans for a Project

```
GET /api/projects/<project_id>/scans
```

### List Scans for a Variant

```
GET /api/variants/<variant_id>/scans
```

### Update Scan Description

```
PATCH /api/scans/<scan_id>
```

**Request body:**
```json
{ "description": "Weekly CI scan" }
```

**Response:** Updated scan object.

### Delete Scan

```
DELETE /api/scans/<scan_id>
```

Deletes the scan and its observations. Findings that are no longer referenced by any observation are also removed.

**Response:**
```json
{
  "deleted": true,
  "scan_id": "...",
  "orphaned_findings_removed": 3
}
```

### Get Scan Diff

```
GET /api/scans/<scan_id>/diff
```

Returns a detailed diff between this scan and the previous scan of the same type (and source) for the same variant.

For **SBOM scans**, the diff is computed against the *scan result* — that is, the merged union of the SBOM and active tool-scan findings filtered by SBOM packages. This means the numbers are consistent with the Scan Result badges shown in the list view.

For **tool scans**, the diff reflects the change in the *global result* (SBOM ∪ tool scans) caused by this scan. Additionally, `newly_detected_*` and `all_*` fields provide the raw tool-scan contents.

**Response:**
```
{
  "scan_id": "...",
  "scan_type": "sbom",
  "previous_scan_id": "...",
  "is_first": false,
  "finding_count": 120,
  "package_count": 45,
  "vuln_count": 80,
  "findings_added": [...],
  "findings_removed": [...],
  "findings_upgraded": [...],
  "findings_unchanged": [...],
  "packages_added": [...],
  "packages_removed": [...],
  "packages_upgraded": [...],
  "packages_unchanged": [...],
  "vulns_added": [...],
  "vulns_removed": [...],
  "vulns_unchanged": [...],
  "newly_detected_findings": null,
  "newly_detected_vulns": null,
  "newly_detected_findings_list": null,
  "newly_detected_vulns_list": null,
  "all_findings": null,
  "all_vulns": null
}
```

| Field | Type | Scope | Description |
|-------|------|-------|-------------|
| `scan_type` | string | all | `"sbom"` or `"tool"` |
| `findings_unchanged` | array | all | Findings present in both the current and previous scan result |
| `packages_unchanged` | array | SBOM | Packages present in both scans |
| `vulns_unchanged` | array | all | Vulnerability IDs present in both scan results |
| `newly_detected_findings` | int\|null | tool | Count of findings new in the global result |
| `newly_detected_vulns` | int\|null | tool | Count of vulnerabilities new in the global result |
| `newly_detected_findings_list` | array\|null | tool | Finding objects newly detected in the global result |
| `newly_detected_vulns_list` | array\|null | tool | Vulnerability IDs newly detected |
| `all_findings` | array\|null | tool | All raw findings from this tool scan |
| `all_vulns` | array\|null | tool | All vulnerability IDs from this tool scan |

### Get Scan Global Result

```
GET /api/scans/<scan_id>/global-result
```

Returns every active finding, vulnerability, and package at the time of the given scan, combining SBOM and tool-scan data with source attribution. Tool-scan findings are filtered to packages present in the SBOM.

**Response:** JSON object with `scan_id`, `scan_type`, `findings`, `vulnerabilities`, `packages`, and `assessments`, plus `finding_count`, `vuln_count`, `package_count`, and `assessment_count`.
Packages, findings, and vulnerabilities carry `sources` arrays (SBOM document name/format or tool scan source), not an `origin` field.

### Export Scan Diff

```
GET /api/scans/<scan_id>/export-diff
```

Exports a single scan's diff as a cleaned JSON download. The response strips internal fields and normalises supplier names for a portable, human-readable report.

For **SBOM scans** the export includes `vulnerabilities`, `findings`, `packages`, `assessments`, and (when the scan is not the first) a `diff` object with `*_added`, `*_removed`, `*_upgraded`, and `*_unchanged` arrays.

For **tool scans** the export includes `vulnerabilities`, `findings`, `newly_detected_vulns`, `newly_detected_findings`, and `newly_detected_assessments`.

**Response:** JSON file download (`Content-Disposition: attachment`).

### Export Scan Global Result

```
GET /api/scans/<scan_id>/export-result
```

Exports a single scan's global result (SBOM + tool data merged) as a cleaned JSON download. The response includes `packages`, `findings`, and `vulnerabilities` arrays with source attribution.

**Response:** JSON file download (`Content-Disposition: attachment`).

### Export All Scans

```
GET /api/scans/export
```

Exports all visible scans, optionally filtered by variant or project.

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `variant_id` | UUID | Restrict to a single variant |
| `project_id` | UUID | Restrict to all variants of a project |
| `type` | string | `"diff"` (default) or `"total"` — selects the diff or global-result export format |

**Response:** JSON array of export objects grouped per variant, served as a file download (`Content-Disposition: attachment`).
No matching scans returns `200` with `[]`, without download headers. More than 200 matching scans returns `400`; reduce the scope. A missing requested project returns `404`.

### Preview and Delete Obsolete Data

```
GET /api/outdated-data
DELETE /api/outdated-data
GET /api/empty-scans
DELETE /api/empty-scans
GET /api/orphaned-vulnerabilities
DELETE /api/orphaned-vulnerabilities
```

These operations are global, not scoped by project/variant query parameters. Always fetch a fresh GET preview,
then send its **complete** candidate set in the DELETE JSON body. They are not arbitrary subset-deletion APIs.

| Endpoint | GET response (`200`) | DELETE body |
|----------|----------------------|-------------|
| `/api/outdated-data` | `candidate_ids` (`observations`, `assessments`, `package_pairs`), `packages`, `assessments`, `vulnerability_history_count` | `{"candidate_ids": <unchanged candidate_ids object>, "clear_vulnerability_history": false}` |
| `/api/empty-scans` | `{"scans":[...]}`; entries have `id`, `description`, `timestamp`, `project`, `variant` | `{"scan_ids":["<every preview scan id>"]}` |
| `/api/orphaned-vulnerabilities` | `{"vulnerabilities":[{"id":"CVE-2024-1234","assessments":0}]}` | `{"vulnerability_ids":["<every preview vulnerability id>"]}` |

Outdated cleanup removes stale observations, package/variant evidence, and assessment targets,
pruning shared rows only when no references remain. Its `package_pairs` are `{"package_id":"uuid","variant_id":"uuid"}` objects.
The DELETE `200` response contains counts: `assessments_deleted`, `assessment_targets_removed`,
`observations_deleted`, `sbom_packages_deleted`, `sbom_observations_deleted`, `findings_deleted`,
`vulnerabilities_deleted`, `packages_deleted`, and `vulnerability_history_deleted`.

The optional `clear_vulnerability_history` field defaults to `false` and must be a JSON
boolean. Set it to `true` to clear all rows in `vulnerability_history` globally, even for
active vulnerabilities and even when the outdated candidate sets are empty. This is not
an age-based policy: the preview count is informational and all rows present at deletion
time are cleared. Current vulnerability values, metrics, and `vuln_refresh` timestamps
are not reset by this option. Normal outdated cleanup still applies; future refreshes
can create new history. The `vulnerability_history_deleted` count covers this explicit
clearing only (zero when omitted), not cascading history cleanup for orphaned CVEs.

Empty scans are non-initial **tool** scans whose complete change statistics are zero;
DELETE returns `{"scans_deleted":0}` with the actual count.
Orphaned vulnerabilities lack scan/SBOM evidence, time estimates, and variant-scoped metrics;
DELETE returns `vulnerabilities_deleted`, `assessments_deleted`, and `findings_deleted` counts.

All DELETEs return `400` for an invalid/missing candidate body, `409` if the preview no longer matches current candidates
(fetch a new preview and review it), and `500` on cleanup failure. Empty complete candidate sets are allowed.

---

## NVD Refresh

These endpoints update cached NVD data (description, CVSS scores, references) for vulnerabilities already present in the database. Unlike the NVD scan, refresh does not create new findings — it only enriches existing `Vulnerability` records.

The NVD refresh endpoint accepts a `mode` field to select the NVD data source:

- **`local`** (default) — reads from the local NVD-FKIE advisory database; no network calls, no API key needed.
- **`api`** — queries the NVD REST API v2; requires network access and honours the `NVD_API_KEY` environment variable.

### Refresh a Single CVE

```
POST /api/vulnerabilities/<cve_id>/nvd-refresh
```

Fetches NVD data for the given CVE and updates the stored description, CVSS scores, and references.

**Request body:**
```json
{ "mode": "local" }
```

| Field | Type | Description |
|-------|------|-------------|
| `mode` | string | `"local"` (default) or `"api"`. |

**Response:** `200` with `{"vulnerabilities": [<updated vulnerability>]}`.
If the lookup verifies that there is no NVD record, the response is
`{"vulnerabilities": [], "outcome": "no_record"}`. An existing identifier
unsupported by NVD returns `{"vulnerabilities": [], "outcome": "skipped"}`.
Neither outcome changes stored vulnerability data.

**Error responses:**

| Code | `error_code` | Condition |
|------|--------------|-----------|
| `404` | — | Identifier is not stored. |
| `503` | `unavailable` | The local snapshot or API lookup failed, or its result could not be verified. |
| `429` | `rate_limited` | API mode only: NVD rate limit exceeded. |
| `401`/`403` | `unauthorized` | API mode only: API key rejected by NVD. |

### Refresh EPSS or GitHub Advisory Metadata

```
POST /api/vulnerabilities/<cve_id>/epss-refresh
POST /api/vulnerabilities/<ghsa_id>/ghsa-refresh
```

Neither endpoint needs a request body or accepts NVD's `mode` selector.
EPSS queries the EPSS API for an existing CVE and updates its score/fetched timestamps; percentile is returned transiently.
GHSA refresh accepts a `GHSA-xxxx-xxxx-xxxx` identifier and updates the advisory's published date/fetched timestamps from GitHub.
Identifiers are normalized to uppercase. Neither endpoint creates findings.

**Response:** `200` with `{"vulnerabilities":[<updated vulnerability>]}`.
EPSS returns `200` with `{"vulnerabilities": [], "outcome": "no_record"}` for
a verified miss or `{"vulnerabilities": [], "outcome": "skipped"}` for an
existing unsupported identifier. Neither outcome changes stored vulnerability
data. EPSS returns `404` for an unknown identifier and `503` for a failed or
unverifiable lookup.
GHSA returns `400` for invalid identifiers, `404` for missing local/upstream advisories,
`502` for other upstream HTTP errors, and `503` for network/unusable published-date data.

### Operation Queue and Event Stream

```
POST /api/operations
GET /api/operations
GET /api/events/stream
POST /api/operations/<op_id>/cancel
POST /api/operations/queue/<queue_id>/cancel
DELETE /api/operations/<op_id>
```

Submit scans and vulnerability-data refreshes as one ordered batch. Scans run in Grype, NVD, OSV, sbom-cve-check order on the pipeline lane, followed by NVD, EPSS, GHSA, and EUVD refreshes. A batch may expand to at most 100 operations.

**Request body:**
```json
{
  "jobs": [
    { "kind": "scan", "source": "grype", "variant_ids": ["<variant-uuid>"], "options": { "exclude_kernel": true, "exclude_native": false } },
    { "kind": "refresh", "source": "nvd", "variant_ids": ["<variant-uuid>"], "exclude_ids": ["CVE-2024-1234"] }
  ]
}
```

For a standalone refresh, supply `ids` instead of `variant_ids`. EUVD takes
CVE IDs and GHSA takes GHSA IDs. NVD and EPSS record known non-CVE targets as
unsupported without querying the provider. Scoped requests must contain only
targets in active findings in the selected scope; unknown and out-of-scope IDs
are both rejected. NVD API mode accepts at most 1000 CVE targets; unsupported
identifiers do not count toward this limit.
Deferred refresh jobs resolve the variant's newly discovered IDs after
preceding scans; `exclude_ids` omits the pre-scan baseline, including non-CVE
IDs for NVD and EPSS. Scan options `exclude_kernel` and `exclude_native`
default to `true` and `false`, respectively. `options.mode` accepts `"local"`
(default) or `"api"` where supported. Duplicate or invalid operations are
rejected before any job is queued; active conflicts return `409` with the
conflicting operation IDs.

**Response:** `202 Accepted` with `{ "queue_id": "q-...", "operations": [ ... ] }`. Each operation contains `op_id`, `kind`, `source`, `queue_id`, `position`, `status`, `progress` (`current`, `total`, `message`), `logs`, `error`, `result`, `scope`, and `cancellable`. `GET /api/operations` returns `{ "operations": [ ... ] }` with the current snapshot. Status values are `queued`, `running`, `done`, `error`, and `cancelled`; do not infer completion from the HTTP 202 response.

`GET /api/events/stream` returns `text/event-stream`. A fresh connection starts with a `snapshot` containing `seq` and `operations`. Each `operation` event replaces the full state for one `op_id`; `operation_removed` contains only the removed `op_id`. Idle clients receive `heartbeat` events every 15 seconds. Server shutdown sends `bye` and the client reconnects. For example, a fresh empty stream begins with:

```text
id: <epoch>:0
event: snapshot
data: {"seq": 0, "operations": []}
```

The cursor is instance-specific and changes on server restart. Reconnect with the **complete** `<epoch>:<seq>` `Last-Event-ID` header (or a URL-encoded `last_event_id` query parameter) to replay buffered updates. An invalid or too-old cursor yields a new snapshot. The SSE stream has a default limit of 32 concurrent clients (`VULNSCOUT_SSE_MAX_STREAMS`); requests above the limit return `503`. `GET /api/operations` is a diagnostic snapshot endpoint, not an automatic fallback in the web UI.

To stop one queued/running operation, `POST /api/operations/<op_id>/cancel` returns `200` with `{"status":"cancelling","op_id":"..."}` if accepted, `404` when no active operation has that ID, or `409` for a known non-cancellable operation. Cancellation of running work is cooperative, so wait for a `cancelled` event. `POST /api/operations/queue/<queue_id>/cancel` returns `{"cancelled": <count>}`. For terminal work, `DELETE /api/operations/<op_id>` returns `200` on dismissal or `409` if the operation is unknown or still active; dismissal does not remove its scan results. Upload, export, and boot-enrichment operations also appear in the stream, but not every kind supports cancellation.

Invalid job bodies or batches above 100 expanded operations return `400`; unknown variants return `404`, and active operation conflicts return `409`. The server may return `503` if the SSE stream or document export queue is full.

The registry and replay buffer are process-local, so a restart clears queued and retained operations. Terminal items remain for up to one hour unless dismissed sooner. For queue behavior and user-facing recovery, see {ref}`Operation Queue <operation-queue>`.

---

## Refresh Run Artifacts

Refresh artifacts are durable, exact-run records, not a time-window query over
field history. Queued refresh groups use the returned `queue_id` as `run_id`.
Pass `options.project_id` and/or `options.variant_id` in refresh jobs to record
the initiating scope; deferred jobs additionally record their selected variants.
Single-CVE refresh responses expose `X-Refresh-Run-ID`. Synchronous CLI refreshes
print their ID and accept a unique caller-provided `--run-id`. `latest` is
reserved for the route below and is rejected as a run ID.

```
GET /api/refresh-runs
GET /api/refresh-runs/latest
GET /api/refresh-runs/<run_id>
GET /api/refresh-runs/<run_id>/metadata
GET /api/refresh-runs/<run_id>/export?format=json|csv
```

All accept optional `project_id`, `variant_id`, `vuln_id`, `source`, `field`,
`kind=first_enrichment|changed`, and
`change_type=addition|modification|removal`. Scope uses immutable captured active
observation/package links, including shared CVEs, and removes other scopes'
package links. `latest` chooses by scoped target coverage, not by whether any
fields changed. Empty-target runs match only their captured initiating scope.
`limit` defaults to 100 (maximum 1000), `offset` to 0; pagination applies to
changes in detail responses and to runs in list responses. Exports include all
filtered changes without pagination. Coverage is never truncated or affected
by source/field/kind/change-type filters.

When no retained run matches, `GET /api/refresh-runs/latest` returns HTTP `200`
with JSON `null`. Exact-run detail, metadata, and export requests return HTTP
`404` for unavailable, expired or out-of-scope runs; they never substitute
another run. The metadata endpoint uses the list entry shape without loading
coverage, package links, or change bodies.

Detail/latest responses have this shape:

```json
{
  "run_id": "q-1234",
  "scope": {"project_id": "…", "variant_id": null},
  "sources": ["epss"],
  "source_status": {"epss": "complete"},
  "started_at": "2026-10-30T12:00:00+00:00",
  "finished_at": "2026-10-30T12:00:01+00:00",
  "status": "complete",
  "coverage": [
    {"source": "epss", "vuln_id": "CVE-2020-35492", "status": "complete",
     "error": null, "packages": []}
  ],
  "summary": {"refreshed_vulnerabilities": 1, "no_record_vulnerabilities": 0,
              "total_changes": 1, "changed_vulnerabilities": 1, "first_enrichments": 0},
  "changes": [
    {"vuln_id": "CVE-2020-35492", "source": "epss", "field": "epss_score",
     "before": 0.1, "after": 0.2, "kind": "changed", "change_type": "modification",
     "changed_at": "2026-10-30T12:00:01+00:00", "packages": []}
  ],
  "total": 1, "limit": 100, "offset": 0
}
```

Package links contain `package_id`, `package` (supplier-aware string ID), `name`,
`version`, `variant_id`, and `project_id`. Run lists return
`{runs: [...], total, limit, offset}`; each run has the detail metadata, `status`
and `summary` but no `coverage`, `changes`, `total`, `limit` or `offset`, so a
page only costs work for the runs it contains. Summary counts cover
the complete filtered change set, not just the current page; changed CVEs include
first enrichments. A zero-change run with complete coverage is successful.
`refreshed_vulnerabilities` counts distinct identifiers with at least one
`complete` outcome in scope. `no_record_vulnerabilities` counts distinct
identifiers with at least one `no_record` outcome in scope. One identifier can
count in both fields if its provider outcomes differ.
`running` means sources remain pending; `incomplete` means a source did not
finish successfully or a target has an unverified outcome.
Explicitly unsupported identifiers remain in coverage as `skipped` with a reason,
but are neither checked nor gaps. A verified NVD or EPSS miss is `no_record`:
it does not create a gap or supply a baseline for comparison. Failed or
unverified lookups and historical skips without verified reasons remain gaps.
Coverage statuses are `pending`, `complete`, `no_record`, `failed`,
`skipped` or `cancelled`; source statuses are `pending`, `complete` or `incomplete`.
Provider absence is not evidence of a removal.

Snapshots share the originating data-write transaction and store both sides,
including CVSS vectors under `cvss:<version>:<author>:<metric_id>`. Later refreshes,
live-data deletion, or field-history pruning cannot change the recorded outcomes.
Run and source summaries can correct an older incomplete label if its only gaps
were explicitly recorded as unsupported.
Unavailable, expired or out-of-scope exact runs return `404`, never another run.
The default retention window is 90 days; see
[CLI archival and cleanup](cli-refresh-runs.md).

Changes are recorded only when a value differs. Tracked lists (links, CPEs,
weaknesses, patch links, KEV sources) are compared as unordered collections, so
a provider returning the same entries in another order records no change, and
refresh timestamps alone are never tracked.

### Refresh Indicators of a Vulnerability

```
GET /api/vulnerabilities/<vuln_id>/refresh-indicators?project_id=…&variant_id=…
```

Returns, per source, the deltas of the latest retained refresh whose target for
this vulnerability completed, using the same scope visibility as the routes
above. This drives the **New**/**Updated** indicators of the vulnerability
details modal. A newer failed, skipped, cancelled or pending target never
replaces them and is reported as `later_attempt`. Reading the endpoint does not
acknowledge anything. Each supplied scope parameter must be a single valid UUID
and is returned in canonical form. Empty, malformed, or repeated scope parameters
return `400`. Omitting both parameters requests unscoped indicators. Returns
`404` for an unknown vulnerability.

```json
{
  "vuln_id": "CVE-2020-35492",
  "scope": {"project_id": "…"},
  "sources": [
    {"source": "nvd", "state": "changed",
     "run": {"run_id": "q-1234", "refresh_type": "full", "status": "complete",
             "source_status": {"nvd": "complete"},
             "started_at": "2026-10-30T12:00:00+00:00", "finished_at": "2026-10-30T12:00:05+00:00"},
     "later_attempt": null,
     "changes": [
       {"field": "cvss:3.1:nvd@nist.gov:<metric_uuid>", "indicator": "updated", "kind": "changed",
        "before": {"score": 7.5, "vector": "CVSS:3.1/…"}, "after": {"score": 9.8, "vector": "CVSS:3.1/…"},
        "changed_at": "2026-10-30T12:00:01+00:00", "current": true,
        "cvss": {"version": "3.1", "author": "nvd@nist.gov", "metric_id": "<metric_uuid>"}},
       {"field": "links", "indicator": "new", "kind": "changed", "before": ["…"], "after": ["…", "https://…"],
        "added": ["https://…"], "removed": [], "changed_at": "2026-10-30T12:00:01+00:00",
        "current": true, "cvss": null}
     ]},
    {"source": "epss", "state": "no_change", "run": {"run_id": "q-1234", "…": "…"},
     "later_attempt": {"status": "failed", "error": "HTTP 503", "run": {"run_id": "q-1300", "…": "…"}},
     "changes": []}
  ]
}
```

`state` is `changed`, `no_change` (checked, nothing differed) or `no_baseline`
(no completed check in scope). Several changes of one field within a run are
collapsed into their net effect. `indicator` is `new` for previously absent
values and lists that only gained entries, `updated` for modified values or
lists that lost entries, and `removed` for cleared values. List fields carry
`added` and `removed` entries. `current` is `false` once another write replaced
the refreshed value. `run.status` is `running` or `incomplete` for partial or
cancelled runs.

## Vulnerability History

Every change to a vulnerability's data is recorded, whichever path wrote it: SBOM import, scans, bulk refreshes or single-CVE refreshes. Tracked fields are the description, severity (`status`), published date, attack vector, EPSS score, links, weaknesses, affected CPEs, patch links, the ENISA EUVD fields, and scanner-level CVSS scores, keyed `cvss:<version>:<author>:<metric_id>`. CVSS records from the vulnerability API include `metric_id` so clients can match changes to the exact card. User-entered, variant-scoped CVSS scores are not tracked.

Each change stores the value it replaced, when it happened, and its source: `sbom`, `grype`, `osv`, `scc`, `nvd`, `epss`, `ghsa`, or `euvd`. The live value is not duplicated; the API derives the value each change produced. Values already stored when the history table was created get no row until their first change.

### List the Changes of a Vulnerability

```
GET /api/vulnerabilities/<vuln_id>/history
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `field` | string | Optional. Restrict to one field, e.g. `epss_score` or `cvss:3.1:nvd@nist.gov`. |

**Response:** Changes ordered oldest first. An `old_value` of `null` means the field got its value then, e.g. when the vulnerability was first imported.
```json
{
  "vuln_id": "CVE-2025-21758",
  "history": [
    { "field": "epss_score", "old_value": null, "value": 0.13707, "source": "sbom", "changed_at": "2026-09-16T15:05:10+00:00" },
    { "field": "epss_score", "old_value": 0.13707, "value": 0.14108, "source": "epss", "changed_at": "2026-09-29T20:11:36+00:00" }
  ]
}
```

Returns `404` if the vulnerability does not exist.

### Summarise Recent Changes

```
GET /api/vulnerabilities/history?since=<iso-8601>&source=nvd,epss
```

Counts changes recorded at or after `since`, optionally restricted to comma-separated sources.
This legacy time-window endpoint is not an exact refresh-run artifact and can
include concurrent writers; use `/api/refresh-runs/<run_id>` for attribution.

**Response:**
```json
{ "since": "2026-09-29T20:11:45+00:00", "total": 171, "vulnerabilities": 171, "fields": { "epss_score": 171 } }
```

Returns `400` if `since` is missing or is not an ISO 8601 timestamp.

### Export Changes as JSON or CSV

```
GET /api/vulnerabilities/history/export?since=<iso-8601>&until=<iso-8601>&format=json
GET /api/vulnerabilities/history/export?last_refresh=true&format=csv
```

Exports the existing field history, either within a time window or from each
vulnerability's latest refresh run.

| Parameter | Type | Description |
|-----------|------|-------------|
| `since` | string | Required unless `last_refresh` is set. Include changes at or after this ISO 8601 timestamp. |
| `until` | string | Optional. Exclude changes at or after this timestamp; must be later than `since`. |
| `last_refresh` | boolean | Optional (`true`, `1` or `yes`). For each vulnerability, export the changes of the most recent refresh run that updated it. Cannot be combined with `since` or `until`. |
| `source` | string | Optional. Comma-separated or repeated sources, e.g. `nvd,epss`. |
| `field` | string | Optional. Restrict to one tracked field. |
| `vuln_id` | string | Optional. Restrict to one vulnerability; case-insensitive. |
| `format` | string | `json` (default) or `csv`. |
| `project_id` | UUID | Optional. Restrict to vulnerabilities in the project's current active SBOM scope. |
| `variant_id` | UUID | Optional, repeated. Restrict to selected variants of `project_id`; requires that project. |

Timestamps without a timezone are interpreted as UTC. The interval is
`[since, until)`; omitting `until` includes every recorded change since `since`.
With `last_refresh`, a refresh run is the queued refresh (or CLI/single
vulnerability refresh) that recorded the changes, identified by the history
rows' `queue_id` and `refresh:<source>` operation. Filters apply before the
latest run is picked, so `source=epss` returns each vulnerability's latest EPSS
refresh changes. Refreshes recorded by the CLI or single-vulnerability refresh
endpoints before this option existed carry no run identifier and are skipped.
Without scope parameters, the export includes global history. With `project_id`
only, it includes all of that project's variants; repeated `variant_id` parameters
select a subset. Invalid UUIDs and variants outside the project return `400`; an
unknown project returns `404`. An empty current scope produces an empty export,
not global history. Scope reflects current active SBOM membership, not membership
at the time of each change.
JSON contains `since`, `until` (both `null` with `last_refresh`), `last_refresh`,
`total`, and a `history` array:

```json
{
  "since": "2026-10-01T00:00:00+00:00",
  "until": "2026-10-02T00:00:00+00:00",
  "last_refresh": false,
  "total": 1,
  "history": [
    {
      "vuln_id": "CVE-2025-21758",
      "field": "epss_score",
      "old_value": 0.13707,
      "value": 0.14108,
      "source": "epss",
      "changed_at": "2026-10-01T12:00:00+00:00"
    }
  ]
}
```

Rows are chronological, with the history row ID breaking timestamp ties.
Resulting values are reconstructed from subsequent history or the live value,
including subsequent changes outside the selected window or from other sources.
CSV has columns `vuln_id`, `changed_at`, `source`, `field`, `old_value`, `value`.
The value cells are JSON-encoded, multiline text is quoted, and formula-like
cells are escaped for spreadsheet use. An empty export is valid: an empty JSON
history or a CSV header only.

Returns `400` for missing/invalid timestamps, an invalid interval, `last_refresh`
combined with `since`/`until`, or an
unsupported format. History exports describe **recorded changes**, not provider
coverage or execution success. Overlapping refreshes, scans and imports can
contribute changes in the same interval. Deleting a vulnerability and its history
also removes it from future exports; archive exported files when needed.

---

## Scan Sources

`POST /api/operations` accepts `scan` jobs for `grype`, `nvd`, `osv`, and `scc` (sbom-cve-check). Each scan takes one or more `variant_ids`. The Grype job exports CycloneDX, runs Grype, merges the results and processes findings. NVD scans use the local advisory database by default; set `options.mode` to `"api"` to query NVD by CPE. OSV scans query every package PURL. SCC scans match packages against the local NVD-FKIE and CVEList databases. Progress and errors arrive as operation events, not separate per-scanner status responses.

The SCC databases live at `SBOM_CVE_CHECK_DATABASES_DIR` inside the container (default: `/cache/vulnscout/local_databases`). Set `$VULNSCOUT_SBOM_CVE_CHECK_DB_DIR` on the host to mount a shared clone, or `SBOM_CVE_CHECK_AUTO_UPDATE=1` to update before scans.

---

## SBOM Upload

### Upload SBOM Files

```
POST /api/sbom/upload
```

Upload one or more SBOM files for asynchronous processing.

**Request:** Multipart form-data.

| Field | Type | Description |
|-------|------|-------------|
| `files` | file(s) | One or more SBOM files |
| `project_id` | UUID | Target project |
| `variant_id` | UUID | Target variant |
| `refresh_sources` | repeated string | NVD, EPSS, GHSA, EUVD; use `none` to disable post-import refreshes |

**Response:** `202 Accepted`
```json
{
  "op_id": "upload:<uuid>",
  "scan_id": "...",
  "message": "Upload accepted. Processing started."
}
```

Follow the returned `op_id` in `GET /api/events/stream` (or `GET /api/operations`) for progress, completion, and errors. There is no separate upload-status endpoint.

The required project/variant must exist and the variant must belong to the project (`404` for missing entities, `400` for mismatches).
Optional `format` overrides SBOM format detection. Multiple files/companion SPDX archive members form one scan.
SPDX archives may use `.tar`, `.tar.gz`, `.tgz`, `.tar.xz`, or `.tar.zst` and must contain
`.spdx.json` or `.jsonld` documents.
Omitting `refresh_sources` defaults to EPSS; send `none` alone for no refresh. Unknown refresh sources return `400`.

---

## Agent Chat

The agent connection is process-wide: provider credentials, device sign-in state, and the selected model are
shared by every local client. Agent routes set no cookie and need no conversation header.
Responses use `Cache-Control: no-store`; credentials are never included in status responses.

All agent operations require a localhost host name and a trusted local client connection;
browser requests with an `Origin`, reads included, must match the server origin (`403` otherwise).
The bootstrap import gate does not apply to the routes of this section (it does to the AI queue routes below),
but individual operations can still fail when the provider, Copilot SDK, MCP server, or database scope is unavailable.
Agent POSTs return `200` on success, not `201`.

### Read Agent Status

```
GET /api/agent
```

Returns `200` with `authenticated`, nullable `login`, `configured` (bundled MCP server file exists),
`device_login`, `token_connected`, nullable `provider`, nullable `config_error`, `messages` (role/content objects),
`model`, and `usage` (`cost`, `input_tokens`, `output_tokens`, each nullable).
`messages` and `usage` are those of the main conversation of the {ref}`AI queue <api-ai-queue>`.

### Connect or Disconnect a Provider

```
POST /api/agent/provider
DELETE /api/agent/provider
```

POST accepts:

```json
{
  "provider": "local",
  "base_url": "http://localhost:11434/v1",
  "model": "my-local-model",
  "api_key": ""
}
```

`provider` is `openai`, `azure`, `anthropic`, or `local`.
Hosted providers require a nonblank `api_key`; local providers do not.
`model` is optional (at most 100 characters); when omitted/empty, the server discovers available models.
`api_key` is at most 4096 characters; control characters are rejected in these fields and URLs.
`base_url` is optional for OpenAI/Anthropic (their standard API defaults), required for Azure/local, and at most 2048 characters.
Hosted URLs require HTTPS; local URLs require HTTP and an allowed loopback/container host. URLs cannot include credentials, query strings, or fragments.

POST uses the supplied model or discovers the provider's model list; supplying a model does not itself probe the provider.
DELETE clears the provider. Both reset the AI conversations and persist configuration to `config.env`.
A connection change is refused while an AI request runs; it fails the waiting requests of conversations that have
history (`connection_changed`), and the other waiting requests run with the new connection.
**Response:** `200` with `{"provider":"local","model":"my-local-model"}` (DELETE uses null provider and resets the model).
Errors: `400` invalid configuration or model discovery failure, `409` another connection change in progress or
an AI request still running (`"The agent is already responding."`),
`500` persistence failure, `503` failure clearing the previous stored conversation.

### GitHub Device Sign-In and Sign-Out

```
POST /api/agent/auth
POST /api/agent/auth/poll
DELETE /api/agent/auth
```

No request bodies are needed. POST auth starts GitHub device sign-in and returns `200` with
`user_code`, HTTPS `verification_uri`, and polling `interval` in seconds. Complete sign-in at that URI.
POST poll uses the device code stored by the server; wait at least the returned interval between calls.

**Poll responses:** `200` with `{"status":"pending","interval":5}` while waiting (the interval can increase),
or `{"status":"connected","authenticated":true,"login":"account-name"}` on verified Copilot access.
`410` means the device code is missing/expired; start again.
`401` means sign-in was denied/failed or the account has no Copilot access;
`503` means GitHub/Copilot verification is unavailable; `500` means credentials could not be persisted.
Starting sign-in can also return `503`. Poll returns `409` while an AI request runs (the device code is kept).

DELETE signs out, clears provider/device credentials and the stored agent session, and returns
`200` with `{"authenticated":false,"cleanup_error":null}`.
A remote-session cleanup error may be reported in `cleanup_error` despite successful local sign-out;
persistence failure returns `500`, and `409` means an AI request is still running.
Successful sign-in persists credentials, resets the AI conversations, and resumes a paused AI queue.

### List or Select Models

```
GET /api/agent/models
POST /api/agent/model
```

GET returns `200` with `{"models":[{"id":"model-id","name":"Model name"}]}` for the current provider/Copilot account.
POST accepts `{"model":"model-id"}`; the string must be at most 100 characters, contain no control characters,
and identify an available model. It persists `AI_MODEL`, resumes a paused AI queue, and returns `200` with
`{"model":"model-id"}`. The running AI request keeps its model; waiting requests keep the model they were queued with,
except those queued before a provider or token was configured, which take the model selected when they start.
Errors: `400` invalid configuration/model, `503` unavailable Copilot model lookup;
POST additionally returns `500` if persistence fails.

(api-ai-queue)=
### AI Queue

```
GET /api/agent/queue
GET /api/agent/queue/stream
POST /api/agent/queue
DELETE /api/agent/queue
GET /api/agent/queue/requests/<request_id>
DELETE /api/agent/queue/requests/<request_id>
POST /api/agent/queue/requests/<request_id>/stop
POST /api/agent/queue/requests/<request_id>/retry
GET /api/agent/conversations/<conversation_id>
DELETE /api/agent/conversations/<conversation_id>
DELETE /api/agent/conversations
POST /api/agent/conversations/main/reset
```

The server runs AI requests from one process-wide queue shared by the web UI
and CLI. Up to five independent actions (`assess`, `review`, or `context-import`)
can run at once, in any combination. The chat lane runs one message independently;
the requests of one conversation run in order. These routes have the same localhost/origin checks and
`Cache-Control: no-store` as the other agent routes, but return `503` until the import finishes, except the stream.
The queue is process-local: a restart forgets it.

POST queues actions:

```json
{
  "conversation": "per-action",
  "source": "web",
  "actions": [
    { "kind": "assess", "vuln_id": "CVE-2024-1234", "key": "assess:CVE-2024-1234" },
    { "kind": "review", "assessment_id": "<assessment-uuid>", "variant_id": "<variant-uuid>" }
  ],
  "model": "model-id",
  "timeout": 900,
  "context": { "page": "vulnerabilities" },
  "require_ready": false
}
```

Assess, review and context-import actions go to `per-action` (one new conversation per action key); a message
(`{"kind":"message","text":"..."}`, at most 8000 characters) goes to `main` or to an existing conversation ID.
A `context-import` action's `text` prompt is at most 8000 characters and may contain line feeds (LF) and
horizontal tabs. Other control characters are rejected.
`source` (at most 100 characters) names the client. `actions` lists 1 to 500 actions; each may set a `key`
(at most 500 characters, derived from the action otherwise) and its own `context`. Assess actions take an optional
`targets` list of `{variant_id, package}` pairs (the active targets in scope otherwise); `vuln_id` is uppercased.
Review actions take optional `variant_id` and `finding_ids` restrictions, and an optional `fingerprint` of the
assessment content (the CLI pins it at selection, so an assessment edited while the review waits fails as changed;
the content is pinned when the turn starts otherwise). `model` pins the model; without it, a request takes the
configured model, when queued if a provider or GitHub token is configured and when it starts otherwise (its
`model` is `null` until then). Retrying it or changing the connection resolves it again. `timeout` (1 to 3600
seconds) defaults to the action's default. The call is atomic: an invalid action queues nothing.

**Response:** `202` with `{"requests":[{"id":"...","key":"...","conversation_id":"..."}],"skipped":[{"key":"...","request_id":"...","request_ids":["..."]}]}`.
Actions whose key is already queued, running, or failed are skipped, except a review whose key is held only by
failed requests pinned to another `fingerprint`: those leave the queue (still found by ID) and the review is
queued afresh. A skipped action reports the request holding its key and `request_ids`, every request of that
action (its finished batches included) in batch order. Errors: `400` invalid body or action,
`404` unknown conversation, `409` archived conversation, and with `require_ready`, `409` with
`{"code":"no_ai_config"|"invalid_config"|"github_signed_out","error":"..."}` when no request could run now.

`GET /api/agent/queue` returns `{epoch, seq, paused, requests, history, conversations, connection_revision}`. `requests` lists the
waiting (`queued` with a `position`, or `failed`) and `running` requests; `history` the last 50 finished ones;
`conversations` their summaries (`id`, `title`, `kind`, `profile`, `archived`, `created_at`, `last_used`,
`message_count`, `usage`, `live`). `paused` is null or `{code, reason}` when requests wait for a working
connection; signing in, changing the provider, or selecting a model resumes the queue. `connection_revision`
changes whenever the agent connection or selected model changes, so clients reload their sign-in state and models.
`GET /api/agent/queue/requests/<id>` returns one request with its full `result`, while it is active or among the
last 1000 finished ones (`404` otherwise). Request statuses are `queued`, `running`, `failed`, `done`, and `cancelled`;
`error_code` tells why one failed or was cancelled (for example `timeout`, `mcp`, `skills`, `unavailable_model`,
`connection_changed`, `stopped`, or `removed`).

`DELETE /api/agent/queue` removes the waiting requests and returns `{"removed": <count>}`. For one request, DELETE
returns `{"status":"removed"}` (`409` while it runs); stop returns `{"status":"stopping"}` for a running request
(it ends `cancelled`, keeping what it saved) or `{"status":"removed"}` for a waiting one; retry queues a failed
request again and returns `{"status":"queued"}` (`409` otherwise). Unknown requests return `404`.

`GET /api/agent/conversations/<id>` returns a conversation summary with its `messages` (`main` is the chat
conversation). DELETE deletes a finished action conversation and returns `{"deleted":1}` (`409` for `main` or while
it has requests); `DELETE /api/agent/conversations` deletes every action conversation without requests and returns
`{"deleted": <count>}`. `POST /api/agent/conversations/main/reset` starts the main conversation afresh, keeping its
waiting messages, and returns it (`409` while one of its messages runs).

`GET /api/agent/queue/stream` returns `text/event-stream`, like the operation event stream: a `snapshot` (the queue
snapshot) first, then `queue` (`requests`, `history`, `conversations`, `paused`, `connection_revision`), `request_progress`
(`request_id`, `conversation_id`, `live` with the partial reply, tool activity, and progress text, at most 10 per
second), `conversation` (one conversation summary), `agent_write` (`tool`, `request_id`, `conversation_id` when a
request saved an assessment or review), `heartbeat`, and `bye`. Reconnect with the `<epoch>:<seq>`
`Last-Event-ID` to replay the last 64 events; otherwise a new snapshot is sent. Both streams share the
`VULNSCOUT_SSE_MAX_STREAMS` limit (`503` above it). The stream is available before the import finishes.
