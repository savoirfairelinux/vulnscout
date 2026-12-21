# Refresh Changes

Open **Refresh** in the navigation bar to inspect persisted vulnerability-data
refresh runs. Start a refresh with **Refresh Vulnerability Data** on the right
of the **Refresh History** bar. Choose
**Complete refresh** for every available provider or **Custom refresh** to choose
providers, then **Start**. The action uses vulnerabilities in the selected scope,
not table filters. Detailed progress is shown in the operation queue.
Per-provider cancellation remains available in the refresh menu, and status
banners appear above **Refresh History**. The completion banner reports
how many distinct CVEs had data changes, not how many were checked. If the run
includes GitHub Advisory Database, it counts changed CVEs and advisories together
as vulnerabilities. Open the refresh result to inspect individual field changes.
Queued work continues after navigating away. Each launch records one refresh run
containing all selected providers. Loaded data and run results update once after
every step finishes, fails or is cancelled, not after individual providers.
Accepted refreshes appear immediately as one operation-queue task with provider
steps, without waiting for the first streamed progress update.
Failed or deferred lookups leave coverage incomplete even when queued jobs
finish. The banner names the affected providers when known and still reports
observed changes. EPSS batches are retried up to twice for temporary DNS
failures and network timeouts. A successful NVD or EPSS lookup that returns no
record is reported as **No record**. Like an explicitly unsupported identifier, it
does not leave a coverage gap, but it does not supply a comparison baseline
or remove previously stored data. Older artifacts with an unverified
**Provider record unavailable** reason retain their original classification.
This view does not run scanners or duplicate the
vulnerability's
[Data history](web-vulnerability-details.md#data-history).

## Exporting Vulnerability History

Use **Export history** in the **Refresh History** toolbar to download recorded
vulnerability field changes for the selected project. All project variants are
selected initially; adjust the variant selection before continuing. The export
uses the selected variants' current active SBOM scope and downloads directly as
JSON or CSV, without creating a queued operation.

Choose a **Time window** or the **Latest refresh**. A time window requires an
inclusive **Since** time and accepts an optional exclusive **Until** time,
entered in the local timezone. Latest refresh groups changes by the most recent
refresh that updated each vulnerability and only offers refresh providers as
sources. Both modes can be filtered by source.

An empty result is a valid download, not proof that a refresh completed
successfully. Concurrent operations can contribute changes in the same time
window. Refresh history can be exported; importing history is not supported.

## Scope and Run Selection

The project and variant selector controls visibility. A shared CVE can appear
in every captured project/variant scope where it is relevant; it is not limited
to the scope that initiated the refresh. Package links and coverage are scoped
by the server. The selector already identifies the viewing scope, so internal
project, variant, package and run IDs are not repeated in the page.

Use one project (all its variants) or a single variant. Variant comparisons are
not result scopes; the page asks you to select a project or variant rather than
silently broadening the results to the whole project. Refreshing from a
comparison still targets only its vulnerabilities.

Runs follow the Scan tab's timeline,
with provider markers, dated cards, status badges and highlighted change counts.
Cards distinguish **Full refresh** (including custom provider selections) from
**Individual refresh** launched from a vulnerability's details. One individual
CVE refresh records NVD, EPSS, and ENISA EUVD / EU KEV together; GHSA refreshes
record GitHub Advisory Database. Use **Hide individual refreshes** to filter
them out. Older runs without recorded origin are labelled **Refresh type unknown**
and remain visible when this filter is enabled.
Use **View Refresh Result** to open a fullscreen popup like the Scan result popup.
Its **Changes**, **Coverage** and **Overview** sections present results in tables.
The timeline stays visible when no result is open. Use **Previous runs** and
**Next runs** to browse the history. Selected runs have a shareable
`/refresh?run=…` URL that opens their popup directly. Close it with **Close**,
Escape or the backdrop. An unavailable or out-of-scope run is explicitly reported.
The page never silently substitutes another run.

Run identifiers remain in shareable URLs; providers, start/end dates and status
are displayed without internal IDs.
Opening a result retrieves the persisted records, including after a browser
reload or server restart. It does not refresh provider data, acknowledge changes,
or clear another user's indicators.

The vulnerability details modal shows **New** and **Updated**
[refresh indicators](web-vulnerability-details.md#refresh-indicators) derived
from these runs, each linking back to its run on this page.

## Counts and Coverage

Each card shows distinct vulnerabilities refreshed (successfully checked by at
least one provider), distinct vulnerabilities changed, and field changes, in
that order. A successful check counts even when no field changed. Counts are
restricted to the selected scope; partial provider failures are shown separately.
Exact-run JSON and CSV exports include the origin and these same summary counts.
Older runs retain their recorded coverage and have an unknown origin; historical
field-history exports continue to group changes by the shared refresh run ID.

The **Coverage** tab badge counts distinct targeted vulnerabilities in the selected
scope across all providers. The tab still lists each provider's outcome separately.

**Targeted**, **Checked**, **Changed**, **No record**, **Skipped**, **Failed**, **Cancelled**
and **Pending** count distinct vulnerability IDs, not source/ID pairs. One ID checked by
several providers is counted once in each applicable category. Categories can
overlap: for example, NVD can succeed while EPSS fails for the same CVE.
An unsupported identifier still counts as **Targeted** and **Skipped** for its
provider, never as **Checked**.
Open **Overview** for the distinct counts or **Coverage** for per-source totals
and each vulnerability's outcome and reason. Incomplete runs show unchecked
targets first; use **Show all target outcomes** to include successful checks.
Counts describe the whole selected run in the viewing scope, not just the
displayed outcomes, current page or change filter.

- **No refresh / no baseline** means no matching recorded run exists. Earlier
  values may predate run tracking; this does not establish that nothing changed.
  This is a normal empty state, not an API error.
- **First enrichment** means a field had no previous recorded value. It is an
  addition without a baseline, not a modification to a known prior value.
- **Zero changes** on a complete run is distinct from an absent run. A
  completed lookup without a record cannot establish that data is unchanged.
- **Running** shows committed changes so far; reload to retrieve progress.
- **Incomplete**, cancelled coverage and provider failures retain committed
  changes while exposing coverage gaps. They do not prove unchanged data.

## Inspecting Changes

Filter by source or change type (first enrichment, additions, modifications,
confirmed removals). Filtering is applied on the server before pagination.
The **Changes** table shows each field's before/after values, provider, timestamp
and relevant package links, with one row per field change.
CVSS entries identify the version, author and metric; scores and vectors remain
inspectable. Long descriptions, lists and vectors wrap and scroll.

Only recorded changes are shown. A missing provider response is never interpreted
as a removal. Collection changes show their additions/removals relative to the
recorded prior value.

**Open vulnerability** links to that CVE in the Vulnerabilities table. Relevant
package links filter that table to the package and CVE in the current scope.
Historical packages may no longer be present in the active SBOM table.

**Previous changes** and **Next changes** page through field changes. A CVE with
many field changes may continue on the next page; the **Changed** CVE count is
still distinct across the entire run.
