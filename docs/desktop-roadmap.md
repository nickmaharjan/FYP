# Desktop conversion: first 10% and team plan

This is the proposed conversion plan for the four-person team named in the project proposal. Task ownership is a suggested allocation, not a claim that those members have completed the work.

## Completed first 10% foundation

- Added a native Windows desktop entry point using Python's built-in Tkinter.
- Reused the existing local analysis pipeline and tool discovery instead of duplicating forensic code.
- Added an investigation home, recent case list, tool readiness view, evidence pickers, background analysis, and a report-opening action.
- Added `start-desktop.ps1`; the browser dashboard can remain available while the native desktop conversion proceeds.
- Applied the visual redesign detailed below to both the desktop shell and the existing browser interface.

This is an initial development shell. It does not yet package a Windows installer, install or update third-party tools, isolate privileged binaries, or provide production release handling.

## Case management increment (November 2026)

- Searchable case library: lists every case folder, newest first, with status, evidence integrity, finding count and start time. Interrupted analyses appear as `incomplete` instead of being hidden.
- In-app case review: double-click a case to see headline metrics, integrity and warnings, with tabs for findings (filter by source, severity and text; JSON detail pane), UTC timeline (ISO date-prefix range and text search), cross-tool correlations, and per-tool run outcomes.
- Filtered findings export to CSV, with spreadsheet-formula neutralization.
- Cancel a running analysis from the desktop: the current tool process is stopped, remaining tools are skipped, and a partial `cancelled` case and report are still saved.
- Case-library logic lives in `src/mobile_df/case_library.py` (no GUI dependency) and is covered by `tests/test_case_library.py`.

## Desktop workflow increment (November 2026)

- Live analysis progress: a progress bar, elapsed time, and a per-tool state (waiting, running, success with finding count, partial, failed, timeout, skipped). Tools that do not apply to the evidence type are shown as skipped. Logic: `src/mobile_df/progress.py`.
- Per-case tool selection: the new-case form has a checkbox per tool; tools that are not installed are disabled.
- Settings screen, saved to `data/settings.json` (ignored by Git): case data folder, YARA rules file, indicators file, tool timeout, SQLite row limit, image sector offset, and default tool selection. Values are validated before saving. Before this change the desktop never passed a YARA rules file, so YARA was always skipped in desktop analyses. Logic: `src/mobile_df/settings.py`.
- Case archive: archive and restore cases (moved to `<case data folder>/_archive`, nothing deleted) and permanently delete a case workspace after confirmation. Delete only accepts a case folder directly inside the case library or its archive; original evidence is never inside a case folder and is not touched.
- Covered by `tests/test_desktop_workflow.py`, including a check that the progress model matches real pipeline messages.
- Re-run interrupted cases: the pipeline now writes `status.json` before any tool runs, recording the evidence path, tools, limits, YARA rules and indicators. Opening an `incomplete` case in the desktop offers to re-run it with exactly those options in a new case folder; the interrupted folder is kept for archive or deletion. Re-run is refused, with the reason, when the evidence or rules have moved, or when the case predates this change. Logic: `rerun_options()` in `src/mobile_df/case_library.py`; tests: `tests/test_resume.py`.
- Case handoff: **Export handoff ZIP** on the case review screen (and `python -m mobile_df.handoff export|verify`) packages a finished case with a per-file SHA-256 manifest and a `.sha256` file for the ZIP, so a recipient can verify nothing changed. Evidence working copies are never packaged; native tool output is opt-in. Logic: `src/mobile_df/handoff.py`; tests: `tests/test_handoff.py`.

## Milestone integration increment (18 November 2026)

Cross-stream work toward the 50% gate (each line names the stream it advances):

- Forensic integrations: The Sleuth Kit adapter now reads `fls -m` body files, so disk images get a real timeline (MACB-labelled modified/accessed/changed/created times), deleted entries are flagged, NTFS `$FILE_NAME` times are kept, and a `$STANDARD_INFORMATION`-before-`$FILE_NAME` creation time is reported as a review lead. FAT times are read as UTC so results do not depend on the examiner's time zone.
- Forensic integrations: clear failure states. ExifTool per-file errors (for example encrypted files) make the run `partial` with the count and file names, instead of `failed`; step-level reasons now reach the tool run.
- Dependency manager: `tool-packs.json` is the single list of pinned packs for `setup.ps1` and the new `mobile_df.registry` (tool purpose, licence, install source, detected version, pack SHA-256 verification, licence notices). Every case records each tool's version.
- Verification and evaluation: `mobile_df.benchmark` repeats both controlled fixtures, scores them, and writes accuracy and timing tables; a new `image_file_time` expectation checks image timestamps. Results are in [evaluation](evaluation.md).
- Desktop: **View logs** on the TOOL RUNS tab (command, exit code, stderr/stdout tail, read only from the case logs folder), tool versions per run, and a Tool readiness screen with versions, pinned pack versions, licences, **Verify tool packs** and **Licence notices**.
- Documentation: [installation guide](installation.md) with online/offline install, checks, first controlled case and troubleshooting.
- Tests: `tests/test_integrations.py` (52 tests in total).

Gate status after this increment: create/resume/review is in place; documented install with verified packs exists but there is no in-app install/update yet; adapters log versions and distinguish partial from failed, but Plaso still has no real runtime; a reproducible controlled evaluation and installation guide exist, but real Android datasets are still needed.

## Installer, Plaso runtime and fixtures increment (18 November 2026)

- Dependency manager: in-app install, update and repair of the pinned tool packs (`mobile_df.installer`, desktop Tool readiness buttons with progress and cancel, offline kit support). HTTPS-only downloads, SHA-256 checked before unpacking, unpack beside the old copy and swap only when complete, path-traversal-safe unpacking, `tools.local.json` updated without losing other entries, installed versions recorded.
- Forensic integrations: Plaso runs through the official Docker image with read-only evidence, no network and container-path mapping, so Windows hosts have a supported Plaso route. Not yet run against the real image here (Docker not running).
- Verification and evaluation: ZIP export and Android `.ab` backup fixtures; the benchmark now covers four evidence types, all passing 3/3 runs. Documented that YARA cannot see inside compressed backups.
- Desktop usability: a setup checklist on the home screen (tool packs, YARA/MVT, YARA rules, writable case folder, optional Plaso) with links to fix each item; it disappears when everything is done.
- Tests: `tests/test_installer_plaso.py` (61 tests in total).

Gate status: (1) create/resume/review: done. (2) discover and install supported tools through documented local flows: done for the portable packs; Python packages still come from `setup.ps1`. (3) adapters with logged versions and clear failure states: done, except a real Plaso run still needs to be recorded. (4) reproducible controlled evaluation and installation guide: done for synthetic fixtures; real authorised Android datasets and a clean-machine install test remain.

## Split image support (19 November 2026)

- Forensic integrations: split disk images (EnCase `.E01`/`.E02`/... and raw `.001`/`.002`/...) are found from the first segment, hashed, copied and verified as one evidence set, and passed to The Sleuth Kit correctly. An incomplete EnCase set is detected from its final `next`/`done` section and reported by name as a case warning and as the Sleuth Kit failure reason. Found by testing `nps-2008-jean.E01` without its `.E02`. Tests: `tests/test_segments.py`.

## First real Android dataset (21 November 2026)

- Verification and evaluation: the public Android 9 Google Pixel 3 reference image (Digital Corpora, hash-verified) was analysed end to end in under 11 minutes: 101,224 findings, integrity verified, and SMS coverage compared with the author's answer sheet. See [evaluation](evaluation.md#public-android-9-reference-image-google-pixel-3-21-november-2026).
- Forensic integrations: SQLite now keeps binary data stored in `TEXT` columns (Chrome `History` was being skipped), reads the remaining tables when one fails, and reports `partial` instead of `failed`. Tests: `tests/test_sqlite_robustness.py`.
- Open: the 50,000-finding cap per tool is too low for a whole phone.

## Case summary and grouped findings (23 November 2026)

- Desktop: case review now opens on a **Summary** tab written in plain language: a one-sentence headline (evidence type, run time, how many tools worked or were not used, whether the evidence changed), what was found by category with counts, *Needs your attention* (failed or partial tools with their reasons, leads, warnings, integrity), when the activity happened (date range and busiest days, ignoring times created by the analysis itself), each tool's outcome in plain words, and the evidence integrity.
- Desktop: findings are grouped into **Messages, Calls, Contacts, Web & searches, Locations, Photos & media, Accounts, Apps & usage, Device & settings, Files & system, Leads to check, Tool problems** and **Evidence files**. A category filter and column were added to FINDINGS; clicking a box on the summary opens those findings. Categories come from what each finding already records (ALEAPP report name, SQLite database and table, ExifTool file type, Plaso data type), so nothing in `results.json` changes. Logic: `src/mobile_df/summary.py`; tests: `tests/test_summary.py`.
- Evaluation: the complete two-segment jean image and the first real Plaso run (Docker) are recorded in [evaluation](evaluation.md#nps-2008-jean-disk-image-complete-set-22-november-2026).
- Readable findings (24 November 2026): every finding gets one plain sentence, for example *Received SMS from +1555...: "..."*, *Missed call with +1984...*, *Visited A — https://...*, *Deleted file Users/a.txt, 1,234 bytes*. It's built from the SQLite table (SMS, calls, browser history), the most useful ALEAPP columns (markup removed, tokens and passwords never repeated), ExifTool type/date/camera/GPS, Sleuth Kit MACB flags and Plaso's own message. It appears in the desktop FINDINGS and TIMELINE tables (raw values stay in the details panel), in the CSV export (`category` and `what` columns) and in `report.html`. The HTML report and the browser dashboard now open on the same Summary, with clickable category boxes, a category filter and a readable *What* column; raw records are under *Technical details*. `results.json` is unchanged: the summary, categories and text are added only to the display copy (`enrich()` in `src/mobile_df/summary.py`). Tests: `tests/test_readable.py`.
- December 2026:
  - **Printable report** (case screen, or `mobile_df.cli report`): short A4 HTML and PDF with case details, hashes, a selection of findings per category, tools, limitations and sign-off.
  - Identical files are analysed once by SQLite and YARA, and the finding cap is shared between categories for SQLite, ALEAPP and Plaso.
  - Plaso: from/to dates in Settings, and Plaso's Android parsers on phone extractions.
  - Whole-disk images: the partition is found automatically when the image offset is 0.
  - Phone archives that contain links are unpacked; the links are listed, not created.
  - Pictures can be previewed in the findings list.
  - The same message, call or web visit reported by several tools is shown once, with every source; many more time columns reach the timeline.
  - Evidence is hashed and copied several files at a time (about six times faster on small files), each tool's CPU time and peak memory are recorded, and the interactive report stays small enough to open. See [evaluation](evaluation.md).
  - A [usability test plan](usability-test.md) is ready; no session has been run.
  - Hashing, copying and unpacking show a percentage and stop on Cancel, which removes the incomplete copy. A case is refused at the start when the drive has too little free space.
- January 2027: ext4, bug report and AndroidQF fixtures, a seven-case benchmark and a scripted desktop checklist complete the November to January testing milestone; see [milestone acceptance](evaluation.md#milestone-acceptance-31-december-2026-to-2-january-2027). AndroidQF folders are recognized automatically, and a stopped Docker is named as the reason when Plaso fails.
- Still open: clean-machine install test; newer public Android images; performance and usability tests.

## Proposed work split to reach 50% by September 20, 2027

Current planning date: November 11, 2026. The earlier September 20, 2026 date has passed; this plan assumes the next September 20 checkpoint. By that checkpoint, finish desktop case management, tool setup and compatibility, integrated analysis/report review, and the first evaluation/release candidate. Treat each stream as roughly 10% of the total product, for a combined 40% after the current 10% shell.

| Member | Proposed ownership | Checkpoints |
|---|---|---|
| Nick Maharjan | Desktop shell and case management: navigation, case library, progress/cancel, settings, error recovery, native report handoff | Nov 2026-Jan 2027: workflows and interaction spec; Feb-Apr: case lifecycle; May-Jul: usability fixes; Aug-Sep: integration and handoff |
| Niraj Bam | Dependency manager: detect versions, permitted tool packs, install/update paths, checksums, license notices, offline setup | Nov 2026-Jan 2027: platform/license matrix; Feb-Apr: detector and tool registry; May-Jul: install/update packs; Aug-Sep: verify package states and offline flow |
| Roshan Rauniyar | Forensic integrations: adapter compatibility, Plaso runtime path, cancellation/logs, normalized output and evidence provenance | Nov 2026-Jan 2027: adapter matrix and fixtures; Feb-Apr: adapter upgrades; May-Jul: Plaso and cross-tool correlation; Aug-Sep: compatibility pass |
| Sachin Gautam | Verification and evaluation: controlled datasets, expected findings, accuracy/resource measures, documentation and packaging QA | Nov 2026-Jan 2027: test plan and datasets; Feb-Apr: functional/coverage results; May-Jul: performance/reliability study; Aug-Sep: docs, release checks and report |

## 50% completion gate for September 20, 2027

Count the milestone as reached only when the four streams deliver together: the desktop app can create, resume and review a case; a user can discover and install supported licensed tools through documented local flows; all enabled adapters execute with logged versions and clear failure states; and a reproducible controlled evaluation plus installation guide is ready. A schedule or assignment alone does not count as delivered progress.

## UI redesign, one line per change

- Decorative gradients: removed; all surfaces use solid graphite colors.
- Accent: replaced teal with high-contrast acid yellow-green on charcoal, avoiding blue-white and the usual cream/terracotta palette.
- Cards: removed drop shadows and outlined card styling; content is grouped in flat bands and unboxed sections.
- Icons: removed decorative symbols next to text labels; status is shown as plain text.
- Layout: replaced the card dashboard and centered hero with a left navigation rail, a broad casework area, and a narrow tool-readiness column.

## Start the desktop prototype

From PowerShell in the project folder, run `.\start-desktop.ps1`. The GUI uses the existing `.venv`, `.tools`, and `tools.local.json`. The web dashboard remains at the separate `start.ps1` entry point during this first conversion stage.
