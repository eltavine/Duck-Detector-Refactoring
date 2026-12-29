# Migrating detector copy to typed localization

This is the working playbook for moving detector copy to the typed localization framework and
adding copy to a migrated card. The former `localizeDetectorCopy` dictionary and detector-copy
scopes have been removed. Read
[Localizing detector copy](localization.md) first for the runtime contract, descriptor types and
resource-binding API. This document covers how to execute one detector migration without changing
detector semantics or leaving half of a card behind.

The migration unit is **one complete detector**, not one card region. A migrated card owns all of
its visible copy. Typed copy leaves a feature only through the shared summary contract: the card
model implements the optional `HasHeadlineCopy` capability, and summarize copies its
`typedCopy` into `DetectorSummary.typedCopy`, which dashboard findings and scan notifications
resolve with the app-wide resolver. Export models (`DetectorReport`), the headless SDK and
canonical English card fields remain canonical.

The completed Bootloader card is the reference implementation. Use its files to answer questions
about naming, splitting, scope and tests; do not copy its feature-specific enums or wording into
another detector.

## Non-negotiable rules

1. **One work unit owns one feature.** Edit only `feature/<name>/` unless the task explicitly assigns
   shared work. Do not edit the app composition root, shared `:core:ui` copy code or other features.
   The exported `detectorFeature` in the feature's ui module passes its own
   catalog, and the generated app wiring already merges every feature catalog.
2. **Presentation stays pure JVM.** Keys, copy models, mappers and mapper tests belong in
   `feature/<name>/presentation` and may use `:core:copy` types only. `R`, resource ids, `Context`,
   `Resources`, Compose and Android imports belong in `feature/<name>/ui`. Do not add a dependency
   from presentation to an Android module.
3. **Preserve behavior and canonical output.** Do not change probes, verdict rules, evidence,
   `finding.id` values or canonical English fields. Keep existing canonical model fields populated;
   attach typed copy beside them or in the existing `copy` slot, implement `HasHeadlineCopy` on
   the card model, and expose that complete copy as `typedCopy` so `DetectorSummary` can publish
   it to the dashboard and notifications. Export reports stay canonical English.
4. **No legacy escape hatches.** Do not add a `localizeDetectorCopy` call, a detector-copy scope, a
   text-driven heuristic, a resource lookup in presentation or a new entry/relaxation in
   `.github/policies/text-protocols.json`. The old bridge and its allowlist entries are gone.
5. **Decide from typed values.** Never inspect, compare, search, strip or construct branch decisions
   from English or resolved text. If the wording needs to know which kind of finding, verdict,
   method, quantity or impact it is, carry an enum, flag, count or another typed value from the
   layer that produced the evidence. Do not infer that fact back from a label, class name or id
   prefix when the producer can carry it directly.
6. **Fixed copy is a message; evidence is literal.** Use `UiText.Message` for a complete resource
   sentence and `UiText.Plural` for count-dependent wording. Paths, package names, property values,
   hashes, raw native errors and technical identifiers are `UiText.Literal` and keep their original
   spelling. Never translate a value that is merely displayed, and never build a translated sentence
   by concatenating translated fragments.
7. **All visible card copy moves together.** Do not migrate only the headline, title or summary and
   leave rows behind for a later pass. Partial migrations require scope exceptions in the UI and
   create a second round of model, mapper and test churn; the Bootloader pilot proved this. Build the
   complete copy model and mapper in one change.
8. **No legacy resources.** Do not add `detector_copy_*` resources, legacy maps, fallback
   dictionaries or scope markers. New copy belongs to the owning feature's typed catalog.

## Reference implementation: Bootloader

| Responsibility | File |
|---|---|
| Typed semantics added for wording | `feature/bootloader/domain/.../BootloaderCopySemantics.kt`, fields in `BootloaderReport.kt` and tags assigned by the repository |
| Semantic keys | `feature/bootloader/presentation/.../copy/BootloaderCopyKey.kt` |
| Complete copy shape | `feature/bootloader/presentation/.../model/BootloaderCardCopy.kt` |
| Copy construction | `BootloaderCardCopyMapper.kt`, with `BootloaderCopyValues.kt`, `BootloaderFindingCopyMapper.kt`, `BootloaderMethodCopyMapper.kt` and `BootloaderScanCopyMapper.kt` |
| Android binding | `feature/bootloader/ui/.../copy/BootloaderCopyCatalog.kt`, passed from `BootloaderDetectorFeature.kt` |
| Resources | `feature/bootloader/ui/src/main/res/values/strings.xml` and `values-zh-rCN/strings.xml`, with matching legacy translations carried into other locales where available |
| Rendering | `feature/bootloader/ui/.../card/BootloaderDetectorCard.kt` |
| Mapper and catalog tests | `feature/bootloader/presentation/src/test/.../BootloaderCardCopy*Test.kt` and `feature/bootloader/ui/src/test/.../BootloaderCopyCatalogTest.kt` |
| Framework | `docs/guides/localization.md`, `core/copy/`, and `core/ui/src/main/kotlin/.../copy/` |

The paths above use `...` only to abbreviate the Kotlin package directory; keep the feature's real
package in new files.

## Procedure

### 1. Inventory every visible string

Read the feature end to end before editing: domain report and verdict types, data-layer strings that
reach the card, presentation mapper/model/headline/summary code, ui Composable and tests. Use the
legacy `localizeDetectorCopy` call sites and `detector_copy_*` resources only as a checklist of what
used to translate; they are not proof of completeness. English literals assembled in presentation
or data may never have passed through the dictionary.

List every visible item and classify it:

- fixed human wording → a semantic key and `Message`, or `Plural` when it varies by count;
- wording with runtime values → a resource with positional placeholders and typed `TextArg`s;
- raw evidence → keep the collected value as a literal;
- a decision that depends on which kind of thing is being described → add the missing typed field
  and assign it where the value is produced.

If a legacy dictionary entry expanded into several lengths, kinds or states, replace those text
checks with one typed discriminator rather than copying the old regex heuristics.

### 2. Add typed semantics at the producer

Add enums, flags or counts to domain/data only when the copy needs them. Give new report fields
sensible defaults (nullable or a deliberate unknown/default case) so unrelated fixtures and callers
do not need unrelated edits. Assign them where the evidence is collected or judged. A repository
that already knows an impact is informational must say so with a type, not with English prose.

Do not put resource names or translated strings in domain or data, and do not move verdict logic
into presentation to make wording easier.

### 3. Define the complete copy contract in presentation

Create `<Feature>CopyKey.kt` with descriptive semantic constants. Names describe meaning
(`Title`, `StateDetailLocked`, `MethodSummary`, `ImpactWarning`), never the English sentence or
resource name. The enum implements `CopyKey`.

Create or extend `<Feature>CardCopy.kt` so every visible slot has a `UiText` type:

- headline title, subtitle/status and verdict;
- summary, header facts and every section title that is data-driven;
- for each row: label, value and optional detail;
- each impact's lead and explanation, each method entry's name/summary/detail and status;
- scan progress rows and empty/loading/failed headings or messages that belong to this card.

If a canonical model currently owns a field that is always raw evidence, its copy counterpart can
model that field as a literal or reuse the raw value passed separately. Do not force every string
through a key. Attach the complete copy object to the card model, or expose it through a dedicated
copy mapper, following the existing feature shape. Keep the canonical fields working for current
summary consumers and golden output.

### 4. Build the mapper and typed semantics together

Build copy from typed state only. Put fixed descriptors in a lookup keyed by enums; choose branches
with enum/flag comparisons and use report counts for plurals. There are three common shapes:

- a fixed sentence for a known state → `UiText.Message(Key)` or a helper returning one;
- a sentence containing evidence → `UiText.Message(Key, listOf(TextArg.Literal(raw), ...))`;
- a quantity → `UiText.Plural(Key, count, args)` with `TextArg.Count(count)` added when the number
  should appear in the output. Keep zero, one, few, many and other selection in the plural
  resources; do not branch on English pluralization in Kotlin.

For report data that historically encoded meaning in English phrases (for example "Verified",
"Not compared", "X of Y", warning prefixes or labels), add typed counts/states/enums and have every
derived display phrase come from a key. Do not parse those phrases. Raw technical detail that has
no localized form remains literal exactly as reported, including punctuation and raw error text.

Keep the mapper free of Android and locale logic. Placeholders and argument order are checked by
tests; the resolver formats counts and selects resources at runtime.

Split code before it approaches the repository's 400-line source limit. Bootloader splits headline,
values, findings, methods and scan rows into separate files with a shared private mapper surface.
Split tests by behavior too, not into one long mapper test.

### 5. Bind resources and render through the catalog

Add an exhaustive `<Feature>CopyCatalog.kt` in the feature's ui copy package using the pattern in
`localization.md`: `AndroidCopyCatalog.from(<Feature>CopyKey.entries)` with a `when` that binds every
key to `CopyEntry.Text(R.string.<feature>_copy_*)` or `CopyEntry.Plural(R.plurals.<feature>_copy_*)`.
Pass that catalog as `copyCatalog` when the feature's exported `detectorFeature` constructs
`CardDetectorFeature`. Never reach into `:core:ui` or another feature's resources for this text.

Add the default English resource file under `feature/<name>/ui/src/main/res/values/strings.xml` and
the complete Simplified Chinese translation under `values-zh-rCN/strings.xml`. Chinese is the
required translated deliverable; other locales are optional and fall back to English when absent.
Where a new key replaces an existing legacy `detector_copy_*` resource whose English wording and
placeholder contract are unchanged, carry the existing translations for other locales into the new
resource name instead of dropping them. Do not machine-translate new copy into unrelated locales
as part of a migration. Keep placeholders positional and identical in every translation; use
`plurals` for counts.

Typed copy always supplies `String` arguments, even for counts. Its resources must use string
conversions (`%1$s`, ...), never `%d` or another non-string conversion; such a resource compiles
and can pass a placeholder-count test, but crashes in `Resources` when rendered. Use `%%` for a
literal percent in formatted copy. Run `scripts/check-copy-placeholders.py` (and its self-test)
after adding or carrying a binding; it follows production `CopyEntry` catalogs into every locale
resource and ignores resources marked `formatted="false"`.

Before carrying a legacy translation, check that its text actually belongs to the target language.
Historically some old locale tables contained values shifted from another language (for example
Chinese text in `values-ar`, or Arabic and Chinese values under other locales). Such values must not
be copied into a new catalog. Re-translate the row for that locale, or omit that optional locale and
let it fall back to English; never delete an entire valid locale file or borrow a different
language's value. Technical English tokens inside a translation are normal and must not be treated
as a problem by themselves. A green placeholder/parity test proves format compatibility only, not
that the wording is in the right language.

Android string resources have their own escaping rules. In particular, an apostrophe inside a
`<string>` or `<item>` value must be written as `\'` (so a contraction or a quoted token becomes
`\'…\'`), even though the XML file itself is UTF-8 and the apostrophe is valid XML. A raw `'` can
compile during Kotlin tests yet fail AAPT resource flattening when the app is built; XML entities
such as `&apos;` are not sufficient either. Run `:app:assembleDebug` after adding resources and
keep the catalog test's comparison against the compiled value honest: tests that read the raw XML
must decode Android backslash escapes (`\'`, `\"`, `\\`, `\n`, `\t`) before comparing them with
`UiText` arguments. A green set of presentation/UI unit tests alone does not prove the resource
table compiles.

Update the card Composable so every visible string resolves through `UiText.resolve()` or a new
feature-owned `R.string`/`R.plurals`. Shared components render their input verbatim; there is no
detector-copy scope marker to install around a card or individual rows. Guard tests should reject
references to the removed dictionary and scope APIs.

No app-level change should be needed: `DetectorFeatures` merges every feature's catalog and
`MainActivity` supplies the resolver. If the feature's exported object lacks a catalog, add it in
that feature's ui module. Shared app wiring is handled separately and is outside a single-feature
assignment.

### 6. Test the contract, then run the full checks

Mapper tests in presentation must use fake reports and assert `UiText` descriptors, arguments,
keys, quantity and literal preservation — never rendered English. Required coverage:

- every reachable verdict, headline/status, summary and header-fact branch;
- every row type's label/value/detail including empty and missing values;
- every impact and method kind, including informational, warning, unavailable, unknown and count
  formats;
- scan states (loading, skipped, partial, ready, failed) and plural quantities including zero,
  one and several;
- raw evidence/error strings remain literal and unchanged (including empty strings);
- all newly defined keys are reachable from a real mapper path, or are explicitly documented as
  shared/reserved. Do not leave enum constants with no producing branch.

Catalog tests in ui must verify every key has a binding of the right kind, the default English and
Simplified Chinese resources exist, placeholders/format arguments match between locales, plural
resources cover the required quantities, and translations are nonblank. Existing canonical model,
mapper and golden tests must continue to pass; add fixture fields with defaults rather than
rewriting expected English outputs.

Write catalog assertions without reflection (`Class.forName`, `KClass.members`, `javaClass.fields`
and similar lookups). The repository's reflection-boundary guard rejects them even in tests. Assert
the enum-to-catalog coverage, resource kind, nonzero ids and uniqueness directly; inspect the parsed
XML resources for names, placeholders and plural quantities.

Run focused tests while iterating, then before committing run:

```bash
./gradlew --offline testDebugUnitTest :app:assembleDebug :app:lintDebug
for s in .github/scripts/check-*.py; do python3 "$s"; done
```

On Windows use `gradlew.bat` and the installed Python launcher. Every repository guard must pass,
including source-file length and text-protocol checks. New `MissingTranslation` lint warnings for
locales other than English/Simplified Chinese are expected and do not fail the build; do not add
lint suppressions or translations merely to silence them. Report the actual test/build/lint outcome
and any pre-existing warnings accurately.

## Definition of done

- The feature's card has no visible fixed English left outside typed copy/resources; canonical
  English model fields remain intact only where other consumers still need them.
- All new copy lives in the feature's presentation keys/model/mapper and its own ui catalog and
  resources; Simplified Chinese is complete; required prior translations were preserved.
- No new legacy lookup, no new allowlist entry, no data/presentation Android dependency, no change
  to detector semantics or export output.
- Mapper, reachability and catalog tests exist; focused and full verification pass; guards pass.
- The change is committed independently for this feature (message e.g.
  `feat(<feature>): migrate detector card copy to typed localization`) and the working tree is
  clean for the touched files. Do not include unrelated pre-existing changes.

## Parallel work

Each detector is a separate assignment and should touch a disjoint `feature/<name>/` directory.
Legacy cleanup, shared catalog/core changes, app composition, golden regeneration and deletions are
coordinated by the lead after the individual migrations land. Report blockers or missing framework
capabilities instead of editing shared code silently. Dashboard and non-detector surfaces use a
separate assignment because they do not share a detector card's copy model.
