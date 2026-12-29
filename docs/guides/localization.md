# Localizing detector copy

Detector copy is split into two halves. Pure-JVM presentation code describes what it wants to say
without choosing a language; each feature's ui module supplies the Android resources for those
messages; and the app resolves them while rendering with the active locale.

Detector cards and dashboard-owned text use typed copy throughout. The former
`localizeDetectorCopy` dictionary and detector-copy scopes have been removed. Export models
(`DetectorReport`) and exported reports stay in canonical English; notifications and the
dashboard's detector-sourced rows render the typed copy shared through `DetectorSummary`.
For the end-to-end procedure, testing checklist and parallel-work rules for adding or extending
detector copy, see the [localization migration playbook](localization-migration.md).

## The pieces

| Where | What it owns |
|---|---|
| `:core:copy` (pure JVM) | `CopyKey`, `UiText`, `TextArg` and the `CopyResolver` callback, plus feature-ownable `DomainCopyText` / `DomainCopyArg` descriptors. No Android, no resources, no locale. |
| `:core:ui` (`copy` package) | `CopyEntry`, `AndroidCopyCatalog`, `AndroidCopyResolver`, `LocalCopyResolver` and `UiText.resolve()`. Android resources and number formatting live here. |
| `feature/<name>/domain`, `feature/<name>/data` and `feature/<name>/detector` | Feature-owned `DomainCopyText` keys and descriptors, shared through typed APIs. Data emits descriptors beside canonical findings and detector passes them through, but neither resolves resources or chooses a language. |
| `feature/<name>/presentation` (pure JVM) | The feature's `CopyKey` enum and card/summary fields typed as `UiText`. |
| `feature/<name>/ui` (Android) | The catalog binding every key to an `R.string` or `R.plurals` resource in its own module, and the Compose code that calls `resolve()`. |
| `:app` | `DetectorFeatures.copyCatalog` merges every feature catalog; `MainActivity` provides the single resolver through `LocalCopyResolver`. |

## Describing copy in presentation

Define one enum per feature in presentation. The enum constant names the meaning of a message, never
its English wording and never a resource name.

```kotlin
enum class SampleCopyKey : CopyKey {
    Title,
    SignalCount,
    SignalFound,
}
```

Use `UiText` for every field the ui will show:

| Descriptor | Meaning |
|---|---|
| `UiText.Literal(value)` | A raw value shown exactly as collected: a package name, path, property value, hash or English technical identifier. Never translated or parsed. |
| `UiText.Message(key, args)` | A `string` resource. `args` fill `%1$s`, `%2$s`, ... in order. |
| `UiText.Plural(key, count, args)` | A `plurals` resource. `count` selects the plural category; add `TextArg.Count(count)` to `args` when the number should also appear in the sentence. |

`args` are `TextArg.Literal` for raw values, `TextArg.Count` for locale-formatted numbers and
`TextArg.Nested` for another `UiText`. The mapper builds a complete descriptor from typed values:

```kotlin
val copy = SampleCardCopy(
    title = UiText.Message(SampleCopyKey.Title),
    count = UiText.Plural(
        key = SampleCopyKey.SignalCount,
        count = report.signals.size.toLong(),
        args = listOf(
            TextArg.Count(report.signals.size.toLong()),
            TextArg.Literal(report.packageName),
        ),
    ),
)
```

Keep sentences whole in resources and use positional placeholders. Do not concatenate translated
fragments in Kotlin, and do not format numbers in presentation: `TextArg.Count` is formatted by the
resolver for the active locale. `TextArg.Literal` and `UiText.Literal` are passed through verbatim.

## Binding resources in the feature ui module

Put default English resources in `feature/<name>/ui/src/main/res/values/` and translations in the
matching `values-<locale>/` directories. Bind every key once, with an exhaustive `when`, so adding
a key without a resource is a compile error:

```kotlin
internal val sampleCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SampleCopyKey.entries) { key ->
        when (key) {
            SampleCopyKey.Title -> CopyEntry.Text(R.string.sample_title)
            SampleCopyKey.SignalCount -> CopyEntry.Plural(R.plurals.sample_signal_count)
            SampleCopyKey.SignalFound -> CopyEntry.Text(R.string.sample_signal_found)
        }
    }
```

Pass the catalog when creating the feature:

```kotlin
internal val detectorFeature = CardDetectorFeature(
    detector = SampleDetector,
    copyCatalog = sampleCopyCatalog,
) { model ->
    SampleDetectorCard(model)
}
```

`CardDetectorFeature` and `DetectorFeature` default to `AndroidCopyCatalog.Empty`, so features with
no keys, including custom `DetectorFeature` implementations, need no change. In Compose, render a
descriptor by resolving it in the feature's ui:

```kotlin
Text(model.copy.title.resolve())
```

The resolver is supplied once by `MainActivity`; feature ui code only reads `LocalCopyResolver`
through `resolve()` and never builds its own resolver or reaches into another feature's resources.
Every argument is passed to Android as a string (`%1$s` in resources) because the resolver formats
counts and nested messages before Android formats the outer sentence. Android selects the
translation and plural category for the resources' current locale, including the default-English
fallback for missing translations.

Use `%s` (preferably positional, such as `%1$s`) for every typed-copy argument, including values
described by a numeric `TextArg`. Never use `%d`, `%f` or another conversion in a resource bound to
`CopyEntry.Text` or `CopyEntry.Plural`; Android receives a `String` and throws
`IllegalFormatConversionException` at runtime. Write `%%` for a literal percent sign in formatted
typed copy. `check-copy-placeholders.py` validates the default and translated resources reached by
production catalogs, and skips resources that opt out of format expansion with
`formatted="false"`.

Two catalogs that bind the same key are rejected where `DetectorFeatures` is initialized. Share a
message through a common catalog or core module rather than binding it twice. A missing binding or
an entry of the wrong kind (a message bound to `plurals`, for example) throws
`IllegalStateException` naming the key instead of displaying a raw key.

## Sharing detector copy outside a feature

The dashboard findings list and scan notifications live outside individual feature UI modules, so
they cannot read a feature's copy model or catalog directly. Detector-owned presentation copy
crosses feature boundaries as pure descriptors and is resolved only by the app-wide
`CopyResolver`:

- `:core:copy` defines `DetectorHeadlineCopy`: typed `title`, `verdict`, `summaryParagraphs` and an
  optional `findingDetail`. `summaryParagraphs` is a list because a detector may publish more than
  one paragraph.
- A localized card model implements the optional `HasHeadlineCopy` capability from `:core:copy`
  alongside `DetectorHeadline` and exposes its existing typed copy model through
  `typedCopy: DetectorHeadlineCopy?`. The report contract does not depend on the copy contract.
  The canonical `title`, `verdict`, `summary` and `findingDetail` strings stay untouched for
  export, logging and headless consumers.
- `DetectorSummary.typedCopy` carries the same optional descriptor for the current scan.
  `DetectorHeadline.summarize` obtains it through a safe `HasHeadlineCopy` cast and copies it
  next to the canonical fields and `domainVerdict`.
- Dashboard findings map detector-sourced copy to `DashboardFindingContentCopy.DetectorSourced`
  and render it through the root resolver. The root resolver merges `DashboardCopyCatalog` with
  every detector catalog because the overview summary nests detector title descriptors.
  `DashboardOwnedCopy` marks dashboard-owned content without replacing that shared resolver, and
  never wraps a detector-sourced row.
- A notification is formatted with the same composed `CopyResolver` and resolves the typed
  overview copy, including nested detector titles, instead of reading canonical English fields.

`typedCopy == null` means a card has not wired the shared contract yet. Consumers may render the
canonical strings as an explicit single fallback, without a locale dictionary lookup or reverse
mapping from English text to keys. Shared components render the strings they receive verbatim;
they never translate, parse or branch on display text.

## Rules

- Presentation stays pure JVM. Keys, descriptors and tests belong there; `R`, `Context`,
  `Resources` and resource ids belong only in feature ui (and the shared `:core:ui` binding).
- Use descriptive semantic keys, not English sentences or resource names, as `CopyKey` constants.
  Rewording or translating a message changes its resource, never the key.
- Code decides from typed values. Never compare, search or branch on a `UiText` or on resolved text;
  carry an enum, id or flag from where the evidence is produced. `check-text-protocols.py` enforces
  this for new code.
- Raw evidence (paths, package names, property values, hashes, technical identifiers) is literal.
  Do not invent a copy key for a value that is never translated.
- Export blocks remain canonical English. Localization is a presentation concern and does not
  change `DetectorReport`, the headless SDK, or the scan lifecycle.
- Do not reintroduce the removed `localizeDetectorCopy` dictionary or detector-copy scope
  wrappers. Every visible string uses typed copy or remains explicit raw evidence.

## Passing resolved copy through shared components

Resolve every value that crosses a shared component boundary through its `UiText` descriptor
first. Shared components accept display text as-is, so resolving once in the owning feature is
the complete rendering contract. A raw literal that happens to equal a translated phrase stays
unchanged, and a translated value is never looked up a second time.

Keep deciding what to show from typed state. Presentation models carry the locale-independent
descriptor; only the feature ui binding and app-wide resolver turn it into display text.

## Testing

Presentation mapper tests assert descriptors and their arguments, not rendered English. Tests for
the Android resolver live in `core/ui/src/test/kotlin/com/eltavine/duckdetector/core/ui/copy/` and
never start an Android runtime: resource calls sit behind the internal `CopyResourceAccess` port,
so a fake records the resource id, quantity and arguments passed to it.

Run the focused checks with:

```bash
./gradlew :core:copy:test :core:ui:testDebugUnitTest
```

When adding a feature, also verify the card in the target language on a device or emulator, including
a plural with zero, one and several items. Run the repository guards and the app build as well:
translation parity, Kotlin compilation and Android resource flattening check different parts of the
contract.

Dashboard and notification tests pass a fake `CopyResolver` and assert that typed descriptors from
the summary are resolved instead of the canonical fields. App tests additionally verify that every
key reached by a dashboard overview with nested detector titles is bound by the composed
application catalog. Dashboard copy boundary tests forbid legacy lookup symbols and dashboard-only
resolver wiring in dashboard-owned content.
