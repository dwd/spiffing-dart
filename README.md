# spiffing

A pure-Dart, fully policy-driven library for handling security Labels and
Clearances defined by a SPIF (Security Policy Information File). This is a
port of the C++ [`spiffing`](https://github.com/dwd/spiffing) library, and
works both natively (Dart VM/AOT) and on the web (no `dart:io`, `dart:ffi`
or other VM-only APIs are used by the library itself).

## What it does

Given a parsed `Spif` (a SPIF policy document), this library can:

* parse and validate security `Label`s and `Clearance`s, in:
  * BER/DER (`Format.ber`),
  * a simple debug XML format (`Format.xml`), and
  * the ADatP-4774/4778 NATO confidentiality metadata XML formats
    (`Format.nato`);
* generate human-readable display markings for a `Label` or `Clearance`;
* perform Access Control Decision Function (ACDF) checks between a `Label`
  and a `Clearance`;
* translate ("encrypt") a `Label` into an equivalent `Label` under a
  different (but related) policy.

It also exposes a number of introspection/editing helpers useful for
building UIs and label editors on top of a `Spif`:

* `Spif.classifications()` / `Spif.tagSets()` enumerate a policy's
  classifications (ordered by hierarchy) and tag sets; `TagSet.tags()` and
  `Tag.categories()` enumerate their children in turn.
* `Spif.defaultClassification()` / `Spif.hasDefaultClassification` give the
  least-senior classification, used to initialise a new `Label` (see
  `Label.forPolicy`).
* `displayName([langTag])` (on `Classification`, `Tag`, `TagSet` and
  `Category`) and `Spif.locales()` support building locale-aware pickers.
* `Label.valid()`, `Label.canSetClassification(...)`,
  `Label.canAddCategory(...)`, `Classification.requiredCategories()` and
  `Label.missingCategoriesFor(...)` let an editor check/predict validity
  and highlight unmet requirements before committing a change; `Label`
  also gains `setClassification`/`setClassificationByLacv` and
  `removeCategory` mutators to go with the existing `addCategory`.

## Usage

```dart
import 'dart:io';
import 'package:spiffing/spiffing.dart';

void main() {
  final site = Site();
  final policy = site.load(File('my-policy-spif.xml').readAsStringSync());

  final label = Label.parse(
      File('some-label.xml').readAsStringSync(), Format.any);

  print(policy.displayMarking(label));
}
```

## Design notes / differences from the C++ library

* LACVs (`Lacv`) are represented as plain Dart `int`s rather than the raw
  bytes of a DER-encoded `INTEGER`; this is simpler and behaves
  identically for the comparisons/lookups the library needs.
* The C++ `CategoryRef` (a `weak_ptr<Category>` wrapper used purely to
  avoid reference-counting cycles between `Tag`/`TagSet`/`Category`) has
  been dropped: Dart's garbage collector handles such cycles natively, so
  `Category` objects are used directly wherever `CategoryRef` was used in
  C++.
* The BER/DER codec (`lib/src/ber.dart`) is a thin layer of conveniences
  built on top of the [`asn1lib`](https://pub.dev/packages/asn1lib)
  general-purpose ASN.1 package, rather than the ASN.1-compiler-generated
  code the C++ library uses. `lib/src/nato_categories.dart` implements the
  ACP-145(A) "NATO" (default), MISSI, and SSLPrivilege category syntaxes on
  top of it; as in the C++ library, MISSI is only used for `Label`
  categories (selected via a SPIF's `rbacId`) and SSLPrivilege only for
  `Clearance` categories (selected via `privilegeId`).

## Testing

Following the original C++ project, the bulk of the test suite is driven
by a shared, declarative test corpus (`test-data/tests.xml`, plus the SPIF
and Label/Clearance fixture files alongside it) - see
`test/tests_xml_test.dart`. This keeps the two implementations' test
coverage in sync and easy to compare.

`test/spiffing_test.dart` adds more traditional, hand-written Dart unit
tests on top of that, covering things like BER round-tripping that aren't
exercised by the shared corpus.

```sh
dart test
```
