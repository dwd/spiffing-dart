import 'marking.dart';

/// A collection of [Marking]s, keyed by language tag.
///
/// Ported from `spiffing/include/spiffing/markings.h` / `markings.cc`.
class Markings {
  final Map<String, Marking> _byLangTag = {};

  void addMarking(Marking m) {
    _byLangTag[m.langTag] = m;
  }

  /// All language tags for which a [Marking] has been registered.
  Set<String> get locales => _byLangTag.keys.toSet();

  /// Looks up the best matching [Marking] for [langTag].
  ///
  /// Falls through: exact tag -> primary language subtag (before `-`/`_`)
  /// -> the unqualified (`''`) marking -> `null`.
  Marking? marking(String langTag) {
    var m = _byLangTag[langTag];
    if (m == null) {
      final p = langTag.indexOf(RegExp('[-_]'));
      if (p >= 0) {
        final lang = langTag.substring(0, p);
        m = _byLangTag[lang];
      }
    }
    m ??= _byLangTag[''];
    return m;
  }
}
