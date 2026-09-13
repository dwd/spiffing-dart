import 'constants.dart';

/// A single, language-tagged, display-marking definition.
///
/// Ported from `spiffing/include/spiffing/marking.h` / `marking.cc`.
class Marking {
  final String langTag;
  String prefix = '';
  String suffix = '';
  String sep = '';

  /// Ordered list of (location bit-mask, phrase) pairs. A `null` phrase
  /// means "use the default text" (i.e. the category/classification name).
  final List<MapEntry<int, String?>> _phrases = [];

  Marking(this.langTag);

  void addPhrase(int loc, String? phrase) {
    _phrases.add(MapEntry(loc, phrase));
  }

  String phrase(int loc, String defaultPhrase) {
    for (final entry in _phrases) {
      if (entry.key & loc != 0) {
        if (entry.key & MarkingCode.noNameDisplay != 0) {
          return '';
        } else if ((entry.key & MarkingCode.replacePolicy != 0) ||
            entry.value == null) {
          return defaultPhrase;
        } else {
          return entry.value!;
        }
      }
    }
    return defaultPhrase;
  }

  String policyPhrase(int loc, String defaultPhrase) {
    for (final entry in _phrases) {
      if (entry.key & (loc | MarkingCode.replacePolicy) != 0) {
        return entry.value ?? defaultPhrase;
      }
    }
    return defaultPhrase;
  }

  bool suppressClassName(int loc) {
    for (final entry in _phrases) {
      if (entry.key & loc != 0) {
        return entry.key & MarkingCode.suppressClassName != 0;
      }
    }
    return false;
  }

  bool replacePolicy(int loc) {
    for (final entry in _phrases) {
      if (entry.key & loc != 0) {
        return entry.key & MarkingCode.replacePolicy != 0;
      }
    }
    return false;
  }
}
