import 'category.dart';
import 'constants.dart';
import 'lacv.dart';
import 'markings.dart';
import 'tagset.dart';

/// A named group of [Category] values within a [TagSet] (e.g. "Releasable
/// To" within a "Releasability" tag set).
///
/// Ported from `spiffing/include/spiffing/tag.h` / `tag.cc`.
class Tag {
  final TagSet tagSet;
  final TagType tagType;
  final InformativeEncoding informativeEncoding;
  final String name;

  final Map<Lacv, Category> _categories = {};

  Markings? markings;

  Tag(this.tagSet, this.tagType, this.informativeEncoding, this.name);

  bool get hasMarkings => markings != null;

  /// Returns the best display phrase for this tag in [langTag], falling
  /// back to [name] if there is no marking (or no matching phrase).
  String displayName([String langTag = '']) {
    final m = markings?.marking(langTag);
    if (m != null) {
      final phrase = m.phrase(MarkingCode.pageBottom, name);
      if (phrase.isNotEmpty) return phrase;
    }
    return name;
  }

  /// All categories defined within this tag, in insertion order.
  List<Category> categories() => _categories.values.toList();

  void addCategory(Category cat) {
    _categories[cat.lacv] = cat;
    tagSet.addCategory(this, cat);
  }
}
