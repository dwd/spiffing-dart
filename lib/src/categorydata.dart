import 'dart:collection';

import 'category.dart';
import 'constants.dart';
import 'label.dart';
import 'lacv.dart';
import 'spif.dart';

/// Refers either to a single [Category] (by tag set name/type/lacv) or to
/// *all* categories of a given type within a tag set.
///
/// Ported from `spiffing/include/spiffing/categorydata.h` / `categorydata.cc`.
class CategoryData {
  final String _tagSetRef;
  final TagType _tagType;
  final Lacv _lacv;
  final bool _all;

  Set<Category> _cats = SplayTreeSet<Category>();

  CategoryData.all(this._tagSetRef, this._tagType)
      : _lacv = const Lacv.zero(),
        _all = true;

  CategoryData.single(this._tagSetRef, this._tagType, this._lacv)
      : _all = false;

  /// The categories referenced by this rule (empty until [compile] has run).
  Set<Category> get categories => _cats;

  bool matches(Label l) {
    for (final c in _cats) {
      if (l.hasCategory(c)) return true;
    }
    return false;
  }

  void compile(Spif spif) {
    final tagSet = spif.tagSetLookupByName(_tagSetRef);
    if (_all) {
      _cats = tagSet.categories(_tagType);
    } else {
      _cats = SplayTreeSet<Category>()
        ..add(tagSet.categoryLookup(_tagType, _lacv));
    }
  }

  void fixup(Label l) {
    if (_cats.isEmpty) {
      compile(l.policy);
    }
    for (final cat in _cats) {
      l.addCategory(cat);
    }
  }
}
