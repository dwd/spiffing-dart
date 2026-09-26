import 'categorydata.dart';
import 'categorygroup.dart';
import 'classification.dart';
import 'constants.dart';
import 'equivcat.dart';
import 'exceptions.dart';
import 'label.dart';
import 'lacv.dart';
import 'markings.dart';
import 'spif.dart';
import 'tag.dart';

/// A single value ("tag category") within a [Tag], e.g. "France" within a
/// "Releasable To" tag.
///
/// Ported from `spiffing/include/spiffing/category.h` / `category.cc`.
///
/// Note: the original C++ has a separate `CategoryRef` wrapper (holding a
/// `weak_ptr<Category>`) purely to avoid reference-counting cycles between
/// `Tag`/`TagSet`/`Category`. Dart's garbage collector handles reference
/// cycles natively, so [Category] itself is used directly wherever
/// `CategoryRef` was used in C++.
class Category implements Comparable<Category> {
  final Tag tag;
  final String name;
  final Lacv lacv;
  final int ordinal;

  final Set<int> _excludedClasses = {};
  final List<CategoryGroup> _required = [];
  final List<CategoryData> _excluded = [];
  final Map<String, List<EquivCat>> _encryptEquivs = {};

  Markings? markings;

  Category(this.tag, this.name, this.lacv, this.ordinal);

  bool get hasMarkings => markings != null;

  /// Returns the best display phrase for this category in [langTag],
  /// falling back to [name] if there is no marking (or no matching phrase).
  String displayName([String langTag = '']) {
    final m = markings?.marking(langTag);
    if (m != null) {
      final phrase = m.phrase(MarkingCode.pageBottom, name);
      if (phrase.isNotEmpty) return phrase;
    }
    return name;
  }

  void excludedClassification(Classification c) {
    if (!_excludedClasses.add(c.lacv)) {
      throw const SpifInvariantError(
          'Duplicate excluded classification in category');
    }
  }

  /// Whether this category is excluded outright for [cls] (i.e. the SPIF's
  /// `excludedClass` rule for this category names [cls]), regardless of
  /// any other categories present on a label. Unlike [valid], this ignores
  /// `requiredCategory`/`excludedCategory` rules, so callers can use it to
  /// tell "excluded by classification" apart from "excluded by other
  /// selected categories" (e.g. to decide whether to hide, rather than
  /// merely disable, a category for the current classification).
  bool excludesClassification(Classification cls) =>
      _excludedClasses.contains(cls.lacv);

  void excludedCategoryData(CategoryData cd) {
    _excluded.add(cd);
  }

  void required(CategoryGroup cg) {
    _required.add(cg);
  }

  bool valid(Label label) {
    if (_excludedClasses.contains(label.classification.lacv)) return false;
    for (final excl in _excluded) {
      if (excl.matches(label)) return false;
    }
    for (final req in _required) {
      if (!req.matches(label)) return false;
    }
    return true;
  }

  void compile(Spif spif) {
    for (final excl in _excluded) {
      excl.compile(spif);
    }
    for (final req in _required) {
      req.compile(spif);
    }
  }

  void encryptEquiv(EquivCat equivCat) {
    _encryptEquivs.putIfAbsent(equivCat.policyId, () => []).add(equivCat);
  }

  void encrypt(Label label, String policyId) {
    final equivs = _encryptEquivs[policyId];
    if (equivs == null || equivs.isEmpty) {
      throw EquivError('No equivalence to $name');
    }
    for (final equiv in equivs) {
      equiv.apply(label);
    }
  }

  @override
  int compareTo(Category other) => ordinal.compareTo(other.ordinal);

  @override
  String toString() => name;
}
