import 'category.dart';
import 'categorydata.dart';
import 'constants.dart';
import 'label.dart';
import 'spif.dart';

/// Combines a number of [CategoryData] references via an [OperationType]
/// (`onlyOne`, `oneOrMore` or `all`) to express a `requiredCategory` or
/// `excludedCategory` rule.
///
/// Ported from `spiffing/include/spiffing/categorygroup.h` / `categorygroup.cc`.
class CategoryGroup {
  final OperationType opType;
  final List<CategoryData> _categoryData = [];

  CategoryGroup(this.opType);

  void addCategoryData(CategoryData cd) {
    _categoryData.add(cd);
  }

  /// All categories referenced by this group's [CategoryData] rules.
  Set<Category> categories() {
    final cats = <Category>{};
    for (final cd in _categoryData) {
      cats.addAll(cd.categories);
    }
    return cats;
  }

  bool matches(Label l) {
    var found = false;
    for (final cd in _categoryData) {
      if (cd.matches(l)) {
        switch (opType) {
          case OperationType.onlyOne:
            if (found) return false;
            break;
          case OperationType.oneOrMore:
            return true;
          case OperationType.all:
            break;
        }
        found = true;
      } else if (opType == OperationType.all) {
        return false;
      }
    }
    return found;
  }

  void compile(Spif spif) {
    for (final cd in _categoryData) {
      cd.compile(spif);
    }
  }

  void fixup(Label l) {
    for (final cd in _categoryData) {
      cd.fixup(l);
    }
  }
}
