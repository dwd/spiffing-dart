import 'categorygroup.dart';
import 'label.dart';
import 'site.dart';

/// Describes an equivalent classification in another policy, along with any
/// categories that must be added to a [Label] created from it.
///
/// Ported from `spiffing/include/spiffing/equivclass.h` / `equivclass.cc`.
class EquivClassification {
  final String policyId;
  final int classLacv;
  final List<CategoryGroup> _reqs = [];

  EquivClassification(this.policyId, this.classLacv);

  void addRequiredCategory(CategoryGroup reqCat) {
    _reqs.add(reqCat);
  }

  Label create() {
    final spif = Site.site.spif(policyId);
    final label = Label.forClassification(spif, classLacv);
    for (final req in _reqs) {
      req.fixup(label);
    }
    return label;
  }
}
