import 'categorygroup.dart';
import 'equivclass.dart';
import 'exceptions.dart';
import 'label.dart';
import 'markings.dart';
import 'spif.dart';

/// A single security classification (e.g. "SECRET"), with an ordering
/// ("hierarchy") relative to the other classifications in the same policy.
///
/// Ported from `spiffing/include/spiffing/classification.h` / `classification.cc`.
class Classification {
  final int lacv;
  final String name;
  String fgcolour = '';
  final int hierarchy;
  final bool obsolete;

  final List<CategoryGroup> _reqCats = [];
  Markings? markings;

  final Map<String, EquivClassification> _equivEncrypt = {};
  final Map<String, EquivClassification> _equivDecrypt = {};

  Classification(this.lacv, this.name, this.hierarchy,
      {this.obsolete = false});

  bool get hasMarkings => markings != null;

  void addRequiredCategory(CategoryGroup reqCats) {
    _reqCats.add(reqCats);
  }

  void compile(Spif spif) {
    for (final req in _reqCats) {
      req.compile(spif);
    }
  }

  bool valid(Label label) {
    for (final req in _reqCats) {
      if (!req.matches(label)) return false;
    }
    return true;
  }

  void equivEncrypt(EquivClassification equiv) {
    _equivEncrypt[equiv.policyId] = equiv;
  }

  void equivDecrypt(EquivClassification equiv) {
    _equivDecrypt[equiv.policyId] = equiv;
  }

  Label encrypt(Label old, String policyId) {
    final equiv = _equivEncrypt[policyId];
    if (equiv == null) throw const EquivError('No equivalent classification');
    return equiv.create();
  }
}

/// Orders [Classification]s by [Classification.hierarchy], mirroring the
/// C++ `ClassificationHierarchyCompare`.
int compareClassificationHierarchy(Classification l, Classification r) =>
    l.hierarchy.compareTo(r.hierarchy);
