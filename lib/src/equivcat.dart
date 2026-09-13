import 'category.dart';
import 'constants.dart';
import 'label.dart';
import 'lacv.dart';
import 'spif.dart';

/// Describes an equivalent category (in another policy) that should be
/// applied to a [Label] when translating it to that policy, or that the
/// category should simply be discarded.
///
/// Ported from `spiffing/include/spiffing/equivcat.h` / `equivcat.cc`.
class EquivCat {
  final bool _discard;
  final String policyId;
  final String _tagSetId;
  final TagType _tagType;
  final Lacv _lacv;
  Category? _cat;

  EquivCat(this.policyId, this._tagSetId, this._tagType, this._lacv)
      : _discard = false;

  EquivCat.discard(this.policyId)
      : _discard = true,
        _tagSetId = '',
        _tagType = TagType.informative,
        _lacv = const Lacv.zero();

  void apply(Label label) {
    if (_discard) return;
    _cat ??= _compile(label.policy);
    label.addCategory(_cat!);
  }

  Category _compile(Spif policy) {
    return policy.tagSetLookup(_tagSetId).categoryLookup(_tagType, _lacv);
  }
}
