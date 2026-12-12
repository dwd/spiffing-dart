import 'dart:collection';

import 'category.dart';
import 'constants.dart';
import 'exceptions.dart';
import 'lacv.dart';
import 'markings.dart';
import 'spif.dart';
import 'tag.dart';

class _TypeLacvKey {
  final TagType type;
  final Lacv lacv;

  const _TypeLacvKey(this.type, this.lacv);

  @override
  bool operator ==(Object other) =>
      other is _TypeLacvKey && other.type == type && other.lacv == lacv;

  @override
  int get hashCode => Object.hash(type, lacv);
}

class _TypeNameKey {
  final TagType type;
  final String name;

  const _TypeNameKey(this.type, this.name);

  @override
  bool operator ==(Object other) =>
      other is _TypeNameKey && other.type == type && other.name == name;

  @override
  int get hashCode => Object.hash(type, name);
}

/// A named collection of [Tag]s within a SPIF, identified by an OID and a
/// human-readable name (e.g. "Releasability").
///
/// Ported from `spiffing/include/spiffing/tagset.h` / `tagset.cc`.
class TagSet {
  final String id;
  final String name;

  final Map<String, Tag> _tags = {};
  final Map<_TypeLacvKey, Category> _cats = {};
  final Map<_TypeNameKey, Category> _catNames = {};

  Markings? markings;

  TagSet(this.id, this.name);

  bool get hasMarkings => markings != null;

  /// Returns the best display phrase for this tag set in [langTag], falling
  /// back to [name] if there is no marking (or no matching phrase).
  String displayName([String langTag = '']) {
    final m = markings?.marking(langTag);
    if (m != null) {
      final phrase = m.phrase(MarkingCode.pageBottom, name);
      if (phrase.isNotEmpty) return phrase;
    }
    return name;
  }

  /// All tags defined within this tag set, in insertion order.
  List<Tag> tags() => _tags.values.toList();

  void addTag(Tag t) {
    _tags[t.name] = t;
  }

  void addCategory(Tag tag, Category cat) {
    _cats[_TypeLacvKey(tag.tagType, cat.lacv)] = cat;
    var t = tag.tagType;
    if (t == TagType.enumeratedPermissive) {
      t = TagType.permissive;
    } else if (t == TagType.enumeratedRestrictive) {
      t = TagType.restrictive;
    }
    _catNames[_TypeNameKey(t, cat.name.toLowerCase())] = cat;
  }

  Category categoryLookup(TagType type, Lacv lacv) {
    final cat = _cats[_TypeLacvKey(type, lacv)];
    if (cat == null) {
      throw SpifRefError('Cannot find the tagType/LACV');
    }
    return cat;
  }

  Category categoryLookupByName(TagType type, String name) {
    final cat = _catNames[_TypeNameKey(type, name.toLowerCase())];
    if (cat == null) {
      throw SpifRefError('Cannot find the tagType/name: $name');
    }
    return cat;
  }

  /// Returns all categories of the given [type], ordered by ordinal
  /// (mirroring the C++ `std::set<CategoryRef>` ordering).
  Set<Category> categories(TagType type) {
    final result = SplayTreeSet<Category>();
    for (final entry in _cats.entries) {
      if (entry.key.type == type) {
        result.add(entry.value);
      }
    }
    return result;
  }

  void compile(Spif spif) {
    for (final cat in _cats.values) {
      cat.compile(spif);
    }
  }
}
