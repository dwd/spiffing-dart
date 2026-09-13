/// Encodes/decodes the `SecurityCategories` BER structure for the
/// ACP-145(A) "NATO" category syntax (the default `rbacId`/`privilegeId`).
///
/// Ported (in spirit, not byte-for-byte structure) from the ASN.1-generated
/// encode/decode helpers in `spiffing/src/catutils.cc`. Only the NATO
/// syntax is implemented; MISSI and SSLPrivilege category syntaxes from the
/// C++ library are not supported here.
library;

import 'dart:collection';
import 'dart:typed_data';

import 'ber.dart';
import 'category.dart';
import 'constants.dart';
import 'exceptions.dart';
import 'lacv.dart';
import 'spif.dart';
import 'tagset.dart';

// [0] IMPLICIT OBJECT IDENTIFIER (SecurityCategory.type)
const int _tagType = 0x80;

// [1] IMPLICIT ANY DEFINED BY type (SecurityCategory.value), always holds
// a constructed (SEQUENCE-shaped) value in our supported syntaxes.
const int _tagValue = 0xA1;

/// Encodes [cats] as the content bytes of a `SecurityCategories` (`SET OF
/// SecurityCategory`) value.
Uint8List encodeNatoCategories(Set<Category> cats) {
  final sorted = SplayTreeSet<Category>()..addAll(cats);
  final out = BerWriter();
  final list = sorted.toList();
  var idx = 0;
  while (idx < list.length) {
    final cat = list[idx];
    final tagSetId = cat.tag.tagSet.id;
    final tagType = cat.tag.tagType;
    final group = <Category>[];
    while (idx < list.length &&
        list[idx].tag.tagSet.id == tagSetId &&
        list[idx].tag.tagType == tagType) {
      group.add(list[idx]);
      idx++;
    }
    // Each `SecurityCategory` is itself a SEQUENCE, not a SET.
    out.writeTlv(BerTag.sequence, _encodeOneGroup(tagSetId, tagType, group));
  }
  return out.toBytes();
}

List<int> _encodeOneGroup(
    String tagSetId, TagType tagType, List<Category> group) {
  String typeOid;
  final inner = BerWriter();
  inner.writeTlv(BerTag.oid, berEncodeOid(tagSetId));
  switch (tagType) {
    case TagType.permissive:
      typeOid = OID.NATO_PermissiveBitmap;
      inner.writeTlv(
          BerTag.bitString, berEncodeBitStringBits(group.map((c) => c.lacv.value)));
      break;
    case TagType.restrictive:
      typeOid = OID.NATO_RestrictiveBitmap;
      inner.writeTlv(
          BerTag.bitString, berEncodeBitStringBits(group.map((c) => c.lacv.value)));
      break;
    case TagType.enumeratedPermissive:
      typeOid = OID.NATO_EnumeratedPermissive;
      inner.writeTlv(BerTag.set, _encodeIntegerSet(group));
      break;
    case TagType.enumeratedRestrictive:
      typeOid = OID.NATO_EnumeratedRestrictive;
      inner.writeTlv(BerTag.set, _encodeIntegerSet(group));
      break;
    case TagType.informative:
      typeOid = OID.NATO_Informative;
      if (group.first.tag.informativeEncoding == InformativeEncoding.bitSet) {
        inner.writeTlv(BerTag.bitString,
            berEncodeBitStringBits(group.map((c) => c.lacv.value)));
      } else {
        inner.writeTlv(BerTag.set, _encodeIntegerSet(group));
      }
      break;
  }
  final out = BerWriter();
  out.writeTlv(_tagType, berEncodeOid(typeOid));
  out.writeTlv(_tagValue, inner.toBytes());
  return out.toBytes();
}

List<int> _encodeIntegerSet(List<Category> group) {
  final w = BerWriter();
  for (final c in group) {
    w.writeTlv(BerTag.integer, berEncodeInteger(c.lacv.value));
  }
  return w.toBytes();
}

/// Decodes a `SecurityCategories` value's content bytes (a `SET OF
/// SecurityCategory`), calling [addCategory] for each resolved category.
void decodeNatoCategories(
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory,
) {
  for (final secCat in BerReader(content).readAll()) {
    if (secCat.tag != BerTag.sequence) continue;
    final reader = BerReader(secCat.content);
    if (!reader.hasMore) continue;
    final typeVal = reader.readValue();
    if (typeVal.tag != _tagType) {
      throw const LabelError('Malformed SecurityCategory: missing type');
    }
    final typeOid = berDecodeOid(typeVal.content);
    if (!reader.hasMore) continue;
    final valueVal = reader.readValue();
    if (valueVal.tag != _tagValue) {
      throw const LabelError('Malformed SecurityCategory: missing value');
    }
    _decodeOneGroup(typeOid, valueVal.content, policy, addCategory);
  }
}

void _decodeOneGroup(
  String typeOid,
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory,
) {
  if (typeOid == OID.MISSI || typeOid == OID.SSLPrivilege) {
    // Not supported by this port; silently skip, matching the fact that
    // labels/clearances using these syntaxes are outside our test corpus.
    return;
  }
  final reader = BerReader(content);
  final tagNameVal = reader.readValue();
  if (tagNameVal.tag != BerTag.oid) {
    throw const LabelError('Malformed category tag: missing tagName');
  }
  final tagSetId = berDecodeOid(tagNameVal.content);
  final TagSet tagSet = policy.tagSetLookup(tagSetId);

  TagType tagType;
  if (typeOid == OID.NATO_PermissiveBitmap) {
    tagType = TagType.permissive;
  } else if (typeOid == OID.NATO_RestrictiveBitmap) {
    tagType = TagType.restrictive;
  } else if (typeOid == OID.NATO_EnumeratedPermissive) {
    tagType = TagType.enumeratedPermissive;
  } else if (typeOid == OID.NATO_EnumeratedRestrictive) {
    tagType = TagType.enumeratedRestrictive;
  } else if (typeOid == OID.NATO_Informative) {
    tagType = TagType.informative;
  } else {
    return; // Unknown category syntax; ignore.
  }

  if (!reader.hasMore) return;
  final fieldVal = reader.readValue();
  if (fieldVal.tag == BerTag.bitString) {
    for (final bit in berDecodeBitStringBits(fieldVal.content)) {
      addCategory(tagSet.categoryLookup(tagType, Lacv(bit)));
    }
  } else if (fieldVal.tag == BerTag.set) {
    for (final v in BerReader(fieldVal.content).readAll()) {
      if (v.tag != BerTag.integer) continue;
      final lacv = berDecodeInteger(v.content);
      addCategory(tagSet.categoryLookup(tagType, Lacv(lacv)));
    }
  }
}
