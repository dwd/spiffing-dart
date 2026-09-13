/// Encodes/decodes the `SecurityCategories` BER structure for the
/// ACP-145(A) "NATO" (default), MISSI, and SSLPrivilege category syntaxes.
///
/// Ported (in spirit, not byte-for-byte structure) from the ASN.1-generated
/// encode/decode helpers in `spiffing/src/catutils.cc`. Per the C++
/// library, MISSI is only ever used for [Label] categories (selected via
/// `Spif.rbacId`) and SSLPrivilege is only ever used for [Clearance]
/// categories (selected via `Spif.privilegeId`); the NATO syntax is common
/// to both.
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
// a constructed (SEQUENCE/SET-shaped) value in the syntaxes supported here.
const int _tagValue = 0xA1;

// MISSI `SecurityTag` CHOICE tags (all context, constructed).
const int _missiRestrictiveBitMap = 0xA1; // [1] IMPLICIT SEQUENCE
const int _missiEnumeratedAttributes = 0xA2; // [2] IMPLICIT SEQUENCE
const int _missiPermissiveBitMap = 0xA6; // [6] IMPLICIT SEQUENCE
const int _missiFreeFormField = 0xA7; // [7] EXPLICIT ANY

// SSLPrivilege `SecurityTagPrivilege` CHOICE tags. Unlike MISSI, these are
// IMPLICIT-tagged directly onto the primitive/SET-OF value (no wrapping
// SEQUENCE, and no `freeFormField`/informative alternative).
const int _sslpRestrictiveBitMap = 0x81; // [1] IMPLICIT BIT STRING
const int _sslpEnumeratedAttributes = 0xA2; // [2] IMPLICIT SET OF INTEGER
const int _sslpPermissiveBitMap = 0x86; // [6] IMPLICIT BIT STRING

/// Encodes [cats] as the content bytes of a `SecurityCategories` (`SET OF
/// SecurityCategory`) value, using the NATO syntax.
Uint8List encodeNatoCategories(Set<Category> cats) {
  final list = (SplayTreeSet<Category>()..addAll(cats)).toList();
  final elements = <ASN1Object>[];
  var idx = 0;
  while (idx < list.length) {
    final tagSetId = list[idx].tag.tagSet.id;
    final tagType = list[idx].tag.tagType;
    final group = <Category>[];
    while (idx < list.length &&
        list[idx].tag.tagSet.id == tagSetId &&
        list[idx].tag.tagType == tagType) {
      group.add(list[idx]);
      idx++;
    }
    elements.add(_encodeSecurityCategory(tagSetId, tagType, group));
  }
  return _concat(elements);
}

/// A single `SecurityCategory ::= SEQUENCE { type [0] IMPLICIT OBJECT
/// IDENTIFIER, value [1] EXPLICIT ANY DEFINED BY type }` for the NATO
/// syntax; `value`'s natural type is always SEQUENCE-shaped here.
ASN1Object _encodeSecurityCategory(
    String tagSetId, TagType tagType, List<Category> group) {
  String typeOid;
  final fields = <ASN1Object>[
    ASN1ObjectIdentifier.fromComponentString(tagSetId),
  ];
  switch (tagType) {
    case TagType.permissive:
      typeOid = OID.NATO_PermissiveBitmap;
      fields.add(_bitStringOf(group));
      break;
    case TagType.restrictive:
      typeOid = OID.NATO_RestrictiveBitmap;
      fields.add(_bitStringOf(group));
      break;
    case TagType.enumeratedPermissive:
      typeOid = OID.NATO_EnumeratedPermissive;
      fields.add(_integerSetOf(group));
      break;
    case TagType.enumeratedRestrictive:
      typeOid = OID.NATO_EnumeratedRestrictive;
      fields.add(_integerSetOf(group));
      break;
    case TagType.informative:
      typeOid = OID.NATO_Informative;
      if (group.first.tag.informativeEncoding == InformativeEncoding.bitSet) {
        fields.add(_bitStringOf(group));
      } else {
        fields.add(_integerSetOf(group));
      }
      break;
  }
  final valueSeq = ASN1Sequence()..elements.addAll(fields);
  return ASN1Sequence(tag: BerTag.sequence)
    ..add(ASN1ObjectIdentifier.fromComponentString(typeOid, tag: _tagType))
    ..add(ASN1Object.preEncoded(_tagValue, valueSeq.encodedBytes));
}

ASN1BitString _bitStringOf(List<Category> group, {int tag = BerTag.bitString}) {
  return _bitStringFromBits(group.map((c) => c.lacv.value), tag: tag);
}

/// Builds an [ASN1BitString] (optionally with an overridden IMPLICIT [tag])
/// whose set bits are exactly [bits].
ASN1BitString _bitStringFromBits(Iterable<int> bits,
    {int tag = BerTag.bitString}) {
  if (bits.isEmpty) return ASN1BitString([0], unusedbits: 0, tag: tag);
  final maxBit = bits.reduce((a, b) => a > b ? a : b);
  final nBytes = (maxBit ~/ 8) + 1;
  final stringValue = List<int>.filled(nBytes, 0);
  for (final bit in bits) {
    stringValue[bit ~/ 8] |= 1 << (7 - (bit % 8));
  }
  final unusedBits = (nBytes * 8) - (maxBit + 1);
  return ASN1BitString(stringValue, unusedbits: unusedBits, tag: tag);
}

ASN1Set _integerSetOf(List<Category> group) {
  final set = ASN1Set();
  for (final c in group) {
    set.add(ASN1Integer.fromInt(c.lacv.value));
  }
  return set;
}

Uint8List _concat(List<ASN1Object> elements) {
  final b = BytesBuilder();
  for (final e in elements) {
    b.add(e.encodedBytes);
  }
  return b.toBytes();
}

/// Decodes a `SecurityCategories` value's content bytes (a `SET OF
/// SecurityCategory`), calling [addCategory] for each resolved category.
/// [allowMissi] enables MISSI category decoding (only valid for [Label]);
/// [allowSslp] enables SSLPrivilege category decoding (only valid for
/// [Clearance]); an unrecognised syntax appearing where it is not allowed
/// is silently ignored, matching the C++ library's behaviour.
void decodeNatoCategories(
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory, {
  bool allowMissi = false,
  bool allowSslp = false,
}) {
  for (final secCat in BerReader(content).readAll()) {
    if (secCat is! ASN1Sequence) continue;
    final elements = secCat.elements;
    if (elements.isEmpty) continue;
    final typeVal = elements[0];
    if (typeVal.tag != _tagType) {
      throw const LabelError('Malformed SecurityCategory: missing type');
    }
    final typeOid = berDecodeOid(typeVal.valueBytes());
    if (elements.length < 2) continue;
    final valueVal = elements[1];
    if (valueVal.tag != _tagValue) {
      throw const LabelError('Malformed SecurityCategory: missing value');
    }
    if (typeOid == OID.MISSI) {
      if (allowMissi) {
        _decodeMissiCategory(valueVal.valueBytes(), policy, addCategory);
      }
      continue;
    }
    if (typeOid == OID.SSLPrivilege) {
      if (allowSslp) {
        _decodeSslpCategory(valueVal.valueBytes(), policy, addCategory);
      }
      continue;
    }
    _decodeNatoGroup(typeOid, valueVal.valueBytes(), policy, addCategory);
  }
}

void _decodeNatoGroup(
  String typeOid,
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory,
) {
  // [content] is exactly the full TLV of the natural SEQUENCE-shaped
  // `RestrictiveTag`/`PermissiveTag`/`EnumeratedTag`/`InformativeTag`
  // value (it was read via the `[1] EXPLICIT` wrapper's content).
  final seq = berReadTagged(content);
  final fields = berChildren(seq);
  if (fields.isEmpty) return;
  final tagNameVal = fields[0];
  if (tagNameVal.tag != BerTag.oid) {
    throw const LabelError('Malformed category tag: missing tagName');
  }
  final tagSetId = berDecodeOid(tagNameVal.valueBytes());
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

  if (fields.length < 2) return;
  final fieldVal = fields[1];
  if (fieldVal.tag == BerTag.bitString) {
    for (final bit in berDecodeBitStringBits(fieldVal.valueBytes())) {
      addCategory(tagSet.categoryLookup(tagType, Lacv(bit)));
    }
  } else if (fieldVal.tag == BerTag.set) {
    for (final v in berChildren(fieldVal)) {
      if (v.tag != BerTag.integer) continue;
      addCategory(tagSet.categoryLookup(
          tagType, Lacv(berDecodeInteger(v.valueBytes()))));
    }
  }
}

/// Encodes [cats] as the content of a `SecurityCategories` SET containing
/// exactly one MISSI `SecurityCategory`, per `Internal::missi_catencode`.
Uint8List encodeMissiCategories(Set<Category> cats) {
  final list = (SplayTreeSet<Category>()..addAll(cats)).toList();
  final namedTagSets = <ASN1Object>[];
  var idx = 0;
  while (idx < list.length) {
    final tagSetId = list[idx].tag.tagSet.id;
    final group = <Category>[];
    while (idx < list.length && list[idx].tag.tagSet.id == tagSetId) {
      group.add(list[idx]);
      idx++;
    }
    namedTagSets.add(_encodeMissiNamedTagSet(tagSetId, group));
  }
  final standardSecurityLabel = ASN1Set()..elements.addAll(namedTagSets);
  final secCat = ASN1Sequence(tag: BerTag.sequence)
    ..add(ASN1ObjectIdentifier.fromComponentString(OID.MISSI, tag: _tagType))
    ..add(ASN1Object.preEncoded(_tagValue, standardSecurityLabel.encodedBytes));
  return secCat.encodedBytes;
}

/// `NamedTagSet ::= SEQUENCE { tagSetName OBJECT IDENTIFIER, securityTags
/// SEQUENCE OF SecurityTag }`.
ASN1Sequence _encodeMissiNamedTagSet(
    String tagSetId, List<Category> catsForTagSet) {
  final securityTags = <ASN1Object>[];
  var idx = 0;
  while (idx < catsForTagSet.length) {
    final tagType = catsForTagSet[idx].tag.tagType;
    final group = <Category>[];
    while (idx < catsForTagSet.length &&
        catsForTagSet[idx].tag.tagType == tagType) {
      group.add(catsForTagSet[idx]);
      idx++;
    }
    securityTags.add(_encodeMissiSecurityTag(tagType, group));
  }
  return ASN1Sequence()
    ..add(ASN1ObjectIdentifier.fromComponentString(tagSetId))
    ..add(ASN1Sequence()..elements.addAll(securityTags));
}

/// `SecurityTag ::= CHOICE { restrictivebitMap [1] IMPLICIT SEQUENCE {
/// securityLevel INTEGER OPTIONAL, attributeFlags BIT STRING }, ...,
/// enumeratedAttributes [2] IMPLICIT SEQUENCE { securityLevel INTEGER
/// OPTIONAL, attributeFlags SET OF SecurityAttribute }, ...,
/// permissivebitMap [6] IMPLICIT SEQUENCE {...same as [1]...}, ...,
/// freeFormField [7] EXPLICIT TagType7Data }`. `securityLevel` is never
/// populated by this port (mirroring the C++ encoder).
ASN1Object _encodeMissiSecurityTag(TagType tagType, List<Category> group) {
  switch (tagType) {
    case TagType.restrictive:
      return ASN1Object.preEncoded(
          _missiRestrictiveBitMap, _bitStringOf(group).encodedBytes);
    case TagType.permissive:
      return ASN1Object.preEncoded(
          _missiPermissiveBitMap, _bitStringOf(group).encodedBytes);
    case TagType.enumeratedPermissive:
    case TagType.enumeratedRestrictive:
      return ASN1Object.preEncoded(
          _missiEnumeratedAttributes, _integerSetOf(group).encodedBytes);
    case TagType.informative:
      final Uint8List inner;
      if (group.first.tag.informativeEncoding == InformativeEncoding.bitSet) {
        inner = _bitStringOf(group).encodedBytes;
      } else {
        inner = _integerSetOf(group).encodedBytes;
      }
      return ASN1Object.preEncoded(_missiFreeFormField, inner);
  }
}

void _decodeMissiCategory(
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory,
) {
  if (content.isEmpty) {
    throw const LabelError('MISSI tag missing or corrupt');
  }
  final outer = berReadTagged(content);
  if (outer.tag != BerTag.set) {
    // The lrbacInfo CHOICE alternative would be SEQUENCE-tagged; only the
    // prbacSecurityCategories (SET) alternative is supported.
    throw const LabelError('MISSI tag uses unsupported local RBAC policy');
  }
  for (final namedTagSet in berChildren(outer)) {
    if (namedTagSet is! ASN1Sequence || namedTagSet.elements.length < 2) {
      continue;
    }
    final tagSetId = berDecodeOid(namedTagSet.elements[0].valueBytes());
    final tagSet = policy.tagSetLookup(tagSetId);
    for (final secTag in berChildren(namedTagSet.elements[1])) {
      _decodeMissiSecurityTag(secTag, tagSet, addCategory);
    }
  }
}

void _decodeMissiSecurityTag(
  ASN1Object tlv,
  TagSet tagSet,
  void Function(Category) addCategory,
) {
  switch (tlv.tag) {
    case _missiRestrictiveBitMap:
      _decodeMissiBits(
          tlv.valueBytes(), tagSet, TagType.restrictive, addCategory);
      break;
    case _missiPermissiveBitMap:
      _decodeMissiBits(
          tlv.valueBytes(), tagSet, TagType.permissive, addCategory);
      break;
    case _missiEnumeratedAttributes:
      _decodeMissiEnum(tlv.valueBytes(), tagSet, addCategory);
      break;
    case _missiFreeFormField:
      _decodeMissiFreeForm(tlv.valueBytes(), tagSet, addCategory);
      break;
  }
}

// [restrictive/permissive]bitMap's content is `[securityLevel INTEGER
// OPTIONAL] attributeFlags BIT STRING`; scan for the BIT STRING (the
// optional leading INTEGER, if present, is simply skipped).
void _decodeMissiBits(Uint8List content, TagSet tagSet, TagType tagType,
    void Function(Category) addCategory) {
  for (final v in BerReader(content).readAll()) {
    if (v.tag == BerTag.bitString) {
      for (final bit in berDecodeBitStringBits(v.valueBytes())) {
        addCategory(tagSet.categoryLookup(tagType, Lacv(bit)));
      }
    }
  }
}

// enumeratedAttributes's content is `[securityLevel INTEGER OPTIONAL]
// attributeFlags SET OF SecurityAttribute`.
void _decodeMissiEnum(
    Uint8List content, TagSet tagSet, void Function(Category) addCategory) {
  final tagType = tagSet.categories(TagType.enumeratedPermissive).isEmpty
      ? TagType.enumeratedRestrictive
      : TagType.enumeratedPermissive;
  for (final v in BerReader(content).readAll()) {
    if (v.tag != BerTag.set) continue;
    for (final n in berChildren(v)) {
      if (n.tag != BerTag.integer) continue;
      addCategory(tagSet.categoryLookup(
          tagType, Lacv(berDecodeInteger(n.valueBytes()))));
    }
  }
}

// freeFormField is `[7] EXPLICIT TagType7Data`, i.e. [content] is the
// full TLV of the chosen `TagType7Data` CHOICE alternative (BIT STRING or
// SET OF SecurityAttribute).
void _decodeMissiFreeForm(
    Uint8List content, TagSet tagSet, void Function(Category) addCategory) {
  if (content.isEmpty) return;
  final v = berReadTagged(content);
  if (v.tag == BerTag.bitString) {
    for (final bit in berDecodeBitStringBits(v.valueBytes())) {
      addCategory(tagSet.categoryLookup(TagType.informative, Lacv(bit)));
    }
  } else if (v.tag == BerTag.set) {
    for (final n in berChildren(v)) {
      if (n.tag != BerTag.integer) continue;
      addCategory(tagSet.categoryLookup(
          TagType.informative, Lacv(berDecodeInteger(n.valueBytes()))));
    }
  }
}

/// Encodes [cats] as the content of a `SecurityCategories` SET containing
/// exactly one SSLPrivilege `SecurityCategory`, per
/// `Internal::sslp_catencode`. Informative categories are not representable
/// in this syntax and are silently dropped, matching the C++ encoder.
Uint8List encodeSslpCategories(Set<Category> cats) {
  final list = (SplayTreeSet<Category>()..addAll(cats)).toList();
  final namedTagSets = <ASN1Object>[];
  var idx = 0;
  while (idx < list.length) {
    final tagSetId = list[idx].tag.tagSet.id;
    final group = <Category>[];
    while (idx < list.length && list[idx].tag.tagSet.id == tagSetId) {
      group.add(list[idx]);
      idx++;
    }
    namedTagSets.add(_encodeSslpNamedTagSet(tagSetId, group));
  }
  final sslPrivileges = ASN1Set()..elements.addAll(namedTagSets);
  final secCat = ASN1Sequence(tag: BerTag.sequence)
    ..add(ASN1ObjectIdentifier.fromComponentString(OID.SSLPrivilege,
        tag: _tagType))
    ..add(ASN1Object.preEncoded(_tagValue, sslPrivileges.encodedBytes));
  return secCat.encodedBytes;
}

/// `NamedTagSetPrivilege ::= SEQUENCE { tagSetName OBJECT IDENTIFIER,
/// securityTagPrivileges SEQUENCE OF SecurityTagPrivilege }`.
ASN1Sequence _encodeSslpNamedTagSet(
    String tagSetId, List<Category> catsForTagSet) {
  final securityTagPrivileges = <ASN1Object>[];
  var idx = 0;
  while (idx < catsForTagSet.length) {
    final tagType = catsForTagSet[idx].tag.tagType;
    if (tagType == TagType.informative) {
      idx++;
      continue;
    }
    final group = <Category>[];
    while (idx < catsForTagSet.length &&
        catsForTagSet[idx].tag.tagType == tagType) {
      group.add(catsForTagSet[idx]);
      idx++;
    }
    securityTagPrivileges.add(_encodeSslpSecurityTag(tagType, group));
  }
  return ASN1Sequence()
    ..add(ASN1ObjectIdentifier.fromComponentString(tagSetId))
    ..add(ASN1Sequence()..elements.addAll(securityTagPrivileges));
}

/// `SecurityTagPrivilege ::= CHOICE { restrictivebitMap [1] IMPLICIT BIT
/// STRING, enumeratedAttributes [2] IMPLICIT SET OF SecurityAttribute,
/// permissivebitMap [6] IMPLICIT BIT STRING }`.
ASN1Object _encodeSslpSecurityTag(TagType tagType, List<Category> group) {
  switch (tagType) {
    case TagType.restrictive:
      return _bitStringFromBits(group.map((c) => c.lacv.value),
          tag: _sslpRestrictiveBitMap);
    case TagType.permissive:
      return _bitStringFromBits(group.map((c) => c.lacv.value),
          tag: _sslpPermissiveBitMap);
    case TagType.enumeratedPermissive:
    case TagType.enumeratedRestrictive:
      final set = ASN1Set(tag: _sslpEnumeratedAttributes);
      for (final c in group) {
        set.add(ASN1Integer.fromInt(c.lacv.value));
      }
      return set;
    case TagType.informative:
      throw const EquivError(
          'Informative categories are not supported by the SSLPrivilege syntax');
  }
}

void _decodeSslpCategory(
  Uint8List content,
  Spif policy,
  void Function(Category) addCategory,
) {
  if (content.isEmpty) {
    throw const ClearanceError('SSLPrivilege tag missing or corrupt');
  }
  final outer = berReadTagged(content);
  if (outer.tag != BerTag.set) {
    throw const ClearanceError('Could not decode SSLPrivilege tag');
  }
  for (final namedTagSet in berChildren(outer)) {
    if (namedTagSet is! ASN1Sequence || namedTagSet.elements.length < 2) {
      continue;
    }
    final tagSetId = berDecodeOid(namedTagSet.elements[0].valueBytes());
    final tagSet = policy.tagSetLookup(tagSetId);
    for (final secTag in berChildren(namedTagSet.elements[1])) {
      _decodeSslpSecurityTag(secTag, tagSet, addCategory);
    }
  }
}

void _decodeSslpSecurityTag(
  ASN1Object tlv,
  TagSet tagSet,
  void Function(Category) addCategory,
) {
  switch (tlv.tag) {
    case _sslpRestrictiveBitMap:
      for (final bit in berDecodeBitStringBits(tlv.valueBytes())) {
        addCategory(tagSet.categoryLookup(TagType.restrictive, Lacv(bit)));
      }
      break;
    case _sslpPermissiveBitMap:
      for (final bit in berDecodeBitStringBits(tlv.valueBytes())) {
        addCategory(tagSet.categoryLookup(TagType.permissive, Lacv(bit)));
      }
      break;
    case _sslpEnumeratedAttributes:
      final tagType = tagSet.categories(TagType.enumeratedPermissive).isEmpty
          ? TagType.enumeratedRestrictive
          : TagType.enumeratedPermissive;
      // `tlv` is a generic (non-recursed) context-specific object here, so
      // its `attributeFlags SET OF SecurityAttribute` content must be
      // parsed by hand rather than via `berChildren`.
      for (final n in BerReader(tlv.valueBytes()).readAll()) {
        if (n.tag != BerTag.integer) continue;
        addCategory(tagSet.categoryLookup(
            tagType, Lacv(berDecodeInteger(n.valueBytes()))));
      }
      break;
  }
}
