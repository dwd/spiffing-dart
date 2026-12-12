import 'dart:collection';
import 'dart:convert';

import 'package:xml/xml.dart';

import 'ber.dart';
import 'category.dart';
import 'constants.dart';
import 'exceptions.dart';
import 'lacv.dart';
import 'nato_categories.dart';
import 'site.dart';
import 'spif.dart';

/// Produces a UTC ISO-8601 timestamp (e.g. "2026-12-11T13:37:00Z") suitable
/// for CreationDateTime/ReviewDateTime, used when NATO XML output needs to
/// emit one of these ADatP-4774-required elements but the caller never set
/// one explicitly.
String _natoCurrentDateTime() {
  final now = DateTime.now().toUtc();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${now.year.toString().padLeft(4, '0')}-${two(now.month)}-'
      '${two(now.day)}T${two(now.hour)}:${two(now.minute)}:'
      '${two(now.second)}Z';
}

/// A security clearance: a policy id, a set of allowed classifications,
/// and a set of categories, as defined by a [Spif].
///
/// Ported from `spiffing/include/spiffing/clearance.h` / `src/clearance.cc`.
class Clearance {
  Spif? _policy;
  String policyId = '';
  final Set<int> _classList = <int>{};
  final Set<Category> _cats = SplayTreeSet<Category>();

  /// ADatP-4774 confidentiality metadata. These are only read/written by
  /// the NATO (ADatP-4774) XML format (see [_parseXmlNato]/[_writeXmlNato]);
  /// other formats (debug XML, BER/DER) neither read nor write them, so a
  /// clearance round-tripped through those formats will silently lose this
  /// metadata.
  String creationDateTime = '';
  String reviewDateTime = '';
  String originatorID = '';
  String privacyMark = '';

  Clearance._();

  /// Parses [data] (in the given [fmt]) as a security clearance.
  factory Clearance.parse(String data, Format fmt) {
    final clearance = Clearance._();
    clearance._doParse(data, fmt);
    return clearance;
  }

  Spif get policy => _policy!;

  Set<int> get classifications => _classList;

  Set<Category> get categories => _cats;

  bool hasClassification(int lacv) => _classList.contains(lacv);

  bool hasCategory(Category cat) => _cats.contains(cat);

  bool hasCategorySet(Set<Category> cats) {
    for (final cat in cats) {
      if (hasCategory(cat)) return true;
    }
    return false;
  }

  void addCategory(Category cat) {
    _cats.add(cat);
  }

  void _doParse(String clearance, Format fmt) {
    if (clearance.isEmpty) {
      throw const ClearanceError('No data to parse');
    }
    switch (fmt) {
      case Format.ber:
        _parseBer(clearance);
        break;
      case Format.xml:
        _parseXml(clearance);
        break;
      case Format.any:
        _parseAny(clearance);
        break;
      case Format.nato:
        _parseXmlNato(clearance);
        break;
    }
  }

  /// Serializes this clearance in the given [fmt].
  String write(Format fmt) {
    switch (fmt) {
      case Format.ber:
        return _writeBer();
      case Format.xml:
        return _writeXmlDebug();
      case Format.nato:
        return _writeXmlNato();
      case Format.any:
        throw const ClearanceError('Unknown format');
    }
  }

  void _parseBer(String clearance) {
    final bytes = latin1.encode(clearance);
    final outer = BerReader(bytes);
    if (!outer.hasMore) {
      throw const ClearanceError('Failed to parse BER/DER encoded clearance');
    }
    final seq = outer.readValue();
    if (seq.tag != BerTag.sequence) {
      throw const ClearanceError('Failed to parse BER/DER encoded clearance');
    }
    final reader = BerReader(seq.valueBytes());
    String? policyOid;
    Set<int>? classBits;
    ASN1Object? categoriesValue;
    while (reader.hasMore) {
      final v = reader.readValue();
      switch (v.tag) {
        case BerTag.oid:
          policyOid ??= berDecodeOid(v.valueBytes());
          break;
        case BerTag.bitString:
          classBits = berDecodeBitStringBits(v.valueBytes());
          break;
        case BerTag.set:
          categoriesValue = v;
          break;
      }
    }
    if (classBits != null) _classList.addAll(classBits);
    if (policyOid == null) {
      throw const ClearanceError('No policy in clearance');
    }
    policyId = policyOid;
    _policy = Site.site.spif(policyId);
    if (categoriesValue != null) {
      decodeNatoCategories(categoriesValue.valueBytes(), _policy!, addCategory,
          allowSslp: true);
    }
  }

  void _parseXml(String clearance) {
    final doc = XmlDocument.parse(clearance);
    final root = doc.rootElement;
    final xmlns = root.getAttribute('xmlns');
    if (xmlns == 'http://surevine.com/xmlns/spiffy') {
      _parseXmlDebug(clearance);
    } else if (xmlns == 'urn:nato:stanag:4774:confidentialityclearance:1:0') {
      _parseXmlNato(clearance);
    } else {
      throw const ClearanceError('Namespace not found');
    }
  }

  void _parseXmlDebug(String clearance) {
    final doc = XmlDocument.parse(clearance);
    final root = doc.rootElement;
    if (root.name.local != 'clearance') {
      throw const ClearanceError('Not a clearance');
    }
    if (root.getAttribute('xmlns') != 'http://surevine.com/xmlns/spiffy') {
      throw const ClearanceError('XML Namespace of clearance is unknown');
    }
    final securityPolicy = root.getElement('policy');
    if (securityPolicy != null) {
      final idAttr = securityPolicy.getAttribute('id');
      if (idAttr != null) policyId = idAttr;
      _policy = Site.site.spif(policyId);
      if (_policy!.policyId != policyId) {
        throw ClearanceError('Policy mismatch: $policyId');
      }
    } else {
      throw const ClearanceError('No policy in clearance');
    }
    for (final securityClassification in root.findElements('classification')) {
      final lacvAttr = securityClassification.getAttribute('lacv');
      if (lacvAttr != null) {
        _classList.add(int.parse(lacvAttr));
      }
    }
    for (final tag in root.findElements('tag')) {
      final typeAttr = tag.getAttribute('type');
      if (typeAttr == null) throw const ClearanceError('tag without type');
      final type = _parseTagTypeAttr(typeAttr);
      final idAttr = tag.getAttribute('id');
      if (idAttr == null) throw const ClearanceError('tag without id');
      final lacvAttr = tag.getAttribute('lacv');
      if (lacvAttr == null) throw const ClearanceError('tag without lacv');
      final cat = _policy!
          .tagSetLookup(idAttr)
          .categoryLookup(type, Lacv.parse(lacvAttr));
      addCategory(cat);
    }
  }

  void _parseXmlNato(String clearance) {
    final doc = XmlDocument.parse(clearance);
    final root = doc.rootElement;
    if (root.name.local != 'ConfidentialityClearance') {
      throw const ClearanceError('Not a clearance');
    }
    if (root.getAttribute('xmlns') !=
        'urn:nato:stanag:4774:confidentialityclearance:1:0') {
      throw const ClearanceError('XML Namespace of clearance is unknown');
    }
    final securityPolicy = root.getElement('PolicyIdentifier');
    if (securityPolicy != null) {
      final idAttr = securityPolicy.getAttribute('URI');
      policyId = idAttr ?? '';
      if (policyId.startsWith('urn:oid:')) {
        policyId = policyId.substring(8);
      } else {
        policyId = '';
      }
      _policy = Site.site.spifByName(securityPolicy.innerText);
      if (policyId.isEmpty) policyId = _policy!.policyId;
      if (_policy!.policyId != policyId) {
        throw ClearanceError('Policy mismatch: $policyId');
      }
    } else {
      throw const ClearanceError('No policy in clearance');
    }
    final classList = root.getElement('ClassificationList');
    if (classList != null) {
      for (final securityClassification
          in classList.findElements('Classification')) {
        final classn = _policy!
            .classificationLookupByName(securityClassification.innerText);
        _classList.add(classn.lacv);
      }
    }
    // ADatP-4774 confidentiality metadata (see the field docs above for the
    // limitations of this support, e.g. no SuccessionHandling).
    final creation = root.getElement('CreationDateTime');
    if (creation != null) creationDateTime = creation.innerText;
    final review = root.getElement('ReviewDateTime');
    if (review != null) reviewDateTime = review.innerText;
    final originator = root.getElement('OriginatorID');
    if (originator != null) originatorID = originator.innerText;
    final privacy = root.getElement('PrivacyMark');
    if (privacy != null) privacyMark = privacy.innerText;
    for (final tag in root.findElements('Category')) {
      final typeAttr = tag.getAttribute('Type');
      if (typeAttr == null) throw const ClearanceError('tag without Type');
      TagType type;
      if (typeAttr == 'RESTRICTIVE') {
        type = TagType.restrictive;
      } else if (typeAttr == 'PERMISSIVE') {
        type = TagType.permissive;
      } else {
        throw ClearanceError('unsupported tag type $typeAttr');
      }
      final tagNameAttr = tag.getAttribute('TagName');
      if (tagNameAttr == null) {
        throw const ClearanceError('Category without TagName');
      }
      final tagSet = _policy!.tagSetLookupByName(tagNameAttr);
      // The base schema technically permits IntegerValue/BitStringValue as
      // Category children (a substitution-group artifact), but the spec
      // text says only GenericValue is valid; diagnose them explicitly
      // instead of silently ignoring them.
      if (tag.getElement('IntegerValue') != null) {
        throw const ClearanceError('Category contains disallowed IntegerValue');
      }
      if (tag.getElement('BitStringValue') != null) {
        throw const ClearanceError('Category contains disallowed BitStringValue');
      }
      for (final valTag in tag.findElements('GenericValue')) {
        final cat = tagSet.categoryLookupByName(type, valTag.innerText);
        addCategory(cat);
      }
    }
  }

  void _parseAny(String clearance) {
    try {
      XmlDocument.parse(clearance);
    } on XmlException {
      _parseBer(clearance);
      return;
    }
    _parseXml(clearance);
  }

  TagType _parseTagTypeAttr(String v) {
    switch (v) {
      case 'restrictive':
        return TagType.restrictive;
      case 'permissive':
        return TagType.permissive;
      case 'enumeratedPermissive':
        return TagType.enumeratedPermissive;
      case 'enumeratedRestrictive':
        return TagType.enumeratedRestrictive;
      default:
        throw ClearanceError('unsupported tag type $v');
    }
  }

  String _writeXmlDebug() {
    final builder = XmlBuilder();
    builder.element('clearance', attributes: {
      'xmlns': 'http://surevine.com/xmlns/spiffy',
    }, nest: () {
      builder.element('policy', attributes: {'id': policyId});
      for (final lacv in _classList) {
        builder.element('classification', attributes: {'lacv': '$lacv'});
      }
      for (final cat in _cats) {
        builder.element('tag', attributes: {
          'type': _tagTypeAttrName(cat.tag.tagType),
          'lacv': cat.lacv.toString(),
          'id': cat.tag.tagSet.id,
        });
      }
    });
    return builder.buildDocument().toXmlString();
  }

  String _tagTypeAttrName(TagType t) {
    switch (t) {
      case TagType.restrictive:
        return 'restrictive';
      case TagType.permissive:
        return 'permissive';
      case TagType.enumeratedPermissive:
        return 'enumeratedPermissive';
      case TagType.enumeratedRestrictive:
        return 'enumeratedRestrictive';
      case TagType.informative:
        throw const ClearanceError('Tagtype unimplemented!');
    }
  }

  String _writeXmlNato() {
    const slab = 'urn:nato:stanag:4774:confidentialitymetadatalabel:1:0';
    final builder = XmlBuilder();
    builder.element('ConfidentialityClearance', attributes: {
      'xmlns': 'urn:nato:stanag:4774:confidentialityclearance:1:0',
    }, nest: () {
      builder.element('PolicyIdentifier',
          attributes: {
            'xmlns': slab,
            'URI': 'urn:oid:$policyId',
          },
          nest: policy.name);
      builder.element('ClassificationList', nest: () {
        for (final lacv in _classList) {
          final cls = policy.classificationLookup(lacv);
          builder.element('Classification',
              attributes: {'xmlns': slab}, nest: cls.name);
        }
      });
      // ADatP-4774 confidentiality metadata. CreationDateTime and
      // PrivacyMark are mandatory per the spec, so if the caller never set
      // them we fabricate values here (a current timestamp, and an empty
      // PrivacyMark) rather than omit the elements. ReviewDateTime is only
      // optional if SuccessionHandling is present, which this library does
      // not support, so we always emit it too, defaulting to the creation
      // time when unset. OriginatorID is only strongly recommended, so it
      // is omitted unless the caller set it.
      final creationValue =
          creationDateTime.isEmpty ? _natoCurrentDateTime() : creationDateTime;
      builder.element('CreationDateTime', nest: creationValue);
      final reviewValue =
          reviewDateTime.isEmpty ? creationValue : reviewDateTime;
      builder.element('ReviewDateTime', nest: reviewValue);
      if (originatorID.isNotEmpty) {
        builder.element('OriginatorID', nest: originatorID);
      }
      builder.element('PrivacyMark', nest: privacyMark);
      String tagsetId = '';
      TagType? tagType;
      for (final cat in _cats) {
        if (cat.tag.tagSet.id != tagsetId || cat.tag.tagType != tagType) {
          tagsetId = cat.tag.tagSet.id;
          tagType = cat.tag.tagType;
          String p;
          switch (cat.tag.tagType) {
            case TagType.enumeratedRestrictive:
            case TagType.restrictive:
              p = 'RESTRICTIVE';
              break;
            case TagType.enumeratedPermissive:
            case TagType.permissive:
              p = 'PERMISSIVE';
              break;
            case TagType.informative:
              throw const ClearanceError('Tagtype unimplemented!');
          }
          builder.element('Category', attributes: {
            'xmlns': slab,
            'Type': p,
            'URI': 'urn:oid:${cat.tag.tagSet.id}',
            'TagName': cat.tag.tagSet.name,
          }, nest: () {
            for (final c2 in _cats.where((c) =>
                c.tag.tagSet.id == tagsetId && c.tag.tagType == tagType)) {
              builder.element('GenericValue', nest: c2.name);
            }
          });
        }
      }
    });
    return builder.buildDocument().toXmlString();
  }

  String _writeBer() {
    final content = BerWriter();
    content.writeTlv(BerTag.oid, berEncodeOid(policyId));
    content.writeTlv(BerTag.bitString, berEncodeBitStringBits(_classList));
    if (_cats.isNotEmpty) {
      if (policy.privilegeId == OID.SSLPrivilege) {
        content.writeTlv(BerTag.set, encodeSslpCategories(_cats));
      } else {
        content.writeTlv(BerTag.set, encodeNatoCategories(_cats));
      }
    }
    final outer = BerWriter();
    outer.writeTlv(BerTag.sequence, content.toBytes());
    return latin1.decode(outer.toBytes());
  }
}
