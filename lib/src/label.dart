import 'dart:collection';
import 'dart:convert';

import 'package:xml/xml.dart';

import 'ber.dart';
import 'category.dart';
import 'classification.dart';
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

/// A security label: a policy id, a classification, and a set of
/// categories, as defined by a [Spif].
///
/// Ported from `spiffing/include/spiffing/label.h` / `src/label.cc`.
class Label {
  Spif? _policy;
  String policyId = '';
  Classification? _class;
  final Set<Category> _cats = SplayTreeSet<Category>();

  /// ADatP-4774 confidentiality metadata. These are only read/written by
  /// the NATO (ADatP-4774) XML format (see [_parseXmlNato]/[_writeXmlNato]);
  /// other formats (debug XML, BER/DER) neither read nor write them, so a
  /// label round-tripped through those formats will silently lose this
  /// metadata.
  String creationDateTime = '';
  String reviewDateTime = '';
  String originatorID = '';
  String privacyMark = '';

  Label._();

  /// Parses [data] (in the given [fmt]) as a security label.
  factory Label.parse(String data, Format fmt) {
    final label = Label._();
    label._doParse(data, fmt);
    return label;
  }

  /// Builds a new, empty [Label] for the given [policy]/[classification].
  factory Label.forClassification(Spif policy, int cls) {
    final label = Label._();
    label._policy = policy;
    label.policyId = policy.policyId;
    label._class = policy.classificationLookup(cls);
    return label;
  }

  /// Builds a new, empty [Label] for [policy], defaulting to its
  /// least-senior classification (see [Spif.defaultClassification]).
  factory Label.forPolicy(Spif policy) {
    final label = Label._();
    label._policy = policy;
    label.policyId = policy.policyId;
    label._class = policy.defaultClassification();
    return label;
  }

  Classification get classification => _class!;

  Set<Category> get categories => _cats;

  Spif get policy => _policy!;

  bool hasCategory(Category c) => _cats.contains(c);

  void addCategory(Category cat) {
    _cats.add(cat);
  }

  void removeCategory(Category cat) {
    _cats.remove(cat);
  }

  /// Whether this label currently satisfies its policy's validity rules.
  bool valid() => _policy != null && _policy!.valid(this);

  /// Whether switching this label's classification to [cls] (without any
  /// other changes) would keep it valid.
  bool canSetClassification(Classification cls) {
    if (_policy == null) return false;
    final candidate = _clone()..setClassification(cls);
    return _policy!.valid(candidate);
  }

  /// Whether adding [cat] to this label (without any other changes) would
  /// keep it valid.
  bool canAddCategory(Category cat) {
    if (_policy == null) return false;
    final candidate = _clone()..addCategory(cat);
    return _policy!.valid(candidate);
  }

  /// All categories required by [cls]'s required-category rules.
  Set<Category> requiredCategoriesFor(Classification cls) =>
      cls.requiredCategories();

  /// The subset of [requiredCategoriesFor] that this label is currently
  /// missing.
  Set<Category> missingCategoriesFor(Classification cls) {
    final missing = <Category>{};
    for (final req in cls.requiredCategories()) {
      if (!hasCategory(req)) missing.add(req);
    }
    return missing;
  }

  /// Sets this label's classification to [cls].
  void setClassification(Classification cls) {
    setClassificationByLacv(cls.lacv);
  }

  /// Sets this label's classification to the classification with the given
  /// [lacv], as looked up in this label's policy.
  void setClassificationByLacv(int lacv) {
    if (_policy == null) {
      throw const LabelError('No policy associated with label');
    }
    _class = _policy!.classificationLookup(lacv);
  }

  /// Returns a shallow copy of this label, used internally to evaluate
  /// hypothetical ("would this stay valid if...") changes without mutating
  /// the original.
  Label _clone() {
    final copy = Label._();
    copy._policy = _policy;
    copy.policyId = policyId;
    copy._class = _class;
    copy._cats.addAll(_cats);
    return copy;
  }

  void _doParse(String label, Format fmt) {
    if (label.isEmpty) {
      throw const LabelError('No data to parse');
    }
    switch (fmt) {
      case Format.ber:
        _parseBer(label);
        break;
      case Format.xml:
        _parseXml(label);
        break;
      case Format.any:
        _parseAny(label);
        break;
      case Format.nato:
        _parseXmlNato(label);
        break;
    }
  }

  /// Serializes this label in the given [fmt].
  String write(Format fmt) {
    switch (fmt) {
      case Format.ber:
        return _writeBer();
      case Format.xml:
        return _writeXmlDebug();
      case Format.nato:
        return _writeXmlNato();
      case Format.any:
        throw const LabelError('Unknown format');
    }
  }

  void _parseBer(String label) {
    final bytes = latin1.encode(label);
    final outer = BerReader(bytes);
    if (!outer.hasMore) {
      throw const LabelError('Failed to parse BER/DER encoded label');
    }
    final set = outer.readValue();
    if (set.tag != BerTag.set) {
      throw const LabelError('Failed to parse BER/DER encoded label');
    }
    final reader = BerReader(set.valueBytes());
    String? policyOid;
    int? classLacv;
    ASN1Object? categoriesValue;
    while (reader.hasMore) {
      final v = reader.readValue();
      switch (v.tag) {
        case BerTag.oid:
          policyOid = berDecodeOid(v.valueBytes());
          break;
        case BerTag.integer:
          classLacv = berDecodeInteger(v.valueBytes());
          break;
        case BerTag.set:
          categoriesValue = v;
          break;
        default:
          // Privacy mark (PrintableString/UTF8String) or unknown; ignore.
          break;
      }
    }
    if (policyOid == null) {
      throw const LabelError('No policy in label');
    }
    policyId = policyOid;
    _policy = Site.site.spif(policyId);
    if (_policy!.policyId != policyId) {
      throw LabelError('Policy mismatch: $policyId');
    }
    if (classLacv != null) {
      _class = _policy!.classificationLookup(classLacv);
    }
    if (categoriesValue != null) {
      decodeNatoCategories(categoriesValue.valueBytes(), _policy!, addCategory,
          allowMissi: true);
    }
  }

  void _parseXml(String label) {
    final doc = XmlDocument.parse(label);
    final root = doc.rootElement;
    final xmlns = root.getAttribute('xmlns');
    if (xmlns == 'http://surevine.com/xmlns/spiffy') {
      _parseXmlDebug(label);
    } else if (xmlns ==
        'urn:nato:stanag:4774:confidentialitymetadatalabel:1:0') {
      _parseXmlNato(label);
    } else {
      throw const LabelError('Namespace not found');
    }
  }

  void _parseXmlDebug(String label) {
    final doc = XmlDocument.parse(label);
    final root = doc.rootElement;
    if (root.name.local != 'label') {
      throw const LabelError('Not a label');
    }
    if (root.getAttribute('xmlns') != 'http://surevine.com/xmlns/spiffy') {
      throw const LabelError('XML Namespace of label is unknown');
    }
    final securityPolicy = root.getElement('policy');
    if (securityPolicy != null) {
      final idAttr = securityPolicy.getAttribute('id');
      if (idAttr != null) policyId = idAttr;
      _policy = Site.site.spif(policyId);
      if (_policy!.policyId != policyId) {
        throw LabelError('Policy mismatch: $policyId');
      }
    } else {
      throw const LabelError('No policy in label');
    }
    final securityClassification = root.getElement('classification');
    if (securityClassification != null) {
      final lacvAttr = securityClassification.getAttribute('lacv');
      if (lacvAttr != null) {
        _class = _policy!.classificationLookup(int.parse(lacvAttr));
      }
    }
    for (final tag in root.findElements('tag')) {
      final typeAttr = tag.getAttribute('type');
      if (typeAttr == null) throw const LabelError('tag without type');
      final type = _parseTagTypeAttr(typeAttr);
      final idAttr = tag.getAttribute('id');
      if (idAttr == null) throw const LabelError('tag without id');
      final lacvAttr = tag.getAttribute('lacv');
      if (lacvAttr == null) throw const LabelError('tag without lacv');
      final cat = _policy!
          .tagSetLookup(idAttr)
          .categoryLookup(type, Lacv.parse(lacvAttr));
      addCategory(cat);
    }
  }

  void _parseXmlNato(String label) {
    final doc = XmlDocument.parse(label);
    final org = doc.rootElement;
    // ADatP-4774 defines originatorConfidentialityLabel,
    // alternativeConfidentialityLabel and metadataConfidentialityLabel as
    // three equally-typed global elements (plus a legacy
    // ConfidentialityLabel element for backward compatibility). Spiffing
    // does not yet implement the alternative-label generation/selection
    // semantics of 4774.4, so all four root element names are simply
    // parsed identically here; the caller has no way to tell which kind of
    // label this was, which is a known, documented limitation rather than
    // full support.
    const rootName = {
      'originatorConfidentialityLabel',
      'alternativeConfidentialityLabel',
      'metadataConfidentialityLabel',
      'ConfidentialityLabel',
    };
    if (!rootName.contains(org.name.local)) {
      throw const LabelError('Not a NATO originator label');
    }
    if (org.getAttribute('xmlns') !=
        'urn:nato:stanag:4774:confidentialitymetadatalabel:1:0') {
      throw const LabelError('XML Namespace of label is unknown');
    }
    final info = org.getElement('ConfidentialityInformation');
    if (info == null) {
      throw const LabelError('Missing confidentiality information');
    }
    final securityPolicy = info.getElement('PolicyIdentifier');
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
        throw LabelError('Policy mismatch: $policyId');
      }
    } else {
      throw const LabelError('No policy in label');
    }
    final securityClassification = info.getElement('Classification');
    if (securityClassification != null) {
      _class =
          _policy!.classificationLookupByName(securityClassification.innerText);
    }
    // ADatP-4774 confidentiality metadata (see the field docs above for the
    // limitations of this support, e.g. no SuccessionHandling).
    final creation = info.getElement('CreationDateTime');
    if (creation != null) creationDateTime = creation.innerText;
    final review = info.getElement('ReviewDateTime');
    if (review != null) reviewDateTime = review.innerText;
    final originator = info.getElement('OriginatorID');
    if (originator != null) originatorID = originator.innerText;
    final privacy = info.getElement('PrivacyMark');
    if (privacy != null) privacyMark = privacy.innerText;
    for (final tag in info.findElements('Category')) {
      final typeAttr = tag.getAttribute('Type');
      if (typeAttr == null) throw const LabelError('tag without Type');
      TagType type;
      if (typeAttr == 'RESTRICTIVE') {
        type = TagType.restrictive;
      } else if (typeAttr == 'PERMISSIVE') {
        type = TagType.permissive;
      } else if (typeAttr == 'INFORMATIVE') {
        type = TagType.informative;
      } else {
        throw LabelError('unsupported tag type $typeAttr');
      }
      final tagNameAttr = tag.getAttribute('TagName');
      if (tagNameAttr == null) {
        throw const LabelError('Category without TagName');
      }
      final tagSet = _policy!.tagSetLookupByName(tagNameAttr);
      // The base schema technically permits IntegerValue/BitStringValue as
      // Category children (a substitution-group artifact), but the spec
      // text says only GenericValue is valid; diagnose them explicitly
      // instead of silently ignoring them.
      if (tag.getElement('IntegerValue') != null) {
        throw const LabelError('Category contains disallowed IntegerValue');
      }
      if (tag.getElement('BitStringValue') != null) {
        throw const LabelError('Category contains disallowed BitStringValue');
      }
      for (final valTag in tag.findElements('GenericValue')) {
        final cat = tagSet.categoryLookupByName(type, valTag.innerText);
        addCategory(cat);
      }
    }
  }

  void _parseAny(String label) {
    try {
      XmlDocument.parse(label);
    } on XmlException {
      _parseBer(label);
      return;
    }
    _parseXml(label);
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
      case 'informative':
        return TagType.informative;
      default:
        throw LabelError('unsupported tag type $v');
    }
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
        return 'informative';
    }
  }

  String _writeXmlDebug() {
    final builder = XmlBuilder();
    builder.element('label', attributes: {
      'xmlns': 'http://surevine.com/xmlns/spiffy',
    }, nest: () {
      builder.element('policy', attributes: {'id': policyId});
      builder.element('classification',
          attributes: {'lacv': classification.lacv.toString()});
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

  String _writeXmlNato() {
    final builder = XmlBuilder();
    builder.element('originatorConfidentialityLabel', attributes: {
      'xmlns': 'urn:nato:stanag:4774:confidentialitymetadatalabel:1:0',
    }, nest: () {
      builder.element('ConfidentialityInformation', nest: () {
        builder.element('PolicyIdentifier',
            attributes: {'URI': 'urn:oid:$policyId'}, nest: policy.name);
        builder.element('Classification', nest: classification.name);
        // ADatP-4774 confidentiality metadata. CreationDateTime and
        // PrivacyMark are mandatory per the spec, so if the caller never set
        // them we fabricate values here (a current timestamp, and an empty
        // PrivacyMark) rather than omit the elements. ReviewDateTime is
        // only optional if SuccessionHandling is present, which this
        // library does not support, so we always emit it too, defaulting to
        // the creation time when unset. OriginatorID is only strongly
        // recommended, so it is omitted unless the caller set it.
        final creationValue = creationDateTime.isEmpty
            ? _natoCurrentDateTime()
            : creationDateTime;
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
                p = 'INFORMATIVE';
                break;
            }
            builder.element('Category', attributes: {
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
    });
    return builder.buildDocument().toXmlString();
  }

  String _writeBer() {
    final writer = BerWriter();
    writer.writeTlv(BerTag.integer, berEncodeInteger(classification.lacv));
    writer.writeTlv(BerTag.oid, berEncodeOid(policyId));
    if (_cats.isNotEmpty) {
      if (policy.rbacId == OID.MISSI) {
        writer.writeTlv(BerTag.set, encodeMissiCategories(_cats));
      } else {
        writer.writeTlv(BerTag.set, encodeNatoCategories(_cats));
      }
    }
    final content = writer.toBytes();
    final outer = BerWriter();
    outer.writeTlv(BerTag.set, content);
    return latin1.decode(outer.toBytes());
  }

  /// Returns a new [Label], equivalent to this one under [policyId]'s
  /// policy, translating the classification and categories as described by
  /// the SPIF's equivalence rules.
  Label encrypt(String policyId) {
    final newLabel = classification.encrypt(this, policyId);
    for (final cat in _cats) {
      cat.encrypt(newLabel, policyId);
    }
    policy.encrypt(newLabel);
    return newLabel;
  }
}
