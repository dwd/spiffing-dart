import 'package:xml/xml.dart';

import 'category.dart';
import 'categorydata.dart';
import 'categorygroup.dart';
import 'classification.dart';
import 'clearance.dart';
import 'constants.dart';
import 'equivcat.dart';
import 'equivclass.dart';
import 'exceptions.dart';
import 'label.dart';
import 'lacv.dart';
import 'marking.dart';
import 'markings.dart';
import 'tag.dart';
import 'tagset.dart';

/// A parsed Security Policy Information File (SPIF): the set of
/// classifications, category tag sets, and equivalence rules that define a
/// security policy.
///
/// Ported from `spiffing/include/spiffing/spif.h` / `src/spif.cc`
/// (plus the marking-related helpers from `src/catutils.cc`).
class Spif {
  String name = '';
  String policyId = '';

  /// Category syntax used in ASN.1 clearances (defaults to [OID.NATO]).
  String privilegeId = OID.NATO;

  /// Category syntax used in ASN.1 labels (defaults to [OID.NATO]).
  String rbacId = OID.NATO;

  final Map<int, Classification> _classifications = {};
  final Map<String, Classification> _classNames = {};
  final Map<String, TagSet> _tagSets = {};
  final Map<String, TagSet> _tagSetsByName = {};
  final Map<String, String> _equivPolicies = {};
  final Map<String, List<CategoryGroup>> _equivReqs = {};
  Markings? _markings;

  Spif._();

  /// Parses [xmlSource] as a `SPIF` XML document.
  factory Spif.fromXml(String xmlSource) {
    final spif = Spif._();
    spif._parse(xmlSource);
    return spif;
  }

  void _parse(String s) {
    if (s.isEmpty) {
      throw const SpifError('SPIF is empty');
    }
    final XmlDocument doc;
    try {
      doc = XmlDocument.parse(s);
    } on XmlException catch (e) {
      throw SpifError('SPIF XML parse failure: $e');
    }
    final node = doc.rootElement;
    if (node.name.local != 'SPIF') {
      throw const SpifError('Not a spif');
    }
    final rbacId = node.getAttribute('rbacId');
    rbacId != null && rbacId.isNotEmpty ? this.rbacId = rbacId : null;
    final privilegeId = node.getAttribute('privilegeId');
    privilegeId != null && privilegeId.isNotEmpty
        ? this.privilegeId = privilegeId
        : null;
    final securityPolicyId =
        node.getElement('securityPolicyId', namespaceUri: '*');
    if (securityPolicyId != null) {
      final n = securityPolicyId.getAttribute('name');
      if (n != null) name = n;
      final id = securityPolicyId.getAttribute('id');
      if (id != null) policyId = id;
    }
    final equivPolicies = node.getElement('equivalentPolicies', namespaceUri: '*');
    if (equivPolicies != null) {
      for (final equivPolicy
          in equivPolicies.findElements('equivalentPolicy', namespaceUri: '*')) {
        final nameAttr = equivPolicy.getAttribute('name');
        if (nameAttr == null || nameAttr.isEmpty) {
          throw const SpifSyntaxError('Equivalent policy requires name');
        }
        final idAttr = equivPolicy.getAttribute('id');
        if (idAttr == null || idAttr.isEmpty) {
          throw const SpifSyntaxError('Equivalent policy requires id');
        }
        _equivPolicies[nameAttr] = idAttr;
        for (final reqCat
            in equivPolicy.findElements('requiredCategory', namespaceUri: '*')) {
          _equivReqs
              .putIfAbsent(idAttr, () => [])
              .add(_parseCategoryGroup(reqCat));
        }
      }
    }
    final securityClassifications =
        node.getElement('securityClassifications', namespaceUri: '*');
    if (securityClassifications != null) {
      for (final classn in securityClassifications
          .findElements('securityClassification', namespaceUri: '*')) {
        final c = _parseClassification(classn, _equivPolicies);
        if (_classifications.containsKey(c.lacv)) {
          throw SpifInvariantError('Duplicate classification ${c.name}');
        }
        _classifications[c.lacv] = c;
        if (_classNames.containsKey(c.name.toLowerCase())) {
          throw SpifInvariantError('Duplicate classification name ${c.name}');
        }
        _classNames[c.name.toLowerCase()] = c;
      }
    }
    final securityCategoryTagSets =
        node.getElement('securityCategoryTagSets', namespaceUri: '*');
    if (securityCategoryTagSets != null) {
      var ordinal = 0;
      for (final tagSet in securityCategoryTagSets
          .findElements('securityCategoryTagSet', namespaceUri: '*')) {
        final ts = _parseTagSet(tagSet, ordinal, _classNames, _equivPolicies);
        ordinal = _ordinalAfter;
        if (_tagSets.containsKey(ts.id)) {
          throw SpifInvariantError('Duplicate TagSet id ${ts.id}');
        }
        _tagSets[ts.id] = ts;
        if (_tagSetsByName.containsKey(ts.name)) {
          throw SpifInvariantError('Duplicate TagSet name ${ts.id}');
        }
        _tagSetsByName[ts.name] = ts;
      }
    }
    _markings = _parseMarkings(node);
    // Once we've parsed all the tagSets, "compile" the category restrictions.
    for (final ts in _tagSets.values) {
      ts.compile(this);
    }
    for (final cls in _classifications.values) {
      cls.compile(this);
    }
  }

  // Used to thread the mutable `ordinal` counter through `_parseTagSet`
  // (which needs to hand it back out again, unlike the C++ `size_t &`).
  int _ordinalAfter = 0;

  TagSet _parseTagSet(
    XmlElement tagSet,
    int ordinal,
    Map<String, Classification> classNames,
    Map<String, String> policies,
  ) {
    final idAttr = tagSet.getAttribute('id');
    final nameAttr = tagSet.getAttribute('name');
    final ts = TagSet(idAttr ?? '', nameAttr ?? '');
    ts.markings = _parseMarkings(tagSet);
    for (final tag
        in tagSet.findElements('securityCategoryTag', namespaceUri: '*')) {
      final tagNameAttr = tag.getAttribute('name');
      if (tagNameAttr == null) {
        throw const SpifSyntaxError('securityCategoryTag has no name');
      }
      final tagType = _parseTagType(tag);
      var t7enc = InformativeEncoding.notApplicable;
      if (tagType == TagType.informative) {
        final t7typeAttr = tag.getAttribute('tag7Encoding');
        if (t7typeAttr == null) {
          throw const SpifSyntaxError('element has no tag7Encoding');
        }
        t7enc = t7typeAttr == 'bitSetAttributes'
            ? InformativeEncoding.bitSet
            : InformativeEncoding.enumerated;
      }
      final t = Tag(ts, tagType, t7enc, tagNameAttr);
      ts.addTag(t);
      t.markings = _parseMarkings(tag);
      for (final cat in tag.findElements('tagCategory', namespaceUri: '*')) {
        final lacvAttr = cat.getAttribute('lacv');
        if (lacvAttr == null) {
          throw const SpifSyntaxError('tagCategory has no lacv');
        }
        final lacv = Lacv.parse(lacvAttr);
        final catNameAttr = cat.getAttribute('name');
        final c = Category(t, catNameAttr ?? '', lacv, ordinal++);
        _parseExcludedClass(cat, c, classNames);
        t.addCategory(c);
        for (final reqNode
            in cat.findElements('requiredCategory', namespaceUri: '*')) {
          c.required(_parseCategoryGroup(reqNode));
        }
        for (final excNode
            in cat.findElements('excludedCategory', namespaceUri: '*')) {
          c.excludedCategoryData(_parseOptionalCategoryData(excNode));
        }
        for (final equiv
            in cat.findElements('equivalentSecCategoryTag', namespaceUri: '*')) {
          c.encryptEquiv(_parseEquivCat(equiv, policies));
        }
        c.markings = _parseMarkings(cat);
      }
    }
    _ordinalAfter = ordinal;
    return ts;
  }

  void _parseExcludedClass(
    XmlElement node,
    Category c,
    Map<String, Classification> classNames,
  ) {
    for (final excClass in node.findElements('excludedClass', namespaceUri: '*')) {
      final className = excClass.innerText;
      if (className.isEmpty) {
        throw const SpifSyntaxError('Empty excludedClass element');
      }
      final cls = classNames[className.toLowerCase()];
      if (cls == null) {
        throw const SpifRefError('Unknown classification in exclusion');
      }
      c.excludedClassification(cls);
    }
  }

  Classification _parseClassification(
    XmlElement classification,
    Map<String, String> equivPolicies,
  ) {
    final lacvAttr = classification.getAttribute('lacv');
    final lacv = int.parse(lacvAttr!);
    final name = classification.getAttribute('name') ?? '';
    final hierarchyAttr = classification.getAttribute('hierarchy');
    final hierarchy = int.parse(hierarchyAttr!);
    final cls = Classification(lacv, name, hierarchy);
    for (final reqCat
        in classification.findElements('requiredCategory', namespaceUri: '*')) {
      cls.addRequiredCategory(_parseCategoryGroup(reqCat));
    }
    for (final equivClass in classification
        .findElements('equivalentClassification', namespaceUri: '*')) {
      final equivNameAttr = equivClass.getAttribute('policyRef');
      if (equivNameAttr == null || equivNameAttr.isEmpty) {
        throw const SpifSyntaxError(
            'Equivalent Classification requires policyRef');
      }
      final policyId = equivPolicies[equivNameAttr];
      if (policyId == null) {
        throw const SpifRefError('PolicyRef not found');
      }
      final llacvAttr = equivClass.getAttribute('lacv');
      final llacv = int.parse(llacvAttr!);
      final whenAttr = equivClass.getAttribute('applied');
      if (whenAttr == null || whenAttr.isEmpty) {
        throw const SpifSyntaxError('Missing applied in equivClass');
      }
      final equiv = EquivClassification(policyId, llacv);
      for (final reqCat
          in equivClass.findElements('requiredCategory', namespaceUri: '*')) {
        equiv.addRequiredCategory(_parseCategoryGroup(reqCat));
      }
      if (whenAttr == 'encrypt' || whenAttr == 'both') {
        cls.equivEncrypt(equiv);
      }
      if (whenAttr == 'decrypt' || whenAttr == 'both') {
        cls.equivDecrypt(equiv);
      }
    }
    cls.markings = _parseMarkings(classification);
    final colorAttr = classification.getAttribute('color');
    if (colorAttr != null && colorAttr.isNotEmpty) {
      cls.fgcolour = colorAttr;
    }
    return cls;
  }

  EquivCat _parseEquivCat(XmlElement equiv, Map<String, String> policies) {
    final policyRefAttr = equiv.getAttribute('policyRef');
    if (policyRefAttr == null || policyRefAttr.isEmpty) {
      throw const SpifSyntaxError('Missing PolicyRef');
    }
    final policyId = policies[policyRefAttr];
    if (policyId == null) {
      throw const SpifRefError('PolicyRef not found');
    }
    final discard = equiv.getAttribute('action') != null;
    if (discard) {
      return EquivCat.discard(policyId);
    }
    final tagSetIdAttr = equiv.getAttribute('tagSetId');
    if (tagSetIdAttr == null || tagSetIdAttr.isEmpty) {
      throw const SpifSyntaxError('Missing tagSetId');
    }
    final tagType = _parseTagType(equiv);
    final lacvAttr = equiv.getAttribute('lacv');
    final lacv = Lacv.parse(lacvAttr!);
    return EquivCat(policyId, tagSetIdAttr, tagType, lacv);
  }

  TagType _parseTagType(XmlElement node) {
    final tagTypeAttr = node.getAttribute('tagType');
    if (tagTypeAttr == null) {
      throw const SpifSyntaxError('element has no tagType');
    }
    if (tagTypeAttr == 'permissive') return TagType.permissive;
    if (tagTypeAttr == 'restrictive') return TagType.restrictive;
    if (tagTypeAttr == 'enumerated') {
      final enumTypeAttr = node.getAttribute('enumType');
      if (enumTypeAttr == null) {
        throw const SpifSyntaxError('element has no enumType');
      }
      return enumTypeAttr == 'permissive'
          ? TagType.enumeratedPermissive
          : TagType.enumeratedRestrictive;
    }
    return TagType.informative;
  }

  /// For `excludedCategory`, also used within `categoryGroup`.
  CategoryData _parseOptionalCategoryData(XmlElement node) {
    final tagSetRefAttr = node.getAttribute('tagSetRef');
    if (tagSetRefAttr == null) {
      throw const SpifSyntaxError('Missing tagSetRef in OptionalCategoryData');
    }
    final tagType = _parseTagType(node);
    final lacvAttr = node.getAttribute('lacv');
    if (lacvAttr != null) {
      return CategoryData.single(tagSetRefAttr, tagType, Lacv.parse(lacvAttr));
    }
    return CategoryData.all(tagSetRefAttr, tagType);
  }

  /// For `requiredCategory`.
  CategoryGroup _parseCategoryGroup(XmlElement node) {
    final opAttr = node.getAttribute('operation');
    if (opAttr == null || opAttr.isEmpty) {
      throw const SpifSyntaxError(
          'Missing operation attribute from CategoryGroup');
    }
    OperationType opType;
    switch (opAttr) {
      case 'onlyOne':
        opType = OperationType.onlyOne;
        break;
      case 'oneOrMore':
        opType = OperationType.oneOrMore;
        break;
      case 'all':
        opType = OperationType.all;
        break;
      default:
        opType = OperationType.onlyOne;
    }
    final group = CategoryGroup(opType);
    for (final cd in node.findElements('categoryGroup', namespaceUri: '*')) {
      group.addCategoryData(_parseOptionalCategoryData(cd));
    }
    return group;
  }

  Markings? _parseMarkings(XmlElement holder) {
    final langTags = <String>{};
    Markings? markings;
    for (;;) {
      Marking? ptr;
      var found = false;
      var langTag = '';
      for (final qual
          in holder.findElements('markingQualifier', namespaceUri: '*')) {
        for (final q in qual.findElements('qualifier', namespaceUri: '*')) {
          final ltAttr = q.getAttribute('lang',
                  namespaceUri: 'http://www.w3.org/XML/1998/namespace') ??
              q.getAttribute('xml:lang');
          if (ltAttr != null) {
            final tag = ltAttr;
            if (found) {
              if (langTag != tag) continue;
            } else {
              if (!langTags.contains(tag)) {
                langTags.add(tag);
                found = true;
                langTag = tag;
              } else {
                continue;
              }
            }
          } else {
            if (found) {
              if (langTag.isNotEmpty) continue;
            } else {
              if (!langTags.contains('')) {
                langTags.add('');
                found = true;
              } else {
                continue;
              }
            }
          }
          final qcodeAttr = q.getAttribute('qualifierCode');
          final txtAttr = q.getAttribute('markingQualifier');
          if (txtAttr == null) continue;
          if (qcodeAttr != null) {
            ptr ??= Marking(langTag);
            if (qcodeAttr == 'prefix') {
              ptr.prefix = txtAttr;
            } else if (qcodeAttr == 'suffix') {
              ptr.suffix = txtAttr;
            } else if (qcodeAttr == 'separator') {
              ptr.sep = txtAttr;
            }
          }
        }
        // Second pass; backfill defaults.
        if (found && ptr != null) {
          for (final q in qual.findElements('qualifier', namespaceUri: '*')) {
            final ltAttr = q.getAttribute('lang',
                    namespaceUri: 'http://www.w3.org/XML/1998/namespace') ??
                q.getAttribute('xml:lang');
            if (ltAttr != null) continue;
            final qcodeAttr = q.getAttribute('qualifierCode');
            final txtAttr = q.getAttribute('markingQualifier');
            if (txtAttr == null) continue;
            if (qcodeAttr != null) {
              if (qcodeAttr == 'prefix') {
                if (ptr.prefix.isEmpty) ptr.prefix = txtAttr;
              } else if (qcodeAttr == 'suffix') {
                if (ptr.suffix.isEmpty) ptr.suffix = txtAttr;
              } else if (qcodeAttr == 'separator') {
                if (ptr.sep.isEmpty) ptr.sep = txtAttr;
              }
            }
          }
        }
      }
      for (final data in holder.findElements('markingData', namespaceUri: '*')) {
        final ltAttr = data.getAttribute('lang',
                namespaceUri: 'http://www.w3.org/XML/1998/namespace') ??
            data.getAttribute('xml:lang');
        if (ltAttr != null) {
          final tag = ltAttr;
          if (found) {
            if (langTag != tag) continue;
          } else {
            if (!langTags.contains(tag)) {
              found = true;
              langTag = tag;
              langTags.add(tag);
            } else {
              continue;
            }
          }
        } else {
          if (found) {
            if (langTag.isNotEmpty) continue;
          } else {
            if (!langTags.contains('')) {
              found = true;
              langTags.add('');
            } else {
              continue;
            }
          }
        }
        final phraseAttr = data.getAttribute('phrase');
        ptr ??= Marking(langTag);
        var loc = 0;
        var locSet = false;
        for (final code in data.findElements('code', namespaceUri: '*')) {
          switch (code.innerText) {
            case 'noMarkingDisplay':
              loc |= MarkingCode.noMarkingDisplay;
              locSet = true;
              break;
            case 'noNameDisplay':
              loc |= MarkingCode.noNameDisplay;
              break;
            case 'suppressClassName':
              loc |= MarkingCode.suppressClassName;
              break;
            case 'pageBottom':
              loc |= MarkingCode.pageBottom;
              locSet = true;
              break;
            case 'pageTop':
              loc |= MarkingCode.pageTop;
              locSet = true;
              break;
            case 'pageTopBottom':
              loc |= MarkingCode.pageTop | MarkingCode.pageBottom;
              locSet = true;
              break;
            case 'replacePolicy':
              loc |= MarkingCode.replacePolicy;
              break;
            case 'documentStart':
              loc |= MarkingCode.documentStart;
              locSet = true;
              break;
            case 'documentEnd':
              loc |= MarkingCode.documentEnd;
              locSet = true;
              break;
            default:
              throw const SpifSyntaxError('Unknown marking code');
          }
        }
        if (!locSet) {
          loc |= MarkingCode.pageBottom;
        }
        ptr.addPhrase(loc, phraseAttr);
      }
      if (found) {
        markings ??= Markings();
        markings.addMarking(ptr!);
      } else {
        return markings;
      }
    }
  }

  // ---------------------------------------------------------------------
  // Public API
  // ---------------------------------------------------------------------

  /// All language tags for which any marking (policy, classification, tag
  /// set, tag, or category) has been registered.
  Set<String> locales() {
    final result = <String>{};
    if (_markings != null) result.addAll(_markings!.locales);
    for (final cls in _classifications.values) {
      if (cls.hasMarkings) result.addAll(cls.markings!.locales);
    }
    for (final ts in _tagSets.values) {
      if (ts.hasMarkings) result.addAll(ts.markings!.locales);
      for (final tag in ts.tags()) {
        if (tag.hasMarkings) result.addAll(tag.markings!.locales);
        for (final cat in tag.categories()) {
          if (cat.hasMarkings) result.addAll(cat.markings!.locales);
        }
      }
    }
    return result;
  }

  /// All classifications defined by this policy, ordered by
  /// [Classification.hierarchy].
  List<Classification> classifications() {
    final list = _classifications.values.toList()
      ..sort(compareClassificationHierarchy);
    return list;
  }

  /// Whether this policy has at least one classification (and hence a
  /// [defaultClassification]).
  bool get hasDefaultClassification => _classifications.isNotEmpty;

  /// The least-senior classification defined by this policy, used as the
  /// default for newly-created labels.
  Classification defaultClassification() {
    if (_classifications.isEmpty) {
      throw const SpifRefError('SPIF has no classifications');
    }
    return _classifications.values
        .reduce((a, b) => compareClassificationHierarchy(a, b) <= 0 ? a : b);
  }

  /// All tag sets defined by this policy.
  List<TagSet> tagSets() => _tagSets.values.toList();

  TagSet tagSetLookup(String tagSetId) {
    final ts = _tagSets[tagSetId];
    if (ts == null) throw SpifRefError('Unknown tagset id: $tagSetId');
    return ts;
  }

  TagSet tagSetLookupByName(String tagSet) {
    final ts = _tagSetsByName[tagSet];
    if (ts == null) throw SpifRefError('Unknown tagset name: $tagSet');
    return ts;
  }

  Classification classificationLookup(int cls) {
    final c = _classifications[cls];
    if (c == null) throw const SpifRefError('Unknown classification');
    return c;
  }

  Classification classificationLookupByName(String cls) {
    final c = _classNames[cls.toLowerCase()];
    if (c == null) throw const SpifRefError('Unknown classification');
    return c;
  }

  bool valid(Label label) {
    if (!label.classification.valid(label)) return false;
    for (final cat in label.categories) {
      if (!cat.valid(label)) return false;
    }
    return true;
  }

  void assertValid(Label label) {
    if (!valid(label)) {
      throw const SpifError('Label is not valid');
    }
  }

  bool acdf(Label label, Clearance clearance) {
    if (clearance.policyId != policyId) {
      throw const PolicyMismatch('Clearance is incorrect policy');
    }
    if (label.policyId != policyId) {
      throw const PolicyMismatch('Label is incorrect policy');
    }
    if (!clearance.hasClassification(label.classification.lacv)) return false;
    // Now consider each category in the label.
    var permissiveTagName = '';
    var cats = <Category>{};
    for (final cat in label.categories) {
      final tag = cat.tag;
      if (permissiveTagName.isNotEmpty && permissiveTagName != tag.name) {
        if (!clearance.hasCategorySet(cats)) return false;
        permissiveTagName = '';
        cats = {};
      }
      if (tag.tagType == TagType.restrictive ||
          tag.tagType == TagType.enumeratedRestrictive) {
        if (!clearance.hasCategory(cat)) return false;
      } else if (tag.tagType == TagType.permissive ||
          tag.tagType == TagType.enumeratedPermissive) {
        cats.add(cat);
        permissiveTagName = tag.name;
      }
    }
    if (permissiveTagName.isNotEmpty) {
      if (!clearance.hasCategorySet(cats)) return false;
    }
    return true;
  }

  void _categoryMarkings(
    int loc,
    String langTag,
    StringBuffer marking,
    Iterable<Category> cats,
    String sep,
  ) {
    var tagName = '';
    var tagSep = '';
    var tagSuffix = '';
    for (final i in cats) {
      String phrase;
      Marking? markingData;
      if (i.hasMarkings) {
        markingData = i.markings!.marking(langTag);
      }
      if (markingData == null && i.tag.hasMarkings) {
        markingData = i.tag.markings!.marking(langTag);
      }
      if (markingData != null) {
        phrase = markingData.phrase(loc, i.name);
      } else {
        phrase = i.name;
      }
      if (phrase.isEmpty) continue;
      final currentTagName = i.tag.name;
      if (tagName != currentTagName) {
        // Entering new tag.
        tagName = currentTagName;
        marking.write(tagSuffix);
        if (marking.length > 0) marking.write(sep);
        markingData =
            i.tag.hasMarkings ? i.tag.markings!.marking(langTag) : null;
        if (markingData != null) {
          tagSuffix = markingData.suffix;
          tagSep = markingData.sep;
          if (tagSep.isEmpty) tagSep = '/'; // Default;
          marking.write(markingData.prefix);
        } else {
          tagSuffix = '';
          tagSep = '/';
        }
      } else {
        marking.write(tagSep);
      }
      marking.write(phrase);
    }
    marking.write(tagSuffix);
  }

  String displayMarking(Label label,
      {String langTag = '', int location = MarkingCode.pageBottom}) {
    final marking = StringBuffer();
    if (label.policyId != policyId) {
      throw const PolicyMismatch('Label is incorrect policy');
    }
    var suppressClassName = false;
    for (final i in label.categories) {
      if (i.hasMarkings) {
        final m = i.markings!.marking(langTag);
        if (m != null && m.suppressClassName(location)) {
          suppressClassName = true;
          break;
        }
      }
    }
    var sep = '';
    final markingData = _markings?.marking(langTag);
    if (markingData != null) sep = markingData.sep;
    if (sep.isEmpty) sep = ' '; // Default.
    // Print policy name.
    Marking? clsMarking;
    if (label.classification.hasMarkings) {
      clsMarking = label.classification.markings!.marking(langTag);
    }
    if (markingData != null && markingData.replacePolicy(location)) {
      marking.write(markingData.policyPhrase(location, name));
    } else if (clsMarking != null && clsMarking.replacePolicy(location)) {
      marking
          .write(clsMarking.policyPhrase(location, label.classification.name));
    } else {
      var replacedPolicy = false;
      for (final i in label.categories) {
        if (i.hasMarkings) {
          final m = i.markings!.marking(langTag);
          if (m != null && m.replacePolicy(location)) {
            marking.write(m.policyPhrase(location, i.name));
            replacedPolicy = true;
            break;
          }
        }
      }
      if (!replacedPolicy) {
        marking.write(name);
      }
    }
    if (!suppressClassName) {
      if (marking.length > 0) marking.write(sep);
      if (clsMarking != null) {
        marking.write(clsMarking.phrase(location, label.classification.name));
      } else if (markingData != null) {
        marking.write(markingData.phrase(location, label.classification.name));
      } else {
        marking.write(label.classification.name);
      }
    }
    _categoryMarkings(location, langTag, marking, label.categories, sep);
    var result = marking.toString();
    if (markingData != null) {
      result = markingData.prefix + result + markingData.suffix;
    }
    return result;
  }

  String displayMarkingForClearance(Clearance clearance,
      {String langTag = ''}) {
    final marking = StringBuffer();
    var any = false;
    if (clearance.policyId != policyId) {
      throw const PolicyMismatch('Clearance is incorrect policy');
    }
    var sep = '';
    final markingData = _markings?.marking(langTag);
    if (markingData != null) marking.write(markingData.prefix);
    if (markingData != null) sep = markingData.sep;
    if (sep.isEmpty) sep = ' '; // Default.
    marking.write('{');
    final classes = <Classification>[];
    for (final cls in clearance.classifications) {
      final c = _classifications[cls];
      if (c == null) {
        throw const ClearanceError('No classification (from clearance)');
      }
      classes.add(c);
    }
    classes.sort(compareClassificationHierarchy);
    for (final cls in classes) {
      if (!any) {
        any = true;
      } else {
        marking.write('|');
      }
      marking.write(cls.name);
    }
    if (!any) {
      final c = _classifications[0];
      if (c == null) {
        marking.write('unclassified (auto)');
      } else {
        marking.write(c.name);
      }
    }
    marking.write('}');
    _categoryMarkings(
        MarkingCode.pageBottom, langTag, marking, clearance.categories, sep);
    var result = marking.toString();
    if (markingData != null) result += markingData.suffix;
    return result;
  }

  void encrypt(Label label) {
    final reqs = _equivReqs[label.policyId];
    if (reqs == null) return;
    for (final req in reqs) {
      req.fixup(label);
    }
  }
}
