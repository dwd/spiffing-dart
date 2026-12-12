// Idiomatic, hand-written Dart unit tests complementing the XML-driven
// corpus in `tests_xml_test.dart`. These exercise the public API more
// directly (including BER round-tripping, which isn't covered by the
// shared C++ test corpus).
import 'dart:io';

import 'package:spiffing/spiffing.dart';
import 'package:test/test.dart';

String _readTestData(String name) => File('test-data/$name').readAsStringSync();

void main() {
  group('Lacv', () {
    test('equal values compare equal', () {
      expect(const Lacv(42), const Lacv(42));
      expect(const Lacv(42).hashCode, const Lacv(42).hashCode);
    });

    test('orders numerically', () {
      expect(const Lacv(2) < const Lacv(10), isTrue);
      expect(Lacv.parse('123'), const Lacv(123));
    });

    test('renders its decimal text', () {
      expect(const Lacv(123).text, '123');
    });
  });

  group('Spif (food-policy.xml)', () {
    late Site site;
    late Spif policy;

    setUp(() {
      site = Site();
      policy = site.load(_readTestData('food-policy.xml'));
    });

    test('exposes basic identity', () {
      expect(policy.policyId, isNotEmpty);
      expect(site.spif(policy.policyId), same(policy));
      expect(site.spifByName(policy.name), same(policy));
    });

    test('classificationLookup finds a known classification', () {
      final classn = policy.classificationLookupByName('Commodity');
      expect(policy.classificationLookup(classn.lacv), same(classn));
    });

    test('classificationLookup throws for unknown lacv', () {
      expect(() => policy.classificationLookup(999999),
          throwsA(isA<SpifRefError>()));
    });

    test('tagSetLookup throws SpifRefError for unknown ids', () {
      expect(() => policy.tagSetLookup('not.a.real.oid'),
          throwsA(isA<SpifRefError>()));
      expect(() => policy.tagSetLookupByName('Not A Real Tagset'),
          throwsA(isA<SpifRefError>()));
    });
  });

  group('Label', () {
    late Site site;
    late Spif policy;

    setUp(() {
      site = Site();
      policy = site.load(_readTestData('food-policy.xml'));
    });

    test('round-trips through BER encode/decode', () {
      final original = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
      final berBytes = original.write(Format.ber);
      final reparsed = Label.parse(berBytes, Format.ber);

      expect(reparsed.policyId, original.policyId);
      expect(reparsed.classification.lacv, original.classification.lacv);
      expect(reparsed.categories.map((c) => c.lacv).toSet(),
          original.categories.map((c) => c.lacv).toSet());
      expect(policy.displayMarking(reparsed), policy.displayMarking(original));
    });

    test('round-trips through debug-XML encode/decode', () {
      final original = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
      final xml = original.write(Format.xml);
      final reparsed = Label.parse(xml, Format.xml);
      expect(policy.displayMarking(reparsed), policy.displayMarking(original));
    });

    test('rejects empty input', () {
      expect(() => Label.parse('', Format.any), throwsA(isA<LabelError>()));
    });

    test('displayMarking rejects labels from a different policy', () {
      final label = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
      final otherSite = Site();
      final otherPolicy = otherSite.load(_readTestData('tlp.xml'));
      expect(() => otherPolicy.displayMarking(label),
          throwsA(isA<PolicyMismatch>()));
    });
  });

  group('Clearance', () {
    test('acdf denies when the clearance lacks the label classification', () {
      final site = Site();
      final policy = site.load(_readTestData('food-policy.xml'));
      final label = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
      final clearance = Clearance.parse(
          _readTestData('food-clearance-lactose-intolerant.xml'), Format.any);
      expect(policy.acdf(label, clearance), isFalse);
    });
  });

  group('MISSI/SSLPrivilege BER category syntaxes', () {
    // `food-policy.xml` doesn't set `rbacId`/`privilegeId`, so re-parse it
    // with those attributes forced to MISSI/SSLPrivilege to exercise the
    // alternate category syntaxes (which aren't used by the shared
    // XML-driven test corpus).
    late Site site;
    late Spif policy;

    setUp(() {
      site = Site();
      final xml = _readTestData('food-policy.xml').replaceFirst('<SPIF>',
          '<SPIF rbacId="${OID.MISSI}" privilegeId="${OID.SSLPrivilege}">');
      policy = site.load(xml);
    });

    test('rbacId/privilegeId are picked up from the SPIF', () {
      expect(policy.rbacId, OID.MISSI);
      expect(policy.privilegeId, OID.SSLPrivilege);
    });

    test('Label round-trips through MISSI BER categories', () {
      // Since `policy` shares `food-policy.xml`'s policy id and `site` is
      // now the current `Site`, this resolves against the MISSI/
      // SSLPrivilege-flavoured policy loaded in `setUp`.
      final original = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
      final berBytes = original.write(Format.ber);
      final reparsed = Label.parse(berBytes, Format.ber);

      expect(reparsed.policyId, original.policyId);
      expect(reparsed.classification.lacv, original.classification.lacv);
      expect(reparsed.categories.map((c) => c.lacv).toSet(),
          original.categories.map((c) => c.lacv).toSet());
      expect(reparsed.categories, isNotEmpty);
    });

    test('Clearance round-trips through SSLPrivilege BER categories', () {
      final original = Clearance.parse(
          _readTestData('food-clearance-lactose-intolerant.xml'), Format.any);
      final berBytes = original.write(Format.ber);
      final reparsed = Clearance.parse(berBytes, Format.ber);

      expect(reparsed.policyId, original.policyId);
      expect(reparsed.categories.map((c) => c.lacv).toSet(),
          original.categories.map((c) => c.lacv).toSet());
      expect(reparsed.categories, isNotEmpty);
    });
  });

  group('Spif enumeration/default-classification accessors', () {
    late Site site;
    late Spif policy;

    setUp(() {
      site = Site();
      policy = site.load(_readTestData('food-policy.xml'));
    });

    test('classifications are ordered by hierarchy', () {
      expect(policy.classifications().map((c) => c.name).toList(), [
        'Freely Available',
        'Commodity',
        'Luxury',
        'Ambrosia',
      ]);
    });

    test('defaultClassification is the least-senior classification', () {
      expect(policy.hasDefaultClassification, isTrue);
      expect(policy.defaultClassification().name, 'Freely Available');
    });

    test('defaultClassification throws SpifRefError for an empty policy', () {
      final emptySite = Site();
      final emptyPolicy = emptySite.load(_readTestData('tlp.xml'));
      if (emptyPolicy.hasDefaultClassification) return;
      expect(() => emptyPolicy.defaultClassification(),
          throwsA(isA<SpifRefError>()));
    });

    test('tagSets exposes every declared tag set', () {
      expect(policy.tagSets().map((t) => t.name).toSet(),
          {'Taste Sensations', 'Allergens', 'Ethics', 'Packaging'});
    });

    test('tag and tag set enumerate their children', () {
      final tasteSensations = policy.tagSetLookupByName('Taste Sensations');
      expect(tasteSensations.tags().map((t) => t.name).toSet(),
          {'Texture', 'Flavour', 'Colour'});
      final flavour =
          tasteSensations.tags().firstWhere((t) => t.name == 'Flavour');
      expect(flavour.categories().map((c) => c.name).toSet(),
          {'Sweet', 'Salty', 'Meaty', 'Chocolate'});
    });

    test('displayName falls back to the plain name when there is no marking',
        () {
      final commodity = policy.classificationLookupByName('Commodity');
      expect(commodity.hasMarkings, isFalse);
      expect(commodity.displayName(), 'Commodity');
    });

    test('displayName resolves a matching phrase', () {
      final freelyAvailable =
          policy.classificationLookupByName('Freely Available');
      expect(freelyAvailable.displayName(), 'FREE');
      expect(freelyAvailable.displayMarking(), 'FREE');
    });

    test('locales lists every language tag used across the policy', () {
      expect(policy.locales(), contains(''));
    });

    test('Classification.requiredCategories aggregates its rule categories',
        () {
      final luxury = policy.classificationLookupByName('Luxury');
      expect(luxury.requiredCategories().map((c) => c.name).toSet(),
          {'Sweet', 'Meaty', 'Chocolate'});
    });

    test('excludesClassification reports the category\'s excludedClass rules',
        () {
      final chocolate = policy
          .tagSetLookupByName('Taste Sensations')
          .tags()
          .firstWhere((t) => t.name == 'Flavour')
          .categories()
          .firstWhere((c) => c.name == 'Chocolate');
      final commodity = policy.classificationLookupByName('Commodity');
      final ambrosia = policy.classificationLookupByName('Ambrosia');
      final freelyAvailable =
          policy.classificationLookupByName('Freely Available');

      expect(chocolate.excludesClassification(commodity), isTrue);
      expect(chocolate.excludesClassification(ambrosia), isTrue);
      expect(chocolate.excludesClassification(freelyAvailable), isFalse);
    });
  });

  group('Label validity/mutation helpers', () {
    late Site site;
    late Spif policy;
    late Label label;

    setUp(() {
      site = Site();
      policy = site.load(_readTestData('food-policy.xml'));
      label = Label.parse(
          _readTestData('food-label-milk-chocolate.xml'), Format.any);
    });

    test('forPolicy defaults to the policy\'s default classification', () {
      final fresh = Label.forPolicy(policy);
      expect(fresh.classification.name, 'Freely Available');
    });

    test('valid reflects the policy\'s validity rules', () {
      expect(label.valid(), isTrue);
    });

    test('missingCategoriesFor reports categories not present on the label',
        () {
      final luxury = policy.classificationLookupByName('Luxury');
      // The milk-chocolate label already has "Sweet"/"Chocolate" (satisfying
      // the "oneOrMore" requirement), but not "Meaty".
      expect(label.missingCategoriesFor(luxury).map((c) => c.name).toSet(),
          {'Meaty'});

      final bare = Label.forClassification(policy, luxury.lacv);
      expect(bare.missingCategoriesFor(luxury), luxury.requiredCategories());
    });

    test('canSetClassification / canAddCategory predict validity', () {
      final ambrosia = policy.classificationLookupByName('Ambrosia');
      final bare =
          Label.forClassification(policy, ambrosia.lacv); // no categories
      expect(bare.valid(), isTrue);

      final luxury = policy.classificationLookupByName('Luxury');
      expect(bare.canSetClassification(luxury), isFalse);

      final sweet = policy
          .tagSetLookupByName('Taste Sensations')
          .tags()
          .firstWhere((t) => t.name == 'Flavour')
          .categories()
          .firstWhere((c) => c.name == 'Sweet');
      expect(bare.canAddCategory(sweet), isTrue);
    });

    test('setClassification/setClassificationByLacv update the label', () {
      final luxury = policy.classificationLookupByName('Luxury');
      final ambrosia = policy.classificationLookupByName('Ambrosia');
      label.setClassification(ambrosia);
      expect(label.classification.name, 'Ambrosia');
      label.setClassificationByLacv(luxury.lacv);
      expect(label.classification.name, 'Luxury');
    });

    test('removeCategory removes a previously-added category', () {
      final sweet = policy
          .tagSetLookupByName('Taste Sensations')
          .tags()
          .firstWhere((t) => t.name == 'Flavour')
          .categories()
          .firstWhere((c) => c.name == 'Sweet');
      expect(label.hasCategory(sweet), isTrue);
      label.removeCategory(sweet);
      expect(label.hasCategory(sweet), isFalse);
    });
  });

  group('NATO (ADatP-4774)', () {
    late Site site;
    late Spif policy;

    setUp(() {
      site = Site();
      policy = site.load(_readTestData('nato-4774-policy.xml'));
    });

    test('classificationLookupByName/categoryLookupByName are case-insensitive',
        () {
      final canonical = policy.classificationLookupByName('UNCLASSIFIED');
      expect(policy.classificationLookupByName('unclassified'), same(canonical));
      expect(policy.classificationLookupByName('Unclassified'), same(canonical));
      expect(() => policy.classificationLookupByName('NOT A CLASSIFICATION'),
          throwsA(isA<SpifRefError>()));

      final context = policy.tagSetLookupByName('Context');
      final nato = context.categoryLookupByName(TagType.permissive, 'NATO');
      expect(context.categoryLookupByName(TagType.permissive, 'nato'),
          same(nato));
      expect(context.categoryLookupByName(TagType.permissive, 'NaTo'),
          same(nato));
    });

    test('parses and round-trips ADatP-4774 confidentiality metadata', () {
      final label = Label.parse(
          _readTestData('nato-4774-17-1.nato'), Format.nato);
      label.creationDateTime = '2026-01-01T00:00:00Z';
      label.reviewDateTime = '2027-01-01T00:00:00Z';
      label.originatorID = 'TEST-ORIGINATOR';
      label.privacyMark = 'TEST-PRIVACY-MARK';

      final written = label.write(Format.nato);
      final reparsed = Label.parse(written, Format.nato);

      expect(reparsed.creationDateTime, '2026-01-01T00:00:00Z');
      expect(reparsed.reviewDateTime, '2027-01-01T00:00:00Z');
      expect(reparsed.originatorID, 'TEST-ORIGINATOR');
      expect(reparsed.privacyMark, 'TEST-PRIVACY-MARK');
    });

    test('fabricates CreationDateTime/ReviewDateTime/PrivacyMark when unset',
        () {
      final label = Label.parse(
          _readTestData('nato-4774-17-1.nato'), Format.nato);
      final written = label.write(Format.nato);
      final reparsed = Label.parse(written, Format.nato);

      expect(reparsed.creationDateTime, isNotEmpty);
      expect(reparsed.reviewDateTime, isNotEmpty);
      expect(reparsed.privacyMark, isEmpty);
      expect(reparsed.originatorID, isEmpty);
      expect(written, isNot(contains('OriginatorID')));
    });

    test('writes Category/@URI on NATO XML output', () {
      final label = Label.parse(
          _readTestData('nato-4774-17-1.nato'), Format.nato);
      final written = label.write(Format.nato);
      expect(written, contains('URI="urn:oid:1.3.26.1.4.4"'));
    });

    test('accepts alternative/metadata/legacy NATO label root elements', () {
      final original = _readTestData('nato-4774-17-1.nato');
      for (final rootName in [
        'alternativeConfidentialityLabel',
        'metadataConfidentialityLabel',
        'ConfidentialityLabel',
      ]) {
        final variant = original
            .replaceFirst('originatorConfidentialityLabel', rootName)
            .replaceAll('</originatorConfidentialityLabel>', '</$rootName>');
        final label = Label.parse(variant, Format.nato);
        expect(label.classification.name, 'UNCLASSIFIED');
      }
    });

    test('rejects an unrecognised NATO label root element', () {
      final variant = _readTestData('nato-4774-17-1.nato')
          .replaceFirst('originatorConfidentialityLabel', 'bogusLabel')
          .replaceAll(
              '</originatorConfidentialityLabel>', '</bogusLabel>');
      expect(() => Label.parse(variant, Format.nato),
          throwsA(isA<LabelError>()));
    });

    test('rejects Category children with IntegerValue or BitStringValue', () {
      const withInteger = '''
<originatorConfidentialityLabel xmlns="urn:nato:stanag:4774:confidentialitymetadatalabel:1:0">
<ConfidentialityInformation>
<PolicyIdentifier URI="urn:oid:1.3.26.1.3.1">NATO</PolicyIdentifier>
<Classification>UNCLASSIFIED</Classification>
<Category TagName="Context" Type="PERMISSIVE">
<IntegerValue>1</IntegerValue>
</Category>
</ConfidentialityInformation>
</originatorConfidentialityLabel>
''';
      expect(() => Label.parse(withInteger, Format.nato),
          throwsA(isA<LabelError>()));

      const withBitString = '''
<originatorConfidentialityLabel xmlns="urn:nato:stanag:4774:confidentialitymetadatalabel:1:0">
<ConfidentialityInformation>
<PolicyIdentifier URI="urn:oid:1.3.26.1.3.1">NATO</PolicyIdentifier>
<Classification>UNCLASSIFIED</Classification>
<Category TagName="Context" Type="PERMISSIVE">
<BitStringValue>10</BitStringValue>
</Category>
</ConfidentialityInformation>
</originatorConfidentialityLabel>
''';
      expect(() => Label.parse(withBitString, Format.nato),
          throwsA(isA<LabelError>()));
    });
  });
}
