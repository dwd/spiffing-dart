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
}
