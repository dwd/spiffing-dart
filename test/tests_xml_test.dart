// Runs the shared, XML-driven test corpus (`test-data/tests.xml`) that also
// drives the original C++ "spiffing" test suite (see `test.cc` there).
//
// Each `<sequence>` gets a fresh `Site`; each `<policy>` and `<test>`
// element within it becomes its own `test()` case, so failures are
// reported individually (and with normal `package:test` tooling) rather
// than as a single pass/fail count as in the original `test.cc`.
import 'dart:convert';
import 'dart:io';

import 'package:spiffing/spiffing.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

const _testDataDir = 'test-data';

String _readTextFile(String name) {
  final path = '$_testDataDir/$name';
  if (name.endsWith('.ber')) {
    // Binary content: decode byte-for-byte (not as UTF-8) so arbitrary
    // bytes round-trip correctly through the BER codec.
    final bytes = File(path).readAsBytesSync();
    return latin1.decode(bytes);
  }
  return File(path).readAsStringSync();
}

/// Mirrors `test_step()` in the C++ `test.cc`.
void _runTestStep(XmlElement testEl) {
  final labelFile = testEl.getAttribute('label')!;
  String? langTag = testEl.getAttribute('xml:lang');
  final expectedException = testEl.getAttribute('exception');

  void body() {
    String labelStr;
    try {
      labelStr = _readTextFile(labelFile);
    } on FileSystemException {
      throw const LabelError('No data to parse');
    }
    var label = Label.parse(labelStr, Format.any);
    final validAttr = testEl.getAttribute('valid');
    if (validAttr != null) {
      final result = label.policy.valid(label);
      final expected = validAttr.startsWith('t');
      expect(result, expected,
          reason:
              'Validity failure: Expected ${expected ? "VALID" : "NOT valid"}');
    }
    final labelMarkingAttr = testEl.getAttribute('label-marking');
    if (labelMarkingAttr != null) {
      final marking =
          label.policy.displayMarking(label, langTag: langTag ?? '');
      expect(marking, labelMarkingAttr);
    }
    final encryptAttr = testEl.getAttribute('encrypt');
    if (encryptAttr != null) {
      label = label.encrypt(encryptAttr);
    }
    final encryptMarkingAttr = testEl.getAttribute('encrypt-marking');
    if (encryptMarkingAttr != null) {
      final marking =
          label.policy.displayMarking(label, langTag: langTag ?? '');
      expect(marking, encryptMarkingAttr);
    }
    final clearanceFile = testEl.getAttribute('clearance');
    if (clearanceFile != null) {
      final clearance =
          Clearance.parse(_readTextFile(clearanceFile), Format.any);
      final clearanceMarkingAttr = testEl.getAttribute('clearance-marking');
      if (clearanceMarkingAttr != null) {
        final marking = clearance.policy.displayMarkingForClearance(clearance);
        expect(marking, clearanceMarkingAttr);
      }
      final acdfResult = testEl.getAttribute('acdf-result') == '1';
      expect(clearance.policy.acdf(label, clearance), acdfResult,
          reason: 'ACDF result is unexpected');
    }
  }

  if (expectedException != null) {
    test('$labelFile (expects exception)', () {
      expect(
          body, throwsA(predicate((e) => e.toString() == expectedException)));
    });
  } else {
    test(labelFile, body);
  }
}

void main() {
  final testsXml = File('$_testDataDir/tests.xml').readAsStringSync();
  final doc = XmlDocument.parse(testsXml);
  var seqIdx = 0;
  for (final seq in doc.rootElement.findElements('sequence')) {
    seqIdx++;
    group('sequence $seqIdx', () {
      // `Site()` must run when this group's tests actually execute (not
      // while the whole test tree is being built by `main()`), since the
      // library resolves the "current" site lazily via the `Site.site`
      // singleton at parse time - exactly mirroring the C++ test runner,
      // which creates a fresh `Site` at the top of each `<sequence>` loop
      // iteration.
      late Site site;
      setUpAll(() {
        site = Site();
      });
      for (final pol in seq.findElements('policy')) {
        final spifFile = pol.getAttribute('spif')!;
        final expectedException = pol.getAttribute('exception');
        test('load $spifFile', () {
          void body() {
            site.load(_readTextFile(spifFile));
          }

          if (expectedException != null) {
            expect(body,
                throwsA(predicate((e) => e.toString() == expectedException)));
          } else {
            body();
          }
        });
      }
      for (final testEl in seq.findElements('test')) {
        _runTestStep(testEl);
      }
    });
  }
}
