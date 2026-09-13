import 'dart:io';
import 'package:xml/xml.dart';
void main() {
  final dir = Directory('test-data');
  for (final f in dir.listSync()) {
    if (f is File && (f.path.endsWith('.xml'))) {
      try {
        XmlDocument.parse(f.readAsStringSync());
      } catch (e) {
        print('${f.path}: $e');
      }
    }
  }
}
