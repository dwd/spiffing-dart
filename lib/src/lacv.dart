/// A LACV - "Label And Clearance Value" - the numeric identifier used to
/// select a classification, tag or category within a SPIF.
///
/// Ported from `spiffing/include/spiffing/lacv.h` / `lacv.cc`. The original
/// C++ implementation stores the value as the raw bytes of a DER-encoded
/// ASN.1 INTEGER (so it can be used unmodified when building BER-encoded
/// labels/clearances). In Dart we simply keep the numeric value; a 64-bit
/// (or, on the web, up to 2^53) integer is more than sufficient for any
/// realistic LACV and is considerably simpler to reason about.
class Lacv implements Comparable<Lacv> {
  final int value;

  const Lacv(this.value);

  /// Parses a LACV from its decimal string representation.
  factory Lacv.parse(String text) => Lacv(int.parse(text));

  /// The default/zero LACV.
  const Lacv.zero() : value = 0;

  /// The decimal string representation of this LACV.
  String get text => value.toString();

  /// Alias for [text]; matches the C++ `toString()` accessor.
  String toStringValue() => text;

  int operator %(int m) => value % m;

  int operator ~/(int d) => value ~/ d;

  @override
  int compareTo(Lacv other) => value.compareTo(other.value);

  bool operator <(Lacv other) => value < other.value;

  bool operator <=(Lacv other) => value <= other.value;

  bool operator >(Lacv other) => value > other.value;

  bool operator >=(Lacv other) => value >= other.value;

  @override
  bool operator ==(Object other) => other is Lacv && other.value == value;

  @override
  int get hashCode => value.hashCode;

  @override
  String toString() => text;
}
