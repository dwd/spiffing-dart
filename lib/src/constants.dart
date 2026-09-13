/// Shared constants, enums and identifiers used throughout the library.
///
/// Ported from `spiffing/include/spiffing/constants.h`.
library;

/// The wire/text format a [Label] or [Clearance] (or SPIF) is encoded in.
enum Format {
  /// X.841 BER/DER syntax.
  ber,

  /// Namespaced XML; the "spiffy" debug format by default.
  xml,

  /// ADatP 4774 - Confidentiality Label XML.
  nato,

  /// Try to guess the format from the content.
  any,
}

/// `Format.der` is simply an alias of `Format.ber` in the original library.
const der = Format.ber;

/// The kind of tag/category group described by a `securityCategoryTag`.
enum TagType {
  restrictive,
  enumeratedPermissive,
  enumeratedRestrictive,
  permissive,
  informative,
}

/// How an informative (tagType7) tag encodes its values.
enum InformativeEncoding {
  notApplicable,
  enumerated,
  bitSet,
}

/// How an enumerated tag encodes its values.
enum EnumeratedEncoding {
  notApplicable,
  permissive,
  restrictive,
}

/// A LACV (Label And Clearance Value) - see [Lacv] for the value type.
typedef LacvValue = int;

/// The operation used to combine multiple `categoryGroup` elements within a
/// `requiredCategory`/`excludedCategory`.
enum OperationType {
  onlyOne,
  oneOrMore,
  all,
}

/// Bit flags controlling where/how a display marking phrase is used.
///
/// Ported from the C++ `MarkingCode` enum; kept as plain `int` bit flags
/// since Dart doesn't support C-style bitwise enums directly.
class MarkingCode {
  static const int pageTop = 1 << 0;
  static const int pageBottom = 1 << 1;
  static const int documentEnd = 1 << 2;
  static const int noNameDisplay = 1 << 3;
  static const int noMarkingDisplay = 1 << 4;
  static const int documentStart = 1 << 5;
  static const int suppressClassName = 1 << 6;
  static const int replacePolicy = 1 << 7;
}

/// Well-known OID constants used by X.841 category encodings.
abstract final class OID {
  // RBAC / Privilege identifiers
  static const String NATO = '2.16.840.1.101.2.1.8.3'; // ACP-145(A)
  static const String MISSI = '2.16.840.1.101.2.1.8.1';
  static const String SSLPrivilege = '2.16.840.1.101.2.1.8.2';

  // ACP-145(A) types
  static const String NATO_RestrictiveBitmap = '2.16.840.1.101.2.1.8.3.0';
  static const String NATO_PermissiveBitmap = '2.16.840.1.101.2.1.8.3.2';
  static const String NATO_EnumeratedPermissive = '2.16.840.1.101.2.1.8.3.1';
  static const String NATO_EnumeratedRestrictive = '2.16.840.1.101.2.1.8.3.4';
  static const String NATO_Informative = '2.16.840.1.101.2.1.8.3.3';
}
