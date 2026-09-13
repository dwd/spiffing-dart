/// A thin BER/DER helper layer built on top of the `asn1lib` package.
///
/// `asn1lib` provides general-purpose ASN.1 BER encode/decode primitives
/// (`ASN1Object`, `ASN1Sequence`, `ASN1Set`, `ASN1Integer`,
/// `ASN1ObjectIdentifier`, `ASN1BitString`, ...), including proper support
/// for multi-byte tags and context-specific/application/private tagging
/// classes. This file adds only the handful of small conveniences needed
/// to encode/decode the IMPLICIT/EXPLICIT tagged structures used by
/// `ESSSecurityLabel` (RFC 2634 / X.841), `Clearance` (RFC 5912), and the
/// ACP-145(A)/MISSI/SSLPrivilege category encodings, replacing the
/// hand-rolled TLV codec that used to live here.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';

export 'package:asn1lib/asn1lib.dart';

/// Universal BER/DER tag numbers used here.
abstract final class BerTag {
  static const int integer = INTEGER_TYPE;
  static const int bitString = BIT_STRING_TYPE;
  static const int oid = OBJECT_IDENTIFIER;
  static const int utf8String = UTF8_STRING_TYPE;
  static const int printableString = PRINTABLE_STRING_TYPE;
  static const int sequence = CONSTRUCTED_SEQUENCE_TYPE;
  static const int set = CONSTRUCTED_SET_TYPE;
}

/// A forward-only reader over a byte buffer, yielding top-level
/// [ASN1Object]s (constructed values are recursively parsed by `asn1lib`,
/// so `.elements` gives access to their children regardless of whether
/// the concrete tag is a universal SEQUENCE/SET or a context-specific
/// IMPLICIT/EXPLICIT tag).
class BerReader {
  final Uint8List _data;
  int _pos;
  final int _end;

  BerReader(Uint8List data, [int start = 0, int? end])
      : _data = data,
        _pos = start,
        _end = end ?? data.length;

  bool get hasMore => _pos < _end;

  ASN1Object readValue() {
    if (_pos >= _end) {
      throw ASN1Exception('Unexpected end of BER data');
    }
    final view =
        Uint8List.view(_data.buffer, _data.offsetInBytes + _pos, _end - _pos);
    final obj = berReadTagged(view);
    _pos += obj.totalEncodedByteLength;
    return obj;
  }

  /// Reads all remaining top-level values in this reader's range.
  List<ASN1Object> readAll() {
    final result = <ASN1Object>[];
    while (hasMore) {
      result.add(readValue());
    }
    return result;
  }
}

/// Reads a single BER/DER TLV starting at the beginning of [bytes],
/// recursing into constructed values regardless of their tag class so
/// that context-specific IMPLICIT/EXPLICIT tagged SEQUENCE/SET-shaped
/// values (e.g. `[1] EXPLICIT ANY`) are just as usable as universal ones.
ASN1Object berReadTagged(Uint8List bytes) {
  final tag = bytes[0];
  if (!isConstructed(tag)) {
    return ASN1Object.fromBytes(bytes);
  }
  // A universal SET tag must go through `ASN1Set`, since `ASN1Sequence`
  // rejects any universal-class tag that isn't itself a SEQUENCE. Every
  // other constructed tag (universal SEQUENCE, or any context-specific
  // IMPLICIT/EXPLICIT tag) is happily parsed as a generic "SEQUENCE-shaped"
  // value by `ASN1Sequence`, regardless of its true semantic type.
  if (isSet(tag)) {
    return ASN1Set.fromBytes(bytes);
  }
  return ASN1Sequence.fromBytes(bytes);
}

/// Returns the children of a constructed BER/DER value [obj], regardless
/// of whether it is a universal SEQUENCE, a universal SET, or a
/// context-specific constructed (IMPLICIT/EXPLICIT tagged) value.
List<ASN1Object> berChildren(ASN1Object obj) {
  if (obj is ASN1Sequence) return obj.elements;
  if (obj is ASN1Set) return obj.elements.toList();
  return const [];
}

/// A small append-only builder for concatenating complete, already-known
/// BER/DER TLVs, e.g. when composing the top-level fields of a `Label` or
/// `Clearance`. Each [writeTlv] call is encoded via [ASN1Object.preEncoded]
/// so tag/length framing is always produced by `asn1lib`.
class BerWriter {
  final BytesBuilder _out = BytesBuilder();

  /// Writes a complete TLV for [tag] with the given raw [content].
  void writeTlv(int tag, List<int> content) {
    _out.add(
        ASN1Object.preEncoded(tag, Uint8List.fromList(content)).encodedBytes);
  }

  Uint8List toBytes() => _out.toBytes();
}

/// Decodes a BER INTEGER's content bytes to a Dart [int].
int berDecodeInteger(Uint8List content) =>
    content.isEmpty ? 0 : ASN1Integer.decodeInt(content);

/// Encodes [value] as a minimal-length BER INTEGER content.
Uint8List berEncodeInteger(int value) => ASN1Integer.encodeInt(value);

/// Decodes a BER-encoded OBJECT IDENTIFIER's content bytes to its dotted
/// decimal string representation.
String berDecodeOid(Uint8List content) {
  if (content.isEmpty) return '';
  final lenBytes = ASN1Object.encodeLength(content.length);
  final header = Uint8List(1 + lenBytes.length + content.length);
  header[0] = BerTag.oid;
  header.setRange(1, 1 + lenBytes.length, lenBytes);
  header.setRange(1 + lenBytes.length, header.length, content);
  return ASN1ObjectIdentifier.fromBytes(header).identifier!;
}

/// Encodes a dotted decimal OID string to BER content bytes.
Uint8List berEncodeOid(String oid) =>
    ASN1ObjectIdentifier.fromComponentString(oid).contentBytes();

/// Decodes a BER BIT STRING's content bytes to the set of bit indices (0 =
/// most-significant bit of the first byte) that are set.
Set<int> berDecodeBitStringBits(Uint8List content) {
  if (content.isEmpty) return {};
  final unusedBits = content[0];
  final bits = <int>{};
  for (var byteIdx = 1; byteIdx < content.length; byteIdx++) {
    final b = content[byteIdx];
    final bitsInByte = (byteIdx == content.length - 1) ? 8 - unusedBits : 8;
    for (var bit = 0; bit < bitsInByte; bit++) {
      if (b & (1 << (7 - bit)) != 0) {
        bits.add((byteIdx - 1) * 8 + bit);
      }
    }
  }
  return bits;
}

/// Encodes a set of bit indices as BER BIT STRING content bytes.
Uint8List berEncodeBitStringBits(Iterable<int> bits) {
  if (bits.isEmpty) return Uint8List.fromList([0]);
  final maxBit = bits.reduce((a, b) => a > b ? a : b);
  final nBytes = (maxBit ~/ 8) + 1;
  final stringValue = List<int>.filled(nBytes, 0);
  for (final bit in bits) {
    stringValue[bit ~/ 8] |= 1 << (7 - (bit % 8));
  }
  final unusedBits = (nBytes * 8) - (maxBit + 1);
  final obj = ASN1BitString(stringValue, unusedbits: unusedBits);
  obj.encodedBytes; // force encoding
  return obj.valueBytes();
}

/// Decodes a UTF-8/PrintableString content as a Dart string.
String berDecodeString(Uint8List content) => utf8.decode(content);

/// Encodes a Dart string as UTF-8 content bytes.
Uint8List berEncodeString(String s) => Uint8List.fromList(utf8.encode(s));
