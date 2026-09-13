/// A minimal BER/DER codec, just sufficient to encode/decode the small
/// subset of ASN.1 structures used by `ESSSecurityLabel` (RFC 2634 / X.841)
/// and `Clearance` (RFC 5912), together with the ACP-145(A) NATO category
/// encodings (`PermissiveTag`, `RestrictiveTag`, `EnumeratedTag`,
/// `InformativeTag`).
///
/// This is a hand-written replacement for the ASN.1-compiler-generated C
/// structures used by the original C++ implementation (`asn1c`); it is not
/// a general-purpose ASN.1 library.
library;

import 'dart:convert';
import 'dart:typed_data';

/// Universal BER/DER tag numbers used here.
abstract final class BerTag {
  static const int integer = 0x02;
  static const int bitString = 0x03;
  static const int oid = 0x06;
  static const int utf8String = 0x0C;
  static const int printableString = 0x13;
  static const int sequence = 0x30; // constructed
  static const int set = 0x31; // constructed
}

/// A single decoded BER TLV (tag/length/value) triple.
class BerValue {
  final int tag;
  final Uint8List content;

  const BerValue(this.tag, this.content);

  bool get constructed => tag & 0x20 != 0;
}

/// A forward-only reader over a byte buffer, yielding [BerValue]s.
class BerReader {
  final Uint8List _data;
  int _pos;
  final int _end;

  BerReader(Uint8List data, [int start = 0, int? end])
      : _data = data,
        _pos = start,
        _end = end ?? data.length;

  bool get hasMore => _pos < _end;

  BerValue readValue() {
    if (_pos >= _end) {
      throw const FormatException('Unexpected end of BER data');
    }
    final tag = _data[_pos++];
    if ((tag & 0x1f) == 0x1f) {
      throw const FormatException('Multi-byte tags are not supported');
    }
    if (_pos >= _end) throw const FormatException('Truncated BER length');
    var length = _data[_pos++];
    if (length & 0x80 != 0) {
      final nBytes = length & 0x7f;
      if (nBytes == 0) {
        throw const FormatException('Indefinite length not supported');
      }
      length = 0;
      for (var i = 0; i < nBytes; i++) {
        if (_pos >= _end) throw const FormatException('Truncated BER length');
        length = (length << 8) | _data[_pos++];
      }
    }
    if (_pos + length > _end) {
      throw const FormatException('BER value overruns buffer');
    }
    final content = Uint8List.view(
        _data.buffer, _data.offsetInBytes + _pos, length);
    _pos += length;
    return BerValue(tag, content);
  }

  /// Reads all remaining top-level values in this reader's range.
  List<BerValue> readAll() {
    final result = <BerValue>[];
    while (hasMore) {
      result.add(readValue());
    }
    return result;
  }
}

/// A simple, append-only BER/DER writer.
class BerWriter {
  final BytesBuilder _out = BytesBuilder();

  /// Writes a complete TLV for [tag] with the given raw [content].
  void writeTlv(int tag, List<int> content) {
    _out.addByte(tag);
    _writeLength(content.length);
    _out.add(content);
  }

  void _writeLength(int length) {
    if (length < 0x80) {
      _out.addByte(length);
      return;
    }
    final bytes = <int>[];
    var l = length;
    while (l > 0) {
      bytes.insert(0, l & 0xff);
      l >>= 8;
    }
    _out.addByte(0x80 | bytes.length);
    _out.add(bytes);
  }

  Uint8List toBytes() => _out.toBytes();
}

/// Decodes a BER INTEGER's content bytes (two's-complement, big-endian) to
/// a Dart [int]. LACVs and classification values are always non-negative
/// in practice.
int berDecodeInteger(Uint8List content) {
  if (content.isEmpty) return 0;
  var value = content[0] & 0x80 != 0 ? -1 : 0;
  for (final byte in content) {
    value = (value << 8) | byte;
  }
  return value;
}

/// Encodes [value] (assumed non-negative) as a minimal-length BER INTEGER
/// content.
Uint8List berEncodeInteger(int value) {
  if (value == 0) return Uint8List.fromList([0]);
  final bytes = <int>[];
  var v = value;
  while (v > 0) {
    bytes.insert(0, v & 0xff);
    v >>= 8;
  }
  if (bytes[0] & 0x80 != 0) {
    bytes.insert(0, 0);
  }
  return Uint8List.fromList(bytes);
}

/// Decodes a BER-encoded OBJECT IDENTIFIER's content bytes to its dotted
/// decimal string representation.
String berDecodeOid(Uint8List content) {
  if (content.isEmpty) return '';
  final parts = <int>[];
  final first = content[0];
  parts.add(first ~/ 40);
  parts.add(first % 40);
  var value = 0;
  for (var i = 1; i < content.length; i++) {
    final b = content[i];
    value = (value << 7) | (b & 0x7f);
    if (b & 0x80 == 0) {
      parts.add(value);
      value = 0;
    }
  }
  return parts.join('.');
}

/// Encodes a dotted decimal OID string to BER content bytes.
Uint8List berEncodeOid(String oid) {
  final parts = oid.split('.').map(int.parse).toList();
  final out = <int>[parts[0] * 40 + parts[1]];
  for (var i = 2; i < parts.length; i++) {
    var v = parts[i];
    final chunk = <int>[v & 0x7f];
    v >>= 7;
    while (v > 0) {
      chunk.insert(0, (v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.addAll(chunk);
  }
  return Uint8List.fromList(out);
}

/// Decodes a BER BIT STRING's content bytes to the set of bit indices (0 =
/// most-significant bit of the first byte) that are set.
Set<int> berDecodeBitStringBits(Uint8List content) {
  if (content.isEmpty) return {};
  final bits = <int>{};
  for (var byteIdx = 1; byteIdx < content.length; byteIdx++) {
    final b = content[byteIdx];
    for (var bit = 0; bit < 8; bit++) {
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
  final buf = Uint8List(nBytes + 1);
  for (final bit in bits) {
    buf[1 + bit ~/ 8] |= 1 << (7 - (bit % 8));
  }
  buf[0] = (nBytes * 8) - (maxBit + 1);
  return buf;
}

/// Decodes a UTF-8/PrintableString content as a Dart string.
String berDecodeString(Uint8List content) => utf8.decode(content);

/// Encodes a Dart string as UTF-8 content bytes.
Uint8List berEncodeString(String s) => Uint8List.fromList(utf8.encode(s));
