import 'exceptions.dart';
import 'spif.dart';

/// Holds the set of [Spif] policies known to this process/isolate, indexed
/// both by OID and by human-readable name.
///
/// Ported from `spiffing/include/spiffing/spiffing.h` / `spiffing.cc`.
///
/// The C++ version is a process-wide singleton (`Site::site()`), backed by
/// a static pointer set from the constructor. We keep the same
/// "last-constructed-instance-wins" singleton semantics here via [site],
/// but callers are of course free to hold their own [Site] instances
/// directly instead (e.g. for tests that need isolation).
class Site {
  static Site? _current;

  final Map<String, Spif> _spifs = {};
  final Map<String, Spif> _spifNames = {};

  Site() {
    _current = this;
  }

  static Site get site {
    final s = _current;
    if (s == null) {
      throw const SpiffingError('No Site has been created');
    }
    return s;
  }

  Spif spif(String oid) {
    final s = _spifs[oid];
    if (s == null) throw SpifRefError('Unknown policy id: $oid');
    return s;
  }

  Spif spifByName(String name) {
    final s = _spifNames[name];
    if (s == null) throw SpifRefError('Unknown policy name: $name');
    return s;
  }

  /// Parses [xmlSource] as a SPIF and registers it, indexed by both its
  /// policy id and its name.
  Spif load(String xmlSource) {
    final spif = Spif.fromXml(xmlSource);
    _spifs[spif.policyId] = spif;
    _spifNames[spif.name] = spif;
    return spif;
  }
}
