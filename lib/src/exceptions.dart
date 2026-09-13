/// Exception hierarchy for the spiffing library.
///
/// Ported from `spiffing/include/spiffing/exceptions.h`.
library;

/// Base class for all errors raised by the spiffing library.
class SpiffingError implements Exception {
  final String message;

  const SpiffingError(this.message);

  @override
  String toString() => message;
}

/// Raised when parsing (of any format) fails.
class ParseError extends SpiffingError {
  const ParseError(super.message);
}

/// Raised when a SPIF fails to parse or is otherwise invalid.
class SpifError extends ParseError {
  const SpifError(super.message);
}

/// Raised when a SPIF has invalid XML syntax/structure.
class SpifSyntaxError extends SpifError {
  const SpifSyntaxError(super.message);
}

/// Raised when a SPIF refers to something which cannot be found.
class SpifRefError extends SpiffingError {
  const SpifRefError(super.message);
}

/// Raised when a SPIF contains an internal contradiction.
class SpifInvariantError extends SpifError {
  const SpifInvariantError(super.message);
}

/// Raised when a Label/Clearance policy does not match the expected one.
class PolicyMismatch extends SpiffingError {
  const PolicyMismatch(super.message);
}

/// Raised when a Clearance fails to parse.
class ClearanceError extends ParseError {
  const ClearanceError(super.message);
}

/// Raised when a Label fails to parse.
class LabelError extends ParseError {
  const LabelError(super.message);
}

/// Raised when an equivalence policy operation fails.
class EquivError extends LabelError {
  const EquivError(super.message);
}
