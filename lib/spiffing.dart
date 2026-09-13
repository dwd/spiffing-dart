/// A fully policy-driven SPIF/Label/Clearance handling library.
///
/// Ported from the C++ "spiffing" library
/// (https://github.com/dwd/spiffing). Given a SPIF (Security Policy
/// Information File) describing a security policy, this library can:
///
///  * parse and validate security [Label]s and [Clearance]s (in BER/DER,
///    a debug XML format, or the ADatP-4774/4778 NATO XML formats);
///  * generate human-readable display markings for them;
///  * perform Access Control Decision Function (ACDF) checks between a
///    [Label] and a [Clearance];
///  * translate ("encrypt") a [Label] between equivalent policies.
library spiffing;

export 'src/category.dart' show Category;
export 'src/classification.dart' show Classification;
export 'src/clearance.dart' show Clearance;
export 'src/constants.dart'
    show
        EnumeratedEncoding,
        Format,
        InformativeEncoding,
        MarkingCode,
        OID,
        OperationType,
        TagType,
        der;
export 'src/exceptions.dart'
    show
        ClearanceError,
        EquivError,
        LabelError,
        ParseError,
        PolicyMismatch,
        SpifError,
        SpifInvariantError,
        SpifRefError,
        SpifSyntaxError,
        SpiffingError;
export 'src/label.dart' show Label;
export 'src/lacv.dart' show Lacv;
export 'src/marking.dart' show Marking;
export 'src/markings.dart' show Markings;
export 'src/site.dart' show Site;
export 'src/spif.dart' show Spif;
export 'src/tag.dart' show Tag;
export 'src/tagset.dart' show TagSet;
