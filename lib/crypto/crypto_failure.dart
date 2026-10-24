/// Something encrypted could not be opened: the wrong key, a damaged or
/// altered blob, or one bound to another script, batch or version. The
/// causes are not told apart, on purpose: telling them apart would help
/// someone probing with altered blobs and helps nobody else.
class CryptoFailure implements Exception {
  const CryptoFailure(this.message);

  final String message;

  @override
  String toString() => 'CryptoFailure: $message';
}
