/// RFC 8725 token types issued and validated by `AuthTokensManager`.
enum TokenType {
  /// Standard short-lived signed access token (`at+jwt`).
  access('at+jwt'),

  /// Single-use temporary signed token (`temp+jwt`).
  temp('temp+jwt'),

  /// Encrypted rotating refresh token (`rt+jwe`).
  refresh('rt+jwe');

  /// The RFC 8725 `typ` protected header value.
  final String typ;

  /// Creates a [TokenType] with the given RFC 8725 [typ] header value.
  const TokenType(this.typ);

  /// Whether tokens of this type use JWE encryption (5-part compact form).
  bool get isEncrypted => this == TokenType.refresh;

  /// Parses a `typ` protected header [value] into a [TokenType], or returns
  /// `null` if unrecognized.
  static TokenType? tryParse(Object? value) => switch (value) {
    'at+jwt' => TokenType.access,
    'temp+jwt' => TokenType.temp,
    'rt+jwe' => TokenType.refresh,
    _ => null,
  };
}
