# Changelog

### Unreleased
Changes that a caller must handle:
* `build()` refuses a server URL that is not an http or https URL, for example a URL without `https://`. It also
  refuses a URL with a query or a fragment, because each request appends its endpoint to the URL. Before, such a
  client was built, and every request failed or went to the wrong path. The message of the exception does not
  contain the URL.
* `build()` refuses an `httpTimeoutMs` below 1, because OkHttp reads 0 as "no timeout". It also refuses a proxy port
  outside 1 to 65535 if a proxy host is set. A null or blank proxy host means no proxy.
* `ChallengeStatus` has the new value `cancelled`. privacyIDEA 3.14 and later reports it from `pollTransaction` when
  the user stopped a push that the user triggered. Before, the client gave `none` for this status. A caller that
  handles `declined` must also handle `cancelled`.
* `getTokenInfo` returns null for an error answer of privacyIDEA, for example a 401 because the login of the service
  account failed. Before, it returned an empty list, which looked like a user without tokens.
* `getRememberDeviceCapability` returns `FALSE` for an error answer only if the error is 4033 (no valid API key).
  Any other error returns null, so that the caller asks again later. Before, every error answer returned `FALSE`.
* `validateCheckWebAuthn`, `validateCheckPasskey` and `validateCheckCompletePasskeyRegistration` return null if the
  response from the browser is not a JSON object. They send no request then. Before, they threw an exception.

Other changes:
* Each GitHub release has the jar, its SBOM in CycloneDX JSON format and the SHA-256 checksums of both files. The SBOM
  lists the libraries that the jar bundles.
* New builder option `apiKey(String)`: the key is sent in the `X-API-Key` header with every request, also
  with the service account login, `/validate/initialize` and `/validate/polltransaction`. An `X-API-Key` header that
  the caller passes for a single request is sent instead, if the client can send it. The key is never logged.
* The builder removes whitespace around the server URL, as it does for the API key.
* `getTokenInfo`, `tokenRollout`, `tokenInit` and `validateCheckCompletePasskeyRegistration` send the configured
  realm. Before, privacyIDEA found the user in its default realm. So the token list could belong to a different user
  with the same login name, and a new token could go to that user.
* The log of a server answer hides the values of the fields `link`, `image`, `img`, `googleurl`, `oath`, `oathurl`,
  `otpkey`, `pushurl` and `enrollment_credential`. An enrollment answer has the seed of the new token in these
  fields. The rest of the answer is still logged, and an empty value stays visible. The client formats the answer
  for the log only if a logger is set and the log is on.
* A header with a name or a value that HTTP does not allow is not sent, for example a value with a line break or a
  non-ASCII character. Before, OkHttp threw an exception and the request failed. The log names the header, but never
  shows its value. A `User-Agent` or `X-API-Key` header of the caller that is not sent, or that has a null value, does
  not replace the configured value.
* The JWT of the service account:
  * The client gets the validity from the expiry and the server time in the `/auth` answer. A local clock that is
    ahead or behind no longer changes when the client refreshes the JWT.
  * The refresh comes 60 seconds before the expiry. For a validity under 5 minutes, it comes at 80 % of the validity.
  * While the refresh waits for its answer, `getJWT()` returns the current JWT if it is still valid. Before, every
    request waited for the refresh.
  * The client decodes the JWT payload as base64url. Before, a payload with `-` or `_` failed.
  * A failed login logs the error code and message of privacyIDEA. If privacyIDEA refused the login, for example
    for a wrong password, the wait for the next try doubles after each refusal, from 10 seconds up to 10 minutes. Any
    other failure, for example no answer, retries after 10 seconds.
* A passkey registration in `multi_challenge` fills only `passkeyRegistration`. Before, it also filled
  `passkeyChallenge`, so a caller could start a passkey login with the registration data. `hasChallenges()` returns
  true for a response with a passkey registration.
* If the parse of an answer fails after it read a success, the response has `value` false and the authentication
  status `NONE`. `authenticationSuccessful()` returns false for every response with an error.
* The FIDO2 parsers log a fixed text for browser input that is not a JSON object, and never a part of the input.
* `validateCheckWebAuthn`, `validateCheckPasskey`, `validateCheckCompletePasskeyRegistration` and `triggerChallenges`
  accept null for the headers.
* `formatJson` returns the text unchanged if it is not a JSON object, and never throws.
* Deprecated `IPIPollTransactionCallback` and `PIConstants.WEBAUTHN_PARAMETERS`. The client does not use them.

### 1.6.0 - 1 October 2026
* Updated the bundled OkHttp to 5.4.0, kotlin-stdlib to 2.4.0 and okio to 3.18.2. OkHttp and okio are now
  referenced by their `-jvm` artifacts: OkHttp 5 is a Kotlin Multiplatform release whose plain `okhttp` artifact
  carries no classes for Maven builds.
* java-jwt is now a test-only dependency, so neither it nor the Jackson libraries it pulls in are part of the
  client's dependency tree anymore.
* Added LICENSE (Apache License 2.0) and NOTICE. Both are also included in the jar under META-INF/, and
  NOTICE lists the bundled OkHttp, Okio, Gson and Kotlin standard library with their attributions.
* Capture the remember-device cookie on WebAuthn and passkey authentications (previously only the OTP path
  propagated the Set-Cookie, so "remember this device" silently did nothing with a security key / passkey).
* Add a getTokenInfo(username, headers) overload so callers can forward request headers on GET /token
  (the existing getTokenInfo(username) delegates to it with no headers).
* Improved logging hygiene: the Authorization token, the `X-API-Key`, and token seeds/OTP values are no longer
  written to the log, and logged values are sanitized to prevent forged log lines.
* Requests are now executed synchronously per call; the internal fixed-size thread pool was removed, so the
  number of concurrent requests is bounded by the caller (the host application's request threads) instead of a
  hard limit. The HTTP timeout now bounds each call in full.
* More robust response parsing: malformed or unexpectedly-typed server responses (e.g. HTML error pages) no
  longer throw; they yield a clear error or a safe default. `pollTransaction` returns `ChallengeStatus.none`
  on transport failures instead of throwing.
* Fixed request parameter encoding so values containing reserved characters are no longer double-encoded.
* JWT retrieval now recovers from a transient failed refresh instead of stopping permanently.
* Redirects are no longer followed — the client only talks to the configured server URL.
* Added remember-device support: `/validate/capabilities` capability lookup, `Set-Cookie` propagation on the
  response, and a `validateCheckPasskey` overload that accepts additional parameters.
* `close()` now releases the underlying HTTP resources; the builder validates required parameters.

### 1.5.1 - 30 June 2026
* Fixed PIResponse::otpTransactionId() to also return the transaction id for push/smartphone challenges in
  interactive mode (push_code_to_phone). Previously it returned none for these, so the code entered by the user was
  validated without the transaction id and rejected. This completes the interactive-push handling introduced in 1.5.0.
* Added a test suite for the push, challenge-response/multichallenge and passkey /validate/* response shapes.

### 1.5.0 - 26 March 2026
* Adjusted several functions to differentiate between push token in interactive mode (push_code_to_phone in privacyIDEA 3.13)
    For example PIResponse::OtpMessage() will only return messages of challenges that have the client_mode 'interactive'.

### 1.4.0 - 21 May 2025

* PIResponse class can return the transaction based on the mode/type, which currently are Push, WebAuthn, Passkey and OTP.
* HTTP request headers are logged
* WebAuthn class as derived class of Challenge has been removed to allow simple serialization of PIResponse
* allowCredentials for WebAuthnSignRequests are merged when the PIResponse object is created and the combined SignRequest
  is set to PIResponse.webAuthnSignRequest. WebAuthn challenges are not in the multi_challenge list anymore!

### v1.3.1 - 14 May 2025

* PIResponse::isAuthenticationSuccessful will also consider if multi_challenge is present, not just the authentication field

### v1.3.0 - 8 Apr 2025

* Passkey functions
* JWT will be reused and renewed automatically
* Added option to add arbitrary parameters to the requests
* Added enrollmentLink to PIResponse for enroll_via_multichallenge responses

### v1.2.2 - 5 Mar 2024

* Fixed a problem with the thread pool where thread would not time out and accumulate over time
* Added the option to set http timeouts

### v1.2.1 - 9 Aug 2023

* Added Kotlin dependencies for okhttp

### v1.2.0 - 17 Jan 2023

* Added implementation of a new feature: Token enrollment via challenge (#47)
* Added implementation of the preferred client mode (#42, #49)

### v1.0.2 - 06 May 2022

* Added option to pass headers to every privacyIDEA API function

### v1.0.1 - 25 Mar 2022

* Merge sign request for multiple WebAuthn tokens (#31)
* Add authentication status to PIResponse (#32)
* Add error to responses (#27)

### v1.0.0 - 12 Oct 2021

* Add U2F support (#25)

### v0.3 - 26 Apr 2021

* Using async requests (#22)

### v0.2 - 05 Feb 2021

* Add WebAuthn support (#18)
* Add trigger challenge
* Add token enrollment
* Add push token support

### v0.1 - 18 Sep 2020

* First version
* Supports basic OTP token