/*
 * Copyright 2023 NetKnights GmbH - nils.behlen@netknights.it
 * lukas.matusiewicz@netknights.it
 * - Modified
 * <p>
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License here:
 * <a href="http://www.apache.org/licenses/LICENSE-2.0">License</a>
 * <p>
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.privacyidea;

import java.io.Closeable;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import okhttp3.HttpUrl;

import static org.privacyidea.PIConstants.ENDPOINT_AUTH;
import static org.privacyidea.PIConstants.ENDPOINT_POLLTRANSACTION;
import static org.privacyidea.PIConstants.ENDPOINT_TOKEN;
import static org.privacyidea.PIConstants.ENDPOINT_TOKEN_INIT;
import static org.privacyidea.PIConstants.ENDPOINT_TRIGGERCHALLENGE;
import static org.privacyidea.PIConstants.ENDPOINT_VALIDATE_CHECK;
import static org.privacyidea.PIConstants.CANCEL_ENROLLMENT;
import static org.privacyidea.PIConstants.ENDPOINT_VALIDATE_INITIALIZE;
import static org.privacyidea.PIConstants.ENDPOINT_VALIDATE_REMEMBER_DEVICE;
import static org.privacyidea.PIConstants.ENDPOINT_VALIDATE_CAPABILITIES;
import static org.privacyidea.PIConstants.GENKEY;
import static org.privacyidea.PIConstants.GET;
import static org.privacyidea.PIConstants.HEADER_ORIGIN;
import static org.privacyidea.PIConstants.JWT;
import static org.privacyidea.PIConstants.JWT_VALIDITY;
import static org.privacyidea.PIConstants.OTPKEY;
import static org.privacyidea.PIConstants.PASS;
import static org.privacyidea.PIConstants.PASSWORD;
import static org.privacyidea.PIConstants.POST;
import static org.privacyidea.PIConstants.REALM;
import static org.privacyidea.PIConstants.SERIAL;
import static org.privacyidea.PIConstants.TOKEN_TYPE_PASSKEY;
import static org.privacyidea.PIConstants.TRANSACTION_ID;
import static org.privacyidea.PIConstants.TYPE;
import static org.privacyidea.PIConstants.USER;
import static org.privacyidea.PIConstants.USERNAME;

/**
 * This is the main class. It implements the common endpoints such as /validate/check as methods for easy usage.
 * To create an instance of this class, use the nested PrivacyIDEA.Builder class.
 */
public class PrivacyIDEA implements Closeable
{
    private final PIConfig configuration;
    private final IPILogger log;
    private final IPISimpleLogger simpleLog;
    private final Endpoint endpoint;
    // The JWT and its expiry, in one immutable object, so that a reader never gets a JWT with the expiry of another one.
    // Written on the scheduler thread, read on request threads.
    private volatile JwtState jwtState = null;
    // Daemon scheduler so a forgotten close() cannot keep the JVM alive; single thread refreshes the JWT.
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(1, r ->
    {
        Thread t = new Thread(r, "privacyIDEA-jwt-refresh");
        t.setDaemon(true);
        return t;
    });
    private volatile CountDownLatch jwtRetrievalLatch;
    // After privacyIDEA refused the service account login, the next try waits this long. The wait doubles after each
    // refusal, up to the maximum, so that a wrong password does not send a login every few seconds. Any other failure,
    // for example no answer during a restart of privacyIDEA, retries after the minimum wait. Only the scheduler thread
    // uses this field.
    static final long JWT_RETRY_MIN_SECONDS = 10;
    static final long JWT_RETRY_MAX_SECONDS = 600;
    private long jwtRetrySeconds = JWT_RETRY_MIN_SECONDS;
    final JSONParser parser;
    // Responses from these endpoints will not be logged (they carry secrets: the poll body is innocuous but
    // /auth carries the JWT and /token/init the generated seed). The list can be overwritten.
    private volatile List<String> logExcludedEndpoints = Arrays.asList(
            PIConstants.ENDPOINT_POLLTRANSACTION,
            PIConstants.ENDPOINT_AUTH,
            PIConstants.ENDPOINT_TOKEN_INIT);

    private PrivacyIDEA(PIConfig configuration, IPILogger logger, IPISimpleLogger simpleLog)
    {
        this.log = logger;
        this.simpleLog = simpleLog;
        this.configuration = configuration;
        this.endpoint = new Endpoint(this);
        this.parser = new JSONParser(this);
        if (serviceAccountAvailable())
        {
            retrieveJWT();
        }
        // No service account is a normal configuration for flows that don't need one (default,
        // sendStaticPass, remember-device); nothing to retrieve and nothing worth logging per build.
    }

    /**
     * @see PrivacyIDEA#validateCheck(String, String, String, Map, Map)
     */
    public PIResponse validateCheck(String username, String pass)
    {
        return this.validateCheck(username, pass, null, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * @see PrivacyIDEA#validateCheck(String, String, String, Map, Map)
     */
    public PIResponse validateCheck(String username, String pass, Map<String, String> headers)
    {
        return this.validateCheck(username, pass, null, Collections.emptyMap(), headers);
    }

    /**
     * @see PrivacyIDEA#validateCheck(String, String, String, Map, Map)
     */
    public PIResponse validateCheck(String username, String pass, String transactionID)
    {
        return this.validateCheck(username, pass, transactionID, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * @see PrivacyIDEA#validateCheck(String, String, String, Map, Map)
     */
    public PIResponse validateCheck(String username, String pass, String transactionID, Map<String, String> headers)
    {
        return this.validateCheck(username, pass, transactionID, Collections.emptyMap(), headers);
    }

    /**
     * Send a request to validate/check with the given parameters.
     * Which parameters to send depends on the use case and how privacyIDEA is configured.
     * (E.g. this can also be used to trigger challenges without a service account)
     *
     * @param username         username
     * @param pass             pass/otp value
     * @param transactionID    optional, will be appended if set
     * @param additionalParams additional parameters for the request
     * @param headers          optional headers for the request
     * @return PIResponse object containing the response or null if error
     */
    public PIResponse validateCheck(String username, String pass, String transactionID, Map<String, String> additionalParams,
                                    Map<String, String> headers)
    {
        return getPIResponse(USER, username, pass, headers, transactionID, additionalParams);
    }

    /**
     * @see PrivacyIDEA#validateCheckSerial(String, String, String, Map, Map)
     */
    public PIResponse validateCheckSerial(String serial, String pass)
    {
        return this.validateCheckSerial(serial, pass, null, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * @see PrivacyIDEA#validateCheckSerial(String, String, String, Map, Map)
     */
    public PIResponse validateCheckSerial(String serial, String pass, Map<String, String> headers)
    {
        return this.validateCheckSerial(serial, pass, null, Collections.emptyMap(), headers);
    }

    /**
     * @see PrivacyIDEA#validateCheckSerial(String, String, String, Map, Map)
     */
    public PIResponse validateCheckSerial(String serial, String pass, String transactionID)
    {
        return this.validateCheckSerial(serial, pass, transactionID, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * Send a request to /validate/check with the serial rather than the username to identify exact token.
     *
     * @param serial        serial of the token
     * @param pass          pass/otp value
     * @param transactionID transaction ID
     * @return PIResponse or null if error
     */
    public PIResponse validateCheckSerial(String serial, String pass, String transactionID, Map<String, String> additionalParams,
                                          Map<String, String> headers)
    {
        return getPIResponse(SERIAL, serial, pass, headers, transactionID, additionalParams);
    }

    /**
     * Used by validateCheck and validateCheckSerial to get the PI Response.
     *
     * @param type             distinguish between user and serial to set forwarded input to the right PI-request param
     * @param input            forwarded username for classic validateCheck or serial to trigger exact token
     * @param pass             OTP, PIN+OTP or password to use
     * @param headers          optional headers for the request
     * @param transactionID    optional, will be appended if set
     * @param additionalParams additional parameters for the request
     * @return PIResponse object containing the response or null if error
     */
    private PIResponse getPIResponse(String type, String input, String pass, Map<String, String> headers, String transactionID,
                                     Map<String, String> additionalParams)
    {
        Map<String, String> params = new LinkedHashMap<>(additionalParams == null ? Collections.emptyMap() : additionalParams);
        params.put(type, input);
        params.put(PASS, (pass != null ? pass : ""));
        appendRealm(params);
        if (transactionID != null && !transactionID.isEmpty())
        {
            params.put(TRANSACTION_ID, transactionID);
        }
        PIRequestResult callable = submitRequest(ENDPOINT_VALIDATE_CHECK, params, headers, false, POST);
        PIResponse piResponse = this.parser.parsePIResponse(callable.body);
        if (piResponse != null)
        {
            // The rotated pi_remember_device cookie lives in the Set-Cookie response header, not the body.
            piResponse.setCookieHeaders = callable.setCookies;
        }
        return piResponse;
    }

    /**
     * Check whether the request carries a valid "remember this device" cookie for the given user via
     * {@code POST /validate/remember_device}. This is a recognition check, not an authentication: it
     * sends no {@code pass}, never triggers a challenge, and is not an auth event server-side. The
     * caller must supply the {@code pi_remember_device} cookie in {@code headers}. The endpoint needs the API key, which
     * the client sends with every request if it is set with {@link Builder#apiKey(String)}.
     * <p>
     * On a hit the server rotates the cookie and returns a new {@code Set-Cookie} (surfaced via
     * {@link PIResponse#setCookieHeaders}); recognition is reported in {@link PIResponse#value} (mirrored
     * in {@link PIResponse#rememberedDevice}). On a miss it returns {@code value=false} and may clear the
     * cookie. A grace-window duplicate answers {@code value=true} with no {@code Set-Cookie}.
     *
     * @param user    the username the cookie must be bound to
     * @param headers request headers (must include the {@code Cookie})
     * @return the parsed response, or {@code null} on transport error
     */
    public PIResponse rememberDeviceCheck(String user, Map<String, String> headers)
    {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(USER, user);
        appendRealm(params);
        PIRequestResult callable = submitRequest(ENDPOINT_VALIDATE_REMEMBER_DEVICE, params, headers, false, POST);
        PIResponse piResponse = this.parser.parsePIResponse(callable.body);
        if (piResponse != null)
        {
            piResponse.setCookieHeaders = callable.setCookies;
        }
        return piResponse;
    }

    /**
     * Ask the server which capabilities it offers this API client via {@code GET /validate/capabilities}.
     * This is a client-level discovery hint (no user context): a {@code TRUE} result means the feature is
     * available to this client and worth attempting, not that it applies to every user — the per-user
     * decision is still made at issuance / recognition. The endpoint needs the API key, which the client sends with
     * every request if it is set with {@link Builder#apiKey(String)}. It returns 401 to an unidentified client.
     *
     * @param headers optional headers for the request
     * @return {@link Boolean#TRUE}/{@link Boolean#FALSE} for a definitive answer, or {@code null} if the
     * server could not be asked (transport error, or a server too old to have the endpoint) — see
     * {@link JSONParser#parseRememberDeviceCapability(String)}.
     */
    public Boolean getRememberDeviceCapability(Map<String, String> headers)
    {
        String response = runRequest(ENDPOINT_VALIDATE_CAPABILITIES, Collections.emptyMap(), headers, false, GET);
        return this.parser.parseRememberDeviceCapability(response);
    }

    /**
     * @see PrivacyIDEA#validateCheckWebAuthn(String, String, String, String, Map, Map)
     */
    public PIResponse validateCheckWebAuthn(String user, String transactionID, String signResponse, String origin)
    {
        return this.validateCheckWebAuthn(user, transactionID, signResponse, origin, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * Sends a request to /validate/check with the data required to authenticate a WebAuthn token.
     *
     * @param user                 username
     * @param transactionID        transaction ID
     * @param webAuthnSignResponse the WebAuthnSignResponse as returned from the browser
     * @param origin               server name that was used for
     * @param additionalParams     additional parameters for the request
     * @param headers              optional headers for the request
     * @return PIResponse or null if error
     */
    public PIResponse validateCheckWebAuthn(String user, String transactionID, String webAuthnSignResponse, String origin,
                                            Map<String, String> additionalParams, Map<String, String> headers)
    {
        // The sign response comes from the browser. If it is not a JSON object, nothing is sent.
        Map<String, String> wanParams = parser.parseWebAuthnSignResponse(webAuthnSignResponse);
        if (wanParams == null)
        {
            return null;
        }
        Map<String, String> params = new LinkedHashMap<>(additionalParams == null ? Collections.emptyMap() : additionalParams);
        // Standard validateCheck data
        params.put(USER, user);
        params.put(TRANSACTION_ID, transactionID);
        params.put(PASS, "");
        appendRealm(params);

        // Additional WebAuthn data
        params.putAll(wanParams);

        Map<String, String> hdrs = new LinkedHashMap<>();
        hdrs.put(HEADER_ORIGIN, origin);
        hdrs.putAll(headersOrEmpty(headers));

        PIRequestResult result = submitRequest(ENDPOINT_VALIDATE_CHECK, params, hdrs, false, POST);
        PIResponse piResponse = this.parser.parsePIResponse(result.body);
        if (piResponse != null)
        {
            // Capture the remember-device Set-Cookie the server issues on a successful auth (same as the
            // plain validateCheck path) — otherwise "remember this device" silently does nothing via WebAuthn.
            piResponse.setCookieHeaders = result.setCookies;
        }
        return piResponse;
    }

    /**
     * Request an unbound challenge from the server. Unbound means that any token that has the same type may answer the challenge.
     * In contrast, traditional challenges that were triggered for a user are bound to specific token by their serial.
     * Note: Currently on type "passkey" is supported by privacyIDEA.
     *
     * @param type type of the challenge
     * @return PIResponse or null if error
     */
    public PIResponse validateInitialize(String type)
    {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(TYPE, type);

        String response = runRequest(ENDPOINT_VALIDATE_INITIALIZE, params, Collections.emptyMap(), false, POST);
        return this.parser.parsePIResponse(response);
    }

    /**
     * Authenticate using a passkey. If successful, the response will contain the username.
     *
     * @param transactionID   transactionID
     * @param passkeyResponse the json serialized response from the authenticator. Is the same as a webauthnSignResponse.
     * @param origin          origin of the passkeyResponse, usually gotten from a browser
     * @param headers         optional headers for the request
     * @return PIResponse or null if error
     */
    public PIResponse validateCheckPasskey(String transactionID, String passkeyResponse, String origin, Map<String, String> headers)
    {
        return validateCheckPasskey(transactionID, passkeyResponse, origin, Collections.emptyMap(), headers);
    }

    /**
     * Authenticate a passkey (FIDO2) response, with extra request parameters — e.g.
     * {@code request_persistent_cookie=1} to issue a remember-device cookie when the passkey is used as a
     * second factor.
     *
     * @param transactionID    transaction ID
     * @param passkeyResponse  the passkey sign response from the browser
     * @param origin           the origin the browser used
     * @param additionalParams extra parameters to add to the request (may be empty)
     * @param headers          optional headers for the request
     * @return PIResponse or null on error
     */
    public PIResponse validateCheckPasskey(String transactionID, String passkeyResponse, String origin,
                                           Map<String, String> additionalParams, Map<String, String> headers)
    {
        // The passkey response comes from the browser. If it is not a JSON object, nothing is sent.
        Map<String, String> passkeyParams = parser.parseFIDO2AuthenticationResponse(passkeyResponse);
        if (passkeyParams == null)
        {
            return null;
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put(TRANSACTION_ID, transactionID);
        params.putAll(passkeyParams);
        if (additionalParams != null)
        {
            params.putAll(additionalParams);
        }

        Map<String, String> hdrs = new LinkedHashMap<>();
        hdrs.put(HEADER_ORIGIN, origin);
        hdrs.putAll(headersOrEmpty(headers));

        PIRequestResult result = submitRequest(ENDPOINT_VALIDATE_CHECK, params, hdrs, false, POST);
        PIResponse piResponse = this.parser.parsePIResponse(result.body);
        if (piResponse != null)
        {
            // Capture the remember-device Set-Cookie the server issues on a successful auth (same as the
            // plain validateCheck path) — otherwise "remember this device" silently does nothing via passkey.
            piResponse.setCookieHeaders = result.setCookies;
        }
        return piResponse;
    }

    /**
     * Complete a passkey registration via the endpoint /validate/check. This is the second step of the registration process that was
     * triggered by the enroll_via_multichallenge setting in privacyIDEA.
     *
     * @param transactionID        transactionID
     * @param serial               serial of the token
     * @param username             username
     * @param registrationResponse the registration data from the authenticator in json format
     * @param origin               origin of the registrationResponse, usually gotten from a browser
     * @param headers              optional headers for the request
     * @return PIResponse or null if error
     */
    public PIResponse validateCheckCompletePasskeyRegistration(String transactionID, String serial, String username,
                                                               String registrationResponse, String origin, Map<String, String> headers)
    {
        // The registration response comes from the browser. If it is not a JSON object, nothing is sent.
        Map<String, String> registrationParams = parser.parseFIDO2RegistrationResponse(registrationResponse);
        if (registrationParams == null)
        {
            return null;
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put(TRANSACTION_ID, transactionID);
        params.put(SERIAL, serial);
        params.put(USER, username);
        appendRealm(params);
        params.put(TYPE, TOKEN_TYPE_PASSKEY);
        params.putAll(registrationParams);

        Map<String, String> hdrs = new LinkedHashMap<>();
        hdrs.put(HEADER_ORIGIN, origin);
        hdrs.putAll(headersOrEmpty(headers));

        String response = runRequest(ENDPOINT_VALIDATE_CHECK, params, hdrs, false, POST);
        return this.parser.parsePIResponse(response);
    }

    /**
     * @see PrivacyIDEA#triggerChallenges(String, Map, Map)
     */
    public PIResponse triggerChallenges(String username)
    {
        return this.triggerChallenges(username, Collections.emptyMap(), Collections.emptyMap());
    }

    /**
     * Trigger all challenges for the given username. This requires a service account to be set.
     *
     * @param username         username to trigger challenges for
     * @param additionalParams additional parameters for the request
     * @param headers          optional headers for the request
     * @return the server response or null if error
     */
    public PIResponse triggerChallenges(String username, Map<String, String> additionalParams, Map<String, String> headers)
    {
        Objects.requireNonNull(username, "Username is required!");
        if (!serviceAccountAvailable())
        {
            log("No service account configured. Cannot trigger challenges");
            return null;
        }
        Map<String, String> headersCopy = new LinkedHashMap<>(headersOrEmpty(headers));
        Map<String, String> params = new LinkedHashMap<>(additionalParams == null ? Collections.emptyMap() : additionalParams);
        params.put(USER, username);
        appendRealm(params);

        String response = runRequest(ENDPOINT_TRIGGERCHALLENGE, params, headersCopy, true, POST);
        return this.parser.parsePIResponse(response);
    }

    /**
     * Poll for status of the given transaction ID once.
     *
     * @param transactionID transaction ID to poll for
     * @return the challenge status or "ChallengeStatus.none" if error
     */
    public ChallengeStatus pollTransaction(String transactionID)
    {
        Objects.requireNonNull(transactionID, "TransactionID is required!");

        Map<String, String> params = new LinkedHashMap<>();
        params.put(TRANSACTION_ID, transactionID);
        String response = runRequest(ENDPOINT_POLLTRANSACTION, params, Collections.emptyMap(), false, GET);
        PIResponse piresponse = this.parser.parsePIResponse(response);
        // On a transport failure/timeout the body is null/empty and parsePIResponse returns null; report
        // "none" as documented rather than dereferencing null.
        if (piresponse == null || piresponse.challengeStatus == null)
        {
            return ChallengeStatus.none;
        }
        return piresponse.challengeStatus;
    }

    /**
     * @see PrivacyIDEA#validateCheckCancelEnrollment(String, Map)
     */
    public PIResponse validateCheckCancelEnrollment(String transactionID)
    {
        return this.validateCheckCancelEnrollment(transactionID, Collections.emptyMap());
    }

    /**
     * Cancel enrollment via multichallenge.
     *
     * @param transactionID transaction ID
     * @param headers       optional headers for the request
     * @return PIResponse or null if error
     */
    public PIResponse validateCheckCancelEnrollment(String transactionID, Map<String, String> headers)
    {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(TRANSACTION_ID, transactionID);
        params.put(CANCEL_ENROLLMENT, "true");
        appendRealm(params);

        String response = runRequest(ENDPOINT_VALIDATE_CHECK, params, headers, false, POST);
        return this.parser.parsePIResponse(response);
    }

    /**
     * Get the service account parameters.
     *
     * @return map with username and password.
     */
    Map<String, String> serviceAccountParam()
    {
        Map<String, String> authTokenParams = new LinkedHashMap<>();
        authTokenParams.put(USERNAME, configuration.serviceAccountName);
        authTokenParams.put(PASSWORD, configuration.serviceAccountPass);

        if (configuration.serviceAccountRealm != null && !configuration.serviceAccountRealm.isEmpty())
        {
            authTokenParams.put(REALM, configuration.serviceAccountRealm);
        }
        else if (configuration.realm != null && !configuration.realm.isEmpty())
        {
            authTokenParams.put(REALM, configuration.realm);
        }
        return authTokenParams;
    }

    /**
     * Retrieve information about the users tokens. This requires a service account to be set.
     *
     * @param username username to get info for
     * @return possibly empty list of TokenInfo or null if failure
     */
    /**
     * @see PrivacyIDEA#getTokenInfo(String, Map)
     */
    public List<TokenInfo> getTokenInfo(String username)
    {
        return getTokenInfo(username, Collections.emptyMap());
    }

    /**
     * Get the list of the user's tokens via {@code GET /token} using the service account.
     *
     * @param username the user whose tokens to list
     * @param headers  request headers to forward (e.g. Accept-Language, forwarded client headers)
     * @return list of token info objects, or null if there is no service account or the request failed. An error
     * answer of privacyIDEA, for example a 401 because the service account login failed, also gives null.
     */
    public List<TokenInfo> getTokenInfo(String username, Map<String, String> headers)
    {
        Objects.requireNonNull(username);
        if (!serviceAccountAvailable())
        {
            error("Cannot retrieve token info without service account!");
            return null;
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put(USER, username);
        // Without the realm, privacyIDEA resolves the user in its default realm, which can be a different user.
        appendRealm(params);
        Map<String, String> hdrs = new LinkedHashMap<>(headers == null ? Collections.emptyMap() : headers);
        String response = runRequest(ENDPOINT_TOKEN, params, hdrs, true, GET);
        return parser.parseTokenInfoList(response);
    }

    /**
     * Enroll a new token of the specified type for the specified user.
     * This requires a service account to be set. Currently, only HOTP and TOTP type token are supported.
     *
     * @param username     username
     * @param typeToEnroll token type to enroll
     * @return RolloutInfo which contains all info for the token or null if error
     */
    public RolloutInfo tokenRollout(String username, String typeToEnroll)
    {
        if (!serviceAccountAvailable())
        {
            error("Cannot do rollout without service account!");
            return null;
        }

        Map<String, String> params = new LinkedHashMap<>();
        params.put(USER, username);
        // Without the realm, privacyIDEA enrolls the token for the user of the same name in its default realm
        appendRealm(params);
        params.put(TYPE, typeToEnroll);
        params.put(GENKEY, "1"); // Let the server generate the secret

        String response = runRequest(ENDPOINT_TOKEN_INIT, params, new LinkedHashMap<>(), true, POST);

        return parser.parseRolloutInfo(response);
    }

    /**
     * Init a new token of the specified type for the specified user.
     * This requires a service account to be set. Currently, only HOTP and TOTP type token are supported.
     *
     * @param username     username
     * @param typeToEnroll token type to enroll
     * @param otpKey       secret to import
     * @return RolloutInfo which contains all info for the token or null if error
     */
    public RolloutInfo tokenInit(String username, String typeToEnroll, String otpKey)
    {
        if (!serviceAccountAvailable())
        {
            error("Cannot do rollout without service account!");
            return null;
        }

        Map<String, String> params = new LinkedHashMap<>();
        params.put(USER, username);
        // Without the realm, privacyIDEA enrolls the token for the user of the same name in its default realm
        appendRealm(params);
        params.put(TYPE, typeToEnroll);
        params.put(OTPKEY, otpKey); // Import the secret

        String response = runRequest(ENDPOINT_TOKEN_INIT, params, new LinkedHashMap<>(), true, POST);

        return parser.parseRolloutInfo(response);
    }

    /**
     * Append the realm to the parameters if it is set.
     *
     * @param params parameters
     */
    private void appendRealm(Map<String, String> params)
    {
        if (configuration.realm != null && !configuration.realm.isEmpty())
        {
            params.put(REALM, configuration.realm);
        }
    }

    /**
     * @return the headers, or an empty map for null. The headers of a request are optional.
     */
    private static Map<String, String> headersOrEmpty(Map<String, String> headers)
    {
        return headers == null ? Collections.emptyMap() : headers;
    }

    /**
     * @return true if log messages go to a logger
     */
    boolean logEnabled()
    {
        return !configuration.disableLog && (this.log != null || this.simpleLog != null);
    }

    /**
     * The JWT of the service account and the time when it expires, on the clock of System.nanoTime().
     */
    private static final class JwtState
    {
        final String jwt;
        final long validUntilNanos;

        JwtState(String jwt, long validUntilNanos)
        {
            this.jwt = jwt;
            this.validUntilNanos = validUntilNanos;
        }
    }

    /**
     * Retrieve the JWT from the /auth endpoint and schedule the next retrieval.
     */
    private void retrieveJWT()
    {
        log("Getting new JWT with service account...");
        CountDownLatch latch = new CountDownLatch(1);
        this.jwtRetrievalLatch = latch;
        // Whatever happens, the next run is ALWAYS scheduled below, so a single failure (empty body, malformed /auth
        // response, non-numeric expiry) can never stop the refresh loop.
        long nextDelaySeconds = JWT_RETRY_MIN_SECONDS;
        try
        {
            long requestStart = System.nanoTime();
            String response = runRequest(ENDPOINT_AUTH, serviceAccountParam(), Collections.emptyMap(), false, POST);
            LinkedHashMap<String, String> jwtMap = (response == null) ? null : parser.getJWT(response);
            if (jwtMap != null && jwtMap.get(JWT) != null)
            {
                // The validity comes from the server clock, so a local clock that is ahead or behind changes nothing.
                // The local expiry counts from the start of the request, minus one second because the server sends
                // whole seconds. So it is never later than the real one.
                long validity = Long.parseLong(jwtMap.get(JWT_VALIDITY));
                this.jwtState = new JwtState(jwtMap.get(JWT), requestStart + TimeUnit.SECONDS.toNanos(validity - 1));
                nextDelaySeconds = nextRefreshSeconds(validity, System.nanoTime() - requestStart);
                jwtRetrySeconds = JWT_RETRY_MIN_SECONDS;
            }
            else
            {
                boolean refused = response != null && parser.isLoginRefused(response);
                nextDelaySeconds = retryDelaySeconds(refused);
                error("Failed to retrieve JWT: " + (refused ? "privacyIDEA refused the login of the service account."
                                                            : "empty or invalid /auth response.") +
                      " Retrying in " + nextDelaySeconds + " seconds.");
            }
        }
        catch (Exception e)
        {
            error("Failed to retrieve JWT: " + e.getMessage());
        }
        finally
        {
            latch.countDown();
        }
        try
        {
            this.scheduler.schedule(this::retrieveJWT, nextDelaySeconds, TimeUnit.SECONDS);
            log("Next JWT retrieval in " + nextDelaySeconds + " seconds.");
        }
        catch (RejectedExecutionException e)
        {
            // The scheduler has been shut down via close(); nothing more to schedule.
        }
    }

    /**
     * The wait after a failed retrieval of the JWT. Only a refused login makes the wait longer: after each refusal, the
     * next one waits twice as long. Any other failure waits JWT_RETRY_MIN_SECONDS, so the client gets a new JWT soon
     * after privacyIDEA is back. Only the scheduler thread calls this method.
     *
     * @param loginRefused true if privacyIDEA refused the login, for example for a wrong password
     * @return the wait until the next try, in seconds
     */
    long retryDelaySeconds(boolean loginRefused)
    {
        if (!loginRefused)
        {
            return JWT_RETRY_MIN_SECONDS;
        }
        long delay = jwtRetrySeconds;
        jwtRetrySeconds = nextRetrySeconds(jwtRetrySeconds);
        return delay;
    }

    /**
     * After each refused login, the wait for the next try doubles, up to JWT_RETRY_MAX_SECONDS.
     *
     * @param current the wait after the last refusal, in seconds
     * @return the wait after the next refusal, in seconds
     */
    static long nextRetrySeconds(long current)
    {
        return Math.min(current * 2, JWT_RETRY_MAX_SECONDS);
    }

    /**
     * The next refresh comes 60 seconds before the JWT expires. For a validity under 5 minutes, it comes at 80 % of the
     * validity, so that a short jwt_validity policy does not make the client log in every second.
     *
     * @param validity seconds from the server answer to the expiry of the JWT
     * @return seconds until the next refresh, at least 1
     */
    static long refreshDelaySeconds(long validity)
    {
        return Math.max(1, validity - Math.min(60, validity / 5));
    }

    /**
     * The wait from the end of the /auth request to the next refresh. The local expiry counts from the start of the
     * request, so the time of the request is subtracted from the refresh delay. Else a slow answer moves the refresh
     * after the expiry.
     *
     * @param validity     seconds from the server answer to the expiry of the JWT
     * @param elapsedNanos the time of the /auth request
     * @return seconds until the next refresh, at least 1
     */
    static long nextRefreshSeconds(long validity, long elapsedNanos)
    {
        // Rounded up, so that the refresh never comes later than the refresh delay after the start of the request
        long elapsedSeconds = (Math.max(0, elapsedNanos) + TimeUnit.SECONDS.toNanos(1) - 1) / TimeUnit.SECONDS.toNanos(1);
        return Math.max(1, refreshDelaySeconds(validity) - elapsedSeconds);
    }

    /**
     * Get the JWT from the /auth endpoint using the service account.
     *
     * @return JWT as string or null on error.
     */
    public String getJWT()
    {
        // Without a service account, the constructor starts no retrieval, so there is no latch and no JWT
        if (this.jwtRetrievalLatch == null)
        {
            return null;
        }
        // The refresh starts before the JWT expires. Until then, the current JWT is used, so a request does not wait for
        // the /auth request of the refresh.
        JwtState current = this.jwtState;
        if (current != null && System.nanoTime() - current.validUntilNanos < 0)
        {
            return current.jwt;
        }
        CountDownLatch latch = this.jwtRetrievalLatch;
        try
        {
            // No valid JWT: wait for the retrieval in flight, if there is one.
            latch.await();
        }
        catch (InterruptedException e)
        {
            Thread.currentThread().interrupt();
            error("Error while waiting for JWT retrieval: " + e.getMessage());
            return null;
        }
        // After a failed retrieval, this is the last JWT, also if it expired
        JwtState state = this.jwtState;
        return state == null ? null : state.jwt;
    }

    /**
     * @return true if a service account is available
     */
    public boolean serviceAccountAvailable()
    {
        return configuration.serviceAccountName != null && !configuration.serviceAccountName.isEmpty() &&
               configuration.serviceAccountPass != null && !configuration.serviceAccountPass.isEmpty();
    }

    /**
     * Run a request on the calling thread and return the body of the answer.
     *
     * @param path                  path to the endpoint of the privacyIDEA server
     * @param params                request parameters
     * @param headers               request headers
     * @param authorizationRequired whether an JWT for Authorization should be acquired prior to the request. Requires a service account.
     * @param method                http request method
     * @return response of the server as string or null
     */
    private String runRequest(String path, Map<String, String> params, Map<String, String> headers, boolean authorizationRequired,
                              String method)
    {
        return submitRequest(path, params, headers, authorizationRequired, method).body;
    }

    /**
     * Like {@link #runRequest} but returns the full result so callers can also read response metadata
     * (e.g. Set-Cookie headers) that the plain body string does not carry. Runs synchronously on the calling
     * thread; OkHttp's connection pool provides the concurrency, so many logins can be in flight at once.
     */
    private PIRequestResult submitRequest(String path, Map<String, String> params, Map<String, String> headers,
                                          boolean authorizationRequired, String method)
    {
        if (authorizationRequired)
        {
            // Wait for the JWT to be retrieved and add it to the header
            headers.put(PIConstants.HEADER_AUTHORIZATION, getJWT());
        }
        return this.endpoint.sendRequest(path, params, headers, method);
    }

    /**
     * @return the configuration of this instance
     */
    PIConfig configuration()
    {
        return configuration;
    }

    /**
     * @return list of endpoints for which the response is not printed
     */
    public List<String> logExcludedEndpoints()
    {
        return this.logExcludedEndpoints;
    }

    /**
     * @param list list of endpoints for which the response should not be printed
     */
    public void logExcludedEndpoints(List<String> list)
    {
        this.logExcludedEndpoints = list;
    }

    /**
     * Pass the message to the appropriate logger implementation.
     *
     * @param message message to log.
     */
    void error(String message)
    {
        if (!configuration.disableLog)
        {
            if (this.log != null)
            {
                this.log.error(message);
            }
            else if (this.simpleLog != null)
            {
                this.simpleLog.piLog(message);
            }
            else
            {
                System.err.println(message);
            }
        }
    }

    /**
     * Pass the error to the appropriate logger implementation.
     *
     * @param e error to log.
     */
    void error(Throwable e)
    {
        if (!configuration.disableLog)
        {
            if (this.log != null)
            {
                this.log.error(e);
            }
            else if (this.simpleLog != null)
            {
                this.simpleLog.piLog(e.getMessage());
            }
            else
            {
                System.err.println(e.getLocalizedMessage());
            }
        }
    }

    /**
     * Pass the message to the appropriate logger implementation.
     *
     * @param message message to log.
     */
    void log(String message)
    {
        if (!configuration.disableLog)
        {
            if (this.log != null)
            {
                this.log.log(message);
            }
            else if (this.simpleLog != null)
            {
                this.simpleLog.piLog(message);
            }
        }
    }

    /**
     * Pass the error to the appropriate logger implementation.
     *
     * @param e error to log.
     */
    void log(Throwable e)
    {
        if (!configuration.disableLog)
        {
            if (this.log != null)
            {
                this.log.log(e);
            }
            else if (this.simpleLog != null)
            {
                this.simpleLog.piLog(e.getMessage());
            }
        }
    }

    @Override
    public void close() throws IOException
    {
        this.scheduler.shutdownNow();
        // Release the OkHttp resources too (dispatcher executor + pooled connections), otherwise repeated
        // create/close cycles leak them until idle-eviction/GC.
        this.endpoint.close();
    }

    /**
     * Get a new Builder to create a PrivacyIDEA instance.
     *
     * @param serverURL url of the privacyIDEA server.
     * @param userAgent userAgent of the plugin using the java-client.
     * @return Builder
     */
    public static Builder newBuilder(String serverURL, String userAgent)
    {
        return new Builder(serverURL, userAgent);
    }

    /**
     * Builder class to create a PrivacyIDEA instance.
     */
    public static class Builder
    {
        private final String serverURL;
        private final String userAgent;
        private String realm = "";
        private boolean verifySSL = true;
        private String serviceAccountName = "";
        private String serviceAccountPass = "";
        private String serviceAccountRealm = "";
        private String apiKey = "";
        private IPILogger logger = null;
        private boolean disableLog = false;
        private IPISimpleLogger simpleLogBridge = null;
        private int httpTimeoutMs = 10000;
        private String proxyHost = "";
        private int proxyPort = 0;

        /**
         * @param serverURL the server URL is mandatory to communicate with privacyIDEA. Surrounding whitespace is removed.
         * @param userAgent the user agent that should be used in the http requests. Should refer to the plugin, something like "privacyIDEA-Keycloak"
         */
        private Builder(String serverURL, String userAgent)
        {
            this.userAgent = userAgent;
            this.serverURL = serverURL == null ? null : serverURL.trim();
        }

        /**
         * Set a logger, which will receive log and error/throwable messages to be passed to the plugins log/error output.
         * This implementation takes precedence over the IPISimpleLogger if both are set.
         *
         * @param logger ILoggerBridge implementation
         * @return Builder
         */
        public Builder logger(IPILogger logger)
        {
            this.logger = logger;
            return this;
        }

        /**
         * Set a simpler logger implementation, which logs all messages as Strings.
         * The IPILogger takes precedence over this if both are set.
         *
         * @param simpleLog IPISimpleLogger implementation
         * @return Builder
         */
        public Builder simpleLogger(IPISimpleLogger simpleLog)
        {
            this.simpleLogBridge = simpleLog;
            return this;
        }

        /**
         * Set a realm that is sent with every request that names a user, and with the cancel of an enrollment.
         *
         * @param realm realm
         * @return Builder
         */
        public Builder realm(String realm)
        {
            this.realm = realm;
            return this;
        }

        /**
         * Set whether to verify the peer when connecting.
         * It is not recommended to set this to false in productive environments.
         *
         * @param verifySSL boolean
         * @return Builder
         */
        public Builder verifySSL(boolean verifySSL)
        {
            this.verifySSL = verifySSL;
            return this;
        }

        /**
         * Set a service account, which can be used to trigger challenges etc.
         *
         * @param serviceAccountName account name
         * @param serviceAccountPass account password
         * @return Builder
         */
        public Builder serviceAccount(String serviceAccountName, String serviceAccountPass)
        {
            this.serviceAccountName = serviceAccountName;
            this.serviceAccountPass = serviceAccountPass;
            return this;
        }

        /**
         * Set the realm for the service account if the account is found in a separate realm from the realm set in {@link Builder#realm(String)}.
         *
         * @param serviceAccountRealm realm of the service account
         * @return Builder
         */
        public Builder serviceRealm(String serviceAccountRealm)
        {
            this.serviceAccountRealm = serviceAccountRealm;
            return this;
        }

        /**
         * Set the API key of the API client that was created for this integration in privacyIDEA. The key is sent in the
         * X-API-Key header with every request, including the service account login. If a single request already has an
         * X-API-Key header, that header is sent instead. Leading and trailing whitespace is removed.
         *
         * @param apiKey API key, for example pi_&lt;key_id&gt;_&lt;secret&gt;. Null or blank sends no key.
         * @return Builder
         */
        public Builder apiKey(String apiKey)
        {
            this.apiKey = apiKey == null ? "" : apiKey.trim();
            return this;
        }

        /**
         * Disable logging completely regardless of any set loggers.
         *
         * @return Builder
         */
        public Builder disableLog()
        {
            this.disableLog = true;
            return this;
        }

        /**
         * Set the timeout for http requests in milliseconds. It must be at least 1, because OkHttp reads 0 as "no timeout".
         *
         * @param httpTimeoutMs timeout in milliseconds
         * @return Builder
         */
        public Builder httpTimeoutMs(int httpTimeoutMs)
        {
            this.httpTimeoutMs = httpTimeoutMs;
            return this;
        }

        /**
         * Set the proxy for the http requests. A null or blank host means no proxy.
         *
         * @param proxyHost proxy host
         * @param proxyPort proxy port, from 1 to 65535 if a host is set
         * @return Builder
         */
        public Builder proxy(String proxyHost, int proxyPort)
        {
            this.proxyHost = proxyHost;
            this.proxyPort = proxyPort;
            return this;
        }

        /**
         * Build the PrivacyIDEA instance with the set parameters.
         * If a service account is set, the JWT retrieval is done immediately.
         *
         * @return PrivacyIDEA instance
         */
        public PrivacyIDEA build()
        {
            // Fail fast on a missing server URL rather than letting every later request silently fail when
            // HttpUrl.parse("null/validate/check") returns null.
            if (serverURL == null || serverURL.isEmpty())
            {
                throw new IllegalArgumentException("serverURL must not be null or empty");
            }
            // Every request goes to the server URL followed by an endpoint. If the URL is not an http or https URL, for
            // example because the scheme is missing, every request fails. After a query or a fragment, the endpoint is
            // part of that and not of the path, so every request goes to the wrong path. The URL alone is parsed, because
            // OkHttp reads "https://" + "/validate/check" as the host "validate". The message does not contain the URL,
            // which can contain a user name and a password.
            HttpUrl parsedServerURL = HttpUrl.parse(serverURL);
            if (parsedServerURL == null || parsedServerURL.encodedQuery() != null || parsedServerURL.encodedFragment() != null)
            {
                throw new IllegalArgumentException("serverURL must be an http or https URL without a query or a fragment, " +
                                                   "for example https://privacyidea.example.com");
            }
            if (userAgent == null || userAgent.trim().isEmpty())
            {
                throw new IllegalArgumentException("userAgent must not be null or empty");
            }
            // OkHttp refuses such a header value on every request. The message does not contain the key.
            if (!apiKey.chars().allMatch(c -> c > 0x20 && c < 0x7f))
            {
                throw new IllegalArgumentException("apiKey must contain only visible ASCII characters");
            }
            // OkHttp reads 0 as no timeout, so a login could wait forever, and it throws for a negative value
            if (httpTimeoutMs < 1)
            {
                throw new IllegalArgumentException("httpTimeoutMs must be at least 1");
            }
            String proxy = proxyHost == null ? "" : proxyHost.trim();
            if (!proxy.isEmpty() && (proxyPort < 1 || proxyPort > 65535))
            {
                throw new IllegalArgumentException("proxyPort must be from 1 to 65535");
            }
            PIConfig configuration = new PIConfig(serverURL, userAgent);
            configuration.realm = realm;
            configuration.verifySSL = verifySSL;
            configuration.serviceAccountName = serviceAccountName;
            configuration.serviceAccountPass = serviceAccountPass;
            configuration.serviceAccountRealm = serviceAccountRealm;
            configuration.apiKey = apiKey;
            configuration.disableLog = disableLog;
            configuration.httpTimeoutMs = httpTimeoutMs;
            configuration.setProxy(proxy, proxyPort);
            return new PrivacyIDEA(configuration, logger, simpleLogBridge);
        }
    }
}