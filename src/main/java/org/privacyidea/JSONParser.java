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

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSyntaxException;
import java.util.ArrayList;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.privacyidea.PIConstants.ASSERTIONCLIENTEXTENSIONS;
import static org.privacyidea.PIConstants.ATTESTATION_OBJECT;
import static org.privacyidea.PIConstants.ATTRIBUTES;
import static org.privacyidea.PIConstants.AUTHENTICATION;
import static org.privacyidea.PIConstants.AUTHENTICATORDATA;
import static org.privacyidea.PIConstants.AUTHENTICATOR_ATTACHMENT;
import static org.privacyidea.PIConstants.AUTHENTICATOR_DATA;
import static org.privacyidea.PIConstants.CHALLENGE_STATUS;
import static org.privacyidea.PIConstants.CLIENT_ERROR_CODE;
import static org.privacyidea.PIConstants.CLIENTDATA;
import static org.privacyidea.PIConstants.CLIENTDATAJSON;
import static org.privacyidea.PIConstants.CLIENT_MODE;
import static org.privacyidea.PIConstants.CODE;
import static org.privacyidea.PIConstants.CREDENTIALID;
import static org.privacyidea.PIConstants.CREDENTIAL_ID;
import static org.privacyidea.PIConstants.DETAIL;
import static org.privacyidea.PIConstants.ERROR;
import static org.privacyidea.PIConstants.EXP;
import static org.privacyidea.PIConstants.ID;
import static org.privacyidea.PIConstants.IMAGE;
import static org.privacyidea.PIConstants.INFO;
import static org.privacyidea.PIConstants.JSONRPC;
import static org.privacyidea.PIConstants.JWT;
import static org.privacyidea.PIConstants.JWT_EXPIRATION_TIME;
import static org.privacyidea.PIConstants.JWT_VALIDITY;
import static org.privacyidea.PIConstants.LINK;
import static org.privacyidea.PIConstants.MAXFAIL;
import static org.privacyidea.PIConstants.MESSAGE;
import static org.privacyidea.PIConstants.MESSAGES;
import static org.privacyidea.PIConstants.MULTI_CHALLENGE;
import static org.privacyidea.PIConstants.OTPLEN;
import static org.privacyidea.PIConstants.PASSKEY;
import static org.privacyidea.PIConstants.PASSKEY_REGISTRATION;
import static org.privacyidea.PIConstants.PREFERRED_CLIENT_MODE;
import static org.privacyidea.PIConstants.RAW_ID;
import static org.privacyidea.PIConstants.REALMS;
import static org.privacyidea.PIConstants.RESULT;
import static org.privacyidea.PIConstants.SERIAL;
import static org.privacyidea.PIConstants.SIGNATURE;
import static org.privacyidea.PIConstants.SIGNATUREDATA;
import static org.privacyidea.PIConstants.STATUS;
import static org.privacyidea.PIConstants.TIME;
import static org.privacyidea.PIConstants.TOKEN;
import static org.privacyidea.PIConstants.TOKENS;
import static org.privacyidea.PIConstants.TOKEN_TYPE_PASSKEY;
import static org.privacyidea.PIConstants.TOKEN_TYPE_WEBAUTHN;
import static org.privacyidea.PIConstants.TRANSACTION_ID;
import static org.privacyidea.PIConstants.TYPE;
import static org.privacyidea.PIConstants.USERHANDLE;
import static org.privacyidea.PIConstants.USERNAME;
import static org.privacyidea.PIConstants.VALUE;
import static org.privacyidea.PIConstants.VERSION_NUMBER;

public class JSONParser
{
    // The error of privacyIDEA for a request without a valid API key (AUTHENTICATE_AUTH_HEADER)
    private static final int ERROR_CODE_NO_API_CLIENT = 4033;
    // The codes of the AuthError of privacyIDEA: AUTHENTICATE, AUTHENTICATE_WRONG_CREDENTIALS, ..._MISSING_USERNAME,
    // ..._AUTH_HEADER, ..._DECODING_ERROR, ..._TOKEN_EXPIRED, ..._MISSING_RIGHT and ..._ILLEGAL_METHOD
    private static final Set<Integer> LOGIN_REFUSED_CODES = Set.of(403, 4031, 4032, 4033, 4304, 4305, 4306, 4307);
    private final PrivacyIDEA privacyIDEA;

    public JSONParser(PrivacyIDEA privacyIDEA)
    {
        this.privacyIDEA = privacyIDEA;
    }

    // Fields of a privacyIDEA answer whose values can contain a secret, so the log shows them as <hidden>. An enrollment
    // answer of /validate/check (enroll_via_multichallenge) has the otpauth URL with the seed in link, the same URL as a
    // QR code in image, and for push the enrollment credential in both. /token/init has googleurl, oath, otpkey, pushurl.
    private static final Set<String> SECRET_FIELDS = Set.of("link", "image", "img", "googleurl", "oath", "oathurl", "otpkey",
                                                            "pushurl", "enrollment_credential");

    /**
     * Format a json string with indentation. A body that is not a JSON object is returned as it is.
     *
     * @param json json string
     * @return formatted json string
     */
    public String formatJson(String json)
    {
        if (json == null || json.isEmpty())
        {
            return "";
        }
        JsonObject obj = parseObject(json);
        return obj == null ? json : new GsonBuilder().setPrettyPrinting().create().toJson(obj);
    }

    /**
     * Format a server answer for the log. The values of fields that can contain a secret are replaced with
     * "&lt;hidden&gt;", so the log shows that they are there. A body that is not a JSON object is logged without control
     * characters. This method never throws.
     *
     * @param body body of a server answer
     * @return text for the log
     */
    String formatJsonForLog(String body)
    {
        if (body == null || body.isEmpty())
        {
            return "";
        }
        JsonObject obj = parseObject(body);
        if (obj == null)
        {
            return Endpoint.sanitizeForLog(body);
        }
        return new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(hideSecrets(obj));
    }

    private static JsonElement hideSecrets(JsonElement element)
    {
        if (element.isJsonObject())
        {
            JsonObject masked = new JsonObject();
            for (Map.Entry<String, JsonElement> entry : element.getAsJsonObject().entrySet())
            {
                JsonElement value = entry.getValue();
                boolean empty = value.isJsonNull() || (value.isJsonPrimitive() && value.getAsString().isEmpty());
                boolean secret = SECRET_FIELDS.contains(entry.getKey()) && !empty;
                masked.add(entry.getKey(), secret ? new JsonPrimitive("<hidden>") : hideSecrets(value));
            }
            return masked;
        }
        if (element.isJsonArray())
        {
            JsonArray masked = new JsonArray();
            element.getAsJsonArray().forEach(e -> masked.add(hideSecrets(e)));
            return masked;
        }
        return element;
    }

    /**
     * @return the JSON object in the text, or null if the text is not a JSON object. Never throws.
     */
    private static JsonObject parseObject(String json)
    {
        if (json == null)
        {
            return null;
        }
        try
        {
            JsonElement element = JsonParser.parseString(json);
            return element.isJsonObject() ? element.getAsJsonObject() : null;
        }
        catch (RuntimeException e)
        {
            return null;
        }
    }

    /**
     * Extract the auth token from the response of the server.
     *
     * @param serverResponse response of the server
     * @return the AuthToken obj or null if error
     */
    LinkedHashMap<String, String> getJWT(String serverResponse)
    {
        if (serverResponse != null && !serverResponse.isEmpty())
        {
            try
            {
                // parseString is inside the try: a non-JSON /auth body (e.g. an HTML 5xx/proxy page) throws
                // JsonSyntaxException, which must be caught here so the method honours its "null on error"
                // contract instead of propagating.
                JsonObject obj = JsonParser.parseString(serverResponse).getAsJsonObject();
                JsonObject result = obj.getAsJsonObject(RESULT);
                JsonElement errElem = result == null ? null : result.get(ERROR);
                if (errElem != null && errElem.isJsonObject())
                {
                    // For example a wrong password of the service account. Code and message contain no secret.
                    JsonObject errObj = errElem.getAsJsonObject();
                    privacyIDEA.error("The service account login failed: " + getInt(errObj, CODE) + " "
                                      + Endpoint.sanitizeForLog(getString(errObj, MESSAGE)));
                    return null;
                }
                String jwt = result.getAsJsonObject(VALUE).getAsJsonPrimitive(TOKEN).getAsString();
                var parts = jwt.split("\\.");
                // A JWT is base64url encoded, without padding
                String dec = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);

                // Extract the expiration date from the token (epoch seconds -> long, so it is 2038-safe). The validity
                // uses the time of the server in the same answer, so it does not depend on the local clock.
                long responseTime = obj.getAsJsonPrimitive(TIME).getAsLong();
                long expirationTime = JsonParser.parseString(dec).getAsJsonObject().getAsJsonPrimitive(EXP).getAsLong();
                long validity = expirationTime - responseTime;
                if (validity <= 0)
                {
                    privacyIDEA.error("The JWT of the service account expired before the server sent it.");
                    return null;
                }
                privacyIDEA.log("JWT Validity: " + validity + " seconds. Token expires at: " + new Date(expirationTime * 1000L));

                return new LinkedHashMap<>(Map.of(JWT, jwt, JWT_EXPIRATION_TIME, String.valueOf(expirationTime),
                                                  JWT_VALIDITY, String.valueOf(validity)));
            }
            catch (Exception e)
            {
                // Never log the raw /auth body here — it contains the bearer JWT.
                privacyIDEA.error("JWT token extraction failed: " + e);
            }
        }
        else
        {
            privacyIDEA.error("/auth response was empty or null!");
        }
        return null;
    }

    /**
     * Parse the response of the server into a PIResponse object.
     *
     * @param serverResponse response of the server
     * @return PIResponse or null if input is empty
     */
    public PIResponse parsePIResponse(String serverResponse)
    {
        if (serverResponse == null || serverResponse.isEmpty())
        {
            return null;
        }

        PIResponse response = new PIResponse();
        response.rawMessage = serverResponse;

        JsonObject obj;
        try
        {
            obj = JsonParser.parseString(serverResponse).getAsJsonObject();
        }
        catch (JsonSyntaxException | IllegalStateException e)
        {
            // The body is not a privacyIDEA JSON object — typically an HTML/plain error page from a 5xx
            // (e.g. a server-side DB error) or a proxy. Return a response carrying an error so callers can
            // surface a failure instead of treating an empty response as "no challenge / not successful"
            // and silently reloading. The raw body stays in response.rawMessage for logging/debugging.
            privacyIDEA.error(e);
            response.error = new PIError(CLIENT_ERROR_CODE, "The privacyIDEA server returned an unexpected response.");
            return response;
        }

        // Guard the whole structural walk: a present-but-wrong-typed nested field (e.g. result as a string,
        // a primitive inside multi_challenge) makes Gson's typed accessors throw. Rather than let that
        // propagate to the caller as an uncaught RuntimeException, surface it as the same synthetic error a
        // non-JSON body produces, so callers uniformly see "unexpected server response".
        try
        {
        response.id = getInt(obj, ID);
        response.piVersion = getString(obj, VERSION_NUMBER);
        response.signature = getString(obj, SIGNATURE);
        response.jsonRPCVersion = getString(obj, JSONRPC);

        JsonObject result = obj.getAsJsonObject(RESULT);
        if (result != null)
        {
            String r = getString(result, AUTHENTICATION);
            for (AuthenticationStatus as : AuthenticationStatus.values())
            {
                if (as.toString().equals(r))
                {
                    response.authentication = as;
                }
            }
            response.status = getBoolean(result, STATUS);
            response.value = getBoolean(result, VALUE);

            JsonElement errElem = result.get(ERROR);
            if (errElem != null && !errElem.isJsonNull())
            {
                JsonObject errObj = result.getAsJsonObject(ERROR);
                response.error = new PIError(getInt(errObj, CODE), getString(errObj, MESSAGE));
                return response;
            }
        }

        JsonElement detailElem = obj.get(DETAIL);
        if (detailElem != null && !detailElem.isJsonNull())
        {
            JsonObject detail = obj.getAsJsonObject(DETAIL);

            // Translate some preferred client mode names
            String modeFromResponse = getString(detail, PREFERRED_CLIENT_MODE);
            if ("poll".equals(modeFromResponse))
            {
                response.preferredClientMode = "push";
            }
            else if ("interactive".equals(modeFromResponse))
            {
                response.preferredClientMode = "otp";
            }
            else
            {
                response.preferredClientMode = modeFromResponse;
            }
            response.message = getString(detail, MESSAGE);
            response.username = getString(detail, USERNAME);
            response.image = getString(detail, IMAGE);
            response.serial = getString(detail, SERIAL);
            response.transactionID = getString(detail, TRANSACTION_ID);
            response.type = getString(detail, TYPE);
            response.otpLength = getInt(detail, OTPLEN);
            response.isEnrollViaMultichallenge = getBoolean(detail, "enroll_via_multichallenge");
            response.isEnrollViaMultichallengeOptional = getBoolean(detail, "enroll_via_multichallenge_optional");
            response.rememberedDevice = getBoolean(detail, "remembered_device");
            // The enrollment link can be in the detail or in one of the
            JsonObject passkeyChallenge = detail.getAsJsonObject(PASSKEY);
            if (passkeyChallenge != null && !passkeyChallenge.isJsonNull())
            {
                response.passkeyChallenge = passkeyChallenge.toString();
                response.passkeyMessage = getString(passkeyChallenge, MESSAGE);
                // The passkey challenge can contain a transaction id, use that if none was set prior
                // This will happen if the passkey challenge was requested via /validate/initialize
                if (response.transactionID == null || response.transactionID.isEmpty())
                {
                    response.transactionID = getString(passkeyChallenge, TRANSACTION_ID);
                }
            }
            String r = getString(detail, CHALLENGE_STATUS);
            for (ChallengeStatus cs : ChallengeStatus.values())
            {
                if (cs.toString().equals(r))
                {
                    response.challengeStatus = cs;
                }
            }

            JsonArray arrMessages = detail.getAsJsonArray(MESSAGES);
            if (arrMessages != null)
            {
                arrMessages.forEach(val ->
                                    {
                                        // Only add scalar entries; a JSON null (JsonNull) or object element
                                        // would make getAsString() throw UnsupportedOperationException.
                                        if (val != null && val.isJsonPrimitive())
                                        {
                                            response.messages.add(val.getAsString());
                                        }
                                    });
            }

            // Multichallenge
            JsonArray arrChallenges = detail.getAsJsonArray(MULTI_CHALLENGE);
            if (arrChallenges != null)
            {
                List<String> webauthnSignRequests = new ArrayList<>();
                for (int i = 0; i < arrChallenges.size(); i++)
                {
                    JsonObject challenge = arrChallenges.get(i).getAsJsonObject();
                    String serial = getString(challenge, SERIAL);
                    String message = getString(challenge, MESSAGE);
                    String clientMode = getString(challenge, CLIENT_MODE);
                    String image = getString(challenge, IMAGE);

                    String transactionID = getString(challenge, TRANSACTION_ID);
                    String type = getString(challenge, TYPE);

                    String link = getString(challenge, LINK);
                    if (response.enrollmentLink == null || response.enrollmentLink.isEmpty())
                    {
                        response.enrollmentLink = link;
                    }
                    if (challenge.has(PASSKEY_REGISTRATION))
                    {
                        // A registration is not a challenge to answer. It is neither a passkey login nor an OTP
                        // challenge, so it does not go to passkeyChallenge or multiChallenge.
                        response.passkeyRegistration = challenge.get(PASSKEY_REGISTRATION).toString();
                        continue;
                    }

                    if (TOKEN_TYPE_WEBAUTHN.equals(type))
                    {
                        String webauthnSignRequest = getItemFromAttributes(challenge);
                        response.webAuthnTransactionId = transactionID;
                        if (webauthnSignRequest != null && !webauthnSignRequest.isEmpty())
                        {
                            webauthnSignRequests.add(webauthnSignRequest);
                        }
                    }
                    else if (TOKEN_TYPE_PASSKEY.equals(type))
                    {
                        // Do not overwrite a passkey challenge already extracted from detail.passkey (which
                        // also carries its message/transaction id); only fill it in if still empty.
                        if (response.passkeyChallenge == null || response.passkeyChallenge.isEmpty())
                        {
                            response.passkeyChallenge = challenge.toString();
                        }
                    }
                    else
                    {
                        response.multiChallenge.add(new Challenge(serial, message, clientMode, image, transactionID, type));
                    }
                }
                if (!webauthnSignRequests.isEmpty())
                {
                    response.webAuthnSignRequest = mergeWebAuthnSignRequest(webauthnSignRequests);
                }
            }
        }
        }
        catch (RuntimeException e)
        {
            privacyIDEA.error(e);
            response.error = new PIError(CLIENT_ERROR_CODE, "The privacyIDEA server returned an unexpected response.");
            // A response with an error never reports a success
            response.value = false;
            response.authentication = AuthenticationStatus.NONE;
        }
        return response;
    }

    String mergeWebAuthnSignRequest(List<String> webAuthnSignRequests) throws JsonSyntaxException
    {
        String first = webAuthnSignRequests.get(0);
        //webAuthnSignRequests.remove(0);

        List<JsonArray> extracted = new ArrayList<>();
        for (String signRequest : webAuthnSignRequests)
        {
            JsonObject obj = JsonParser.parseString(signRequest).getAsJsonObject();
            JsonArray ac = obj.getAsJsonArray("allowCredentials");
            if (ac != null)
            {
                extracted.add(ac);
            }
        }

        JsonObject signRequest = JsonParser.parseString(first).getAsJsonObject();
        JsonArray allowCredentials = new JsonArray();
        extracted.forEach(allowCredentials::addAll);

        signRequest.add("allowCredentials", allowCredentials);

        return signRequest.toString();
    }

    private String getItemFromAttributes(JsonObject jsonObject)
    {
        String ret = "";
        JsonElement attributeElement = jsonObject.get(ATTRIBUTES);
        if (attributeElement != null && !attributeElement.isJsonNull())
        {
            JsonElement requestElement = attributeElement.getAsJsonObject().get(PIConstants.WEBAUTHN_SIGN_REQUEST);
            if (requestElement != null && !requestElement.isJsonNull())
            {
                ret = requestElement.toString();
            }
        }
        return ret;
    }

    /**
     * Parse the response of the /token endpoint into a list of objects.
     *
     * @param serverResponse response of the server.
     * @return list of token info objects, or null if the answer is not a successful token list. An error answer, for
     * example a 401 of an expired JWT, gives null, so that it does not look like a user without tokens.
     */
    List<TokenInfo> parseTokenInfoList(String serverResponse)
    {
        JsonObject object = parseObject(serverResponse);
        if (object == null)
        {
            if (serverResponse != null && !serverResponse.isEmpty())
            {
                privacyIDEA.error("The token list from privacyIDEA is not a JSON object.");
            }
            return null;
        }
        try
        {
            JsonObject result = object.getAsJsonObject(RESULT);
            JsonObject value = result == null || !getBoolean(result, STATUS) ? null : result.getAsJsonObject(VALUE);
            JsonArray tokens = value == null ? null : value.getAsJsonArray(TOKENS);
            if (tokens == null)
            {
                privacyIDEA.error("privacyIDEA sent no token list: " + Endpoint.sanitizeForLog(errorText(result)));
                return null;
            }
            List<TokenInfo> infos = new ArrayList<>();
            tokens.forEach(jsonValue -> infos.add(parseSingleTokenInfo(jsonValue.toString())));
            return infos;
        }
        catch (RuntimeException e)
        {
            // A wrongly-typed result/value/tokens node
            privacyIDEA.error("The token list from privacyIDEA has an unexpected format.");
            return null;
        }
    }

    /**
     * @return code and message of the error in the result, or a fixed text if there is none
     */
    private String errorText(JsonObject result)
    {
        JsonElement errElem = result == null ? null : result.get(ERROR);
        if (errElem != null && errElem.isJsonObject())
        {
            return getInt(errElem.getAsJsonObject(), CODE) + " " + getString(errElem.getAsJsonObject(), MESSAGE);
        }
        return "no error in the answer";
    }

    /**
     * Parse the info of a single token into an object.
     *
     * @param json json array element as string
     * @return TokenInfo object, might be null object is json is empty
     */
    private TokenInfo parseSingleTokenInfo(String json)
    {
        TokenInfo info = new TokenInfo();
        if (json == null || json.isEmpty())
        {
            return info;
        }

        info.rawJson = json;

        JsonObject obj;
        try
        {
            obj = JsonParser.parseString(json).getAsJsonObject();
        }
        catch (JsonSyntaxException e)
        {
            privacyIDEA.error(e);
            return info;
        }

        // Guard the field walk: a single token whose nested members (info/realms) arrive with an unexpected
        // JSON type must not abort the whole list parse in parseTokenInfoList — return the partial token.
        try
        {
        info.active = getBoolean(obj, "active");
        info.count = getInt(obj, "count");
        info.countWindow = getInt(obj, "count_window");
        info.description = getString(obj, "description");
        info.failCount = getInt(obj, "failcount");
        info.id = getInt(obj, ID);
        info.locked = getBoolean(obj, "locked");
        info.maxFail = getInt(obj, MAXFAIL);
        info.otpLen = getInt(obj, OTPLEN);
        info.resolver = getString(obj, "resolver");
        info.revoked = getBoolean(obj, "revoked");
        info.rolloutState = getString(obj, "rollout_state");
        info.serial = getString(obj, SERIAL);
        info.image = getString(obj, IMAGE);
        info.syncWindow = getInt(obj, "sync_window");
        info.tokenType = getString(obj, "tokentype");
        info.userEditable = getBoolean(obj, "user_editable");
        info.userID = getString(obj, "user_id");
        info.userRealm = getString(obj, "user_realm");
        info.username = getString(obj, USERNAME);

        JsonObject joInfo = obj.getAsJsonObject(INFO);
        if (joInfo != null)
        {
            joInfo.entrySet().forEach(entry ->
                                      {
                                          JsonElement value = entry.getValue();
                                          if (entry.getKey() != null && value != null && !value.isJsonNull())
                                          {
                                              // getAsString() only works on primitives (and throws on
                                              // objects/arrays); stringify anything else so one oddly-shaped
                                              // info value cannot break the whole token-list parse.
                                              info.info.put(entry.getKey(),
                                                            value.isJsonPrimitive() ? value.getAsString() : value.toString());
                                          }
                                      });
        }

        JsonArray arrRealms = obj.getAsJsonArray(REALMS);
        if (arrRealms != null)
        {
            arrRealms.forEach(val ->
                              {
                                  if (val != null && val.isJsonPrimitive())
                                  {
                                      info.realms.add(val.getAsString());
                                  }
                              });
        }
        }
        catch (RuntimeException e)
        {
            privacyIDEA.error(e);
        }
        return info;
    }

    /**
     * Parse the response of /token/init into an object.
     *
     * @param serverResponse response of /token/init
     * @return RolloutInfo object, might be null object if response is empty
     */
    RolloutInfo parseRolloutInfo(String serverResponse)
    {
        RolloutInfo rInfo = new RolloutInfo();
        rInfo.raw = serverResponse;
        rInfo.googleurl = new RolloutInfo.GoogleURL();
        rInfo.oathurl = new RolloutInfo.OATHURL();
        rInfo.otpkey = new RolloutInfo.OTPKey();

        if (serverResponse == null || serverResponse.isEmpty())
        {
            return rInfo;
        }

        JsonObject obj;
        try
        {
            obj = JsonParser.parseString(serverResponse).getAsJsonObject();

            JsonObject result = obj.getAsJsonObject(RESULT);
            if (result != null)
            {
                JsonElement errElem = result.get(ERROR);
                if (errElem != null && !errElem.isJsonNull())
                {
                    JsonObject errObj = result.getAsJsonObject(ERROR);
                    rInfo.error = new PIError(getInt(errObj, CODE), getString(errObj, MESSAGE));
                    return rInfo;
                }
            }

            JsonObject detail = obj.getAsJsonObject("detail");
            if (detail != null)
            {
                JsonObject google = detail.getAsJsonObject("googleurl");
                if (google != null)
                {
                    rInfo.googleurl.description = getString(google, "description");
                    rInfo.googleurl.img = getString(google, "img");
                    rInfo.googleurl.value = getString(google, "value");
                }

                JsonObject oath = detail.getAsJsonObject("oath");
                if (oath != null)
                {
                    rInfo.oathurl.description = getString(oath, "description");
                    rInfo.oathurl.img = getString(oath, "img");
                    rInfo.oathurl.value = getString(oath, "value");
                }

                JsonObject otp = detail.getAsJsonObject("otpkey");
                if (otp != null)
                {
                    rInfo.otpkey.description = getString(otp, "description");
                    rInfo.otpkey.img = getString(otp, "img");
                    rInfo.otpkey.value = getString(otp, "value");
                    rInfo.otpkey.value_b32 = getString(otp, "value_b32");
                }

                rInfo.serial = getString(detail, "serial");
                rInfo.rolloutState = getString(detail, "rollout_state");
            }
        }
        catch (RuntimeException e)
        {
            privacyIDEA.error(e);
            return rInfo;
        }

        return rInfo;
    }

    /**
     * Parse the json string that is returned from the browser after signing the WebAuthnSignRequest into a map.
     * The map contains the parameters with the corresponding keys ready to be sent to the server.
     *
     * @param json json string from the browser
     * @return map
     */
    Map<String, String> parseWebAuthnSignResponse(String json)
    {
        Map<String, String> params = new LinkedHashMap<>();
        // The text comes from the browser, so the log gets a fixed text and no part of it
        JsonObject obj = parseObject(json);
        if (obj == null)
        {
            privacyIDEA.error("The WebAuthn sign response is not a JSON object.");
            return null;
        }

        params.put(CREDENTIALID, getString(obj, CREDENTIALID));
        params.put(CLIENTDATA, getString(obj, CLIENTDATA));
        params.put(SIGNATUREDATA, getString(obj, SIGNATUREDATA));
        params.put(AUTHENTICATORDATA, getString(obj, AUTHENTICATORDATA));

        // The userhandle and assertionclientextension fields are optional
        String userhandle = getString(obj, USERHANDLE);
        if (!userhandle.isEmpty())
        {
            params.put(USERHANDLE, userhandle);
        }
        String extensions = getString(obj, ASSERTIONCLIENTEXTENSIONS);
        if (!extensions.isEmpty())
        {
            params.put(ASSERTIONCLIENTEXTENSIONS, extensions);
        }
        return params;
    }

    Map<String, String> parseFIDO2AuthenticationResponse(String json)
    {
        Map<String, String> params = new LinkedHashMap<>();
        // The text comes from the browser, so the log gets a fixed text and no part of it
        JsonObject obj = parseObject(json);
        if (obj == null)
        {
            privacyIDEA.error("The passkey sign response is not a JSON object.");
            return null;
        }

        params.put(CREDENTIAL_ID, getString(obj, CREDENTIAL_ID));
        params.put(CLIENTDATAJSON, getString(obj, CLIENTDATAJSON));
        params.put(SIGNATURE, getString(obj, SIGNATURE));
        params.put(AUTHENTICATOR_DATA, getString(obj, AUTHENTICATOR_DATA));

        // The userhandle and assertionclientextension fields are optional
        String userhandle = getString(obj, USERHANDLE);
        if (!userhandle.isEmpty())
        {
            params.put(USERHANDLE, userhandle);
        }
        String extensions = getString(obj, ASSERTIONCLIENTEXTENSIONS);
        if (!extensions.isEmpty())
        {
            params.put(ASSERTIONCLIENTEXTENSIONS, extensions);
        }
        return params;
    }


    /**
     * privacyIDEA refuses a login with an AuthError: the code 403, 4031 to 4033, or 4304 to 4307. For example, a wrong
     * password of the service account gives 4031. Another error, for example a database error during a restart, is no
     * refusal. An unknown code is no refusal either, so that it never makes the wait for the next login longer.
     *
     * @param serverResponse body of an /auth answer
     * @return true if the body is an error answer of privacyIDEA that refuses the login
     */
    boolean isLoginRefused(String serverResponse)
    {
        JsonObject obj = parseObject(serverResponse);
        JsonElement result = obj == null ? null : obj.get(RESULT);
        if (result == null || !result.isJsonObject())
        {
            return false;
        }
        JsonElement errElem = result.getAsJsonObject().get(ERROR);
        if (errElem == null || !errElem.isJsonObject())
        {
            return false;
        }
        return LOGIN_REFUSED_CODES.contains(getInt(errElem.getAsJsonObject(), CODE));
    }

    /**
     * Parse the {@code remember_device} client capability from a {@code /validate/capabilities} body.
     * The result has three states, so that the caller can tell "the server says no" from "the client could not ask":
     * <ul>
     *   <li>{@code TRUE} or {@code FALSE}: a successful answer gives the advertised value, or {@code FALSE} if it
     *       has no {@code capabilities.remember_device}. The error 4033 of a client without a valid API key also
     *       gives {@code FALSE}.</li>
     *   <li>{@code null}: any other answer. For example, a body that is not a privacyIDEA JSON object (a 404 HTML
     *       page from a server without the endpoint, or a proxy error), or another error, for example a database
     *       error. The result is unknown, so the caller must not cache it.</li>
     * </ul>
     *
     * @param serverResponse the raw {@code /validate/capabilities} body (may be null/empty)
     * @return the advertised capability, or {@code null} if it could not be determined
     */
    public Boolean parseRememberDeviceCapability(String serverResponse)
    {
        if (serverResponse == null || serverResponse.isEmpty())
        {
            return null;
        }
        try
        {
            // The capability sits inside the JSON-RPC envelope: result.value.capabilities.remember_device.
            JsonObject obj = JsonParser.parseString(serverResponse).getAsJsonObject();
            JsonObject result = obj.getAsJsonObject(RESULT);
            if (result == null)
            {
                return null;
            }
            JsonElement errElem = result.get(ERROR);
            if (errElem != null && errElem.isJsonObject())
            {
                // privacyIDEA identifies no API client. Any other error tells nothing about the capability.
                return getInt(errElem.getAsJsonObject(), CODE) == ERROR_CODE_NO_API_CLIENT ? Boolean.FALSE : null;
            }
            if (!getBoolean(result, STATUS))
            {
                return null;
            }
            JsonElement valueElem = result.get(VALUE);
            if (valueElem != null && valueElem.isJsonObject())
            {
                JsonObject capabilities = valueElem.getAsJsonObject().getAsJsonObject("capabilities");
                if (capabilities != null && capabilities.has("remember_device"))
                {
                    return getBoolean(capabilities, "remember_device");
                }
            }
            // A successful answer without the capability: the server does not offer it to this client
            return Boolean.FALSE;
        }
        catch (RuntimeException e)
        {
            // Not a privacyIDEA JSON object, or a wrongly-typed capabilities node (old server's 404 page,
            // proxy error, ...). Unknown — the caller should not cache it.
            return null;
        }
    }

    // The leaf accessors below are deliberately tolerant of the value arriving as a different JSON scalar
    // type than expected: privacyIDEA has historically stringified some flags/numbers, and a stricter reader
    // would silently drop them (a "true" flag read as false, a numeric serial read as ""). They never throw.

    private boolean getBoolean(JsonObject obj, String name)
    {
        JsonPrimitive primitive = getPrimitiveOrNull(obj, name);
        if (primitive == null)
        {
            return false;
        }
        if (primitive.isBoolean())
        {
            return primitive.getAsBoolean();
        }
        // Accept a stringified boolean ("true"/"false", case-insensitive).
        return primitive.isString() && Boolean.parseBoolean(primitive.getAsString().trim());
    }

    private int getInt(JsonObject obj, String name)
    {
        return (int) getLong(obj, name);
    }

    private long getLong(JsonObject obj, String name)
    {
        JsonPrimitive primitive = getPrimitiveOrNull(obj, name);
        if (primitive == null)
        {
            return 0L;
        }
        try
        {
            if (primitive.isNumber())
            {
                return primitive.getAsLong();
            }
            if (primitive.isString())
            {
                String s = primitive.getAsString().trim();
                if (!s.isEmpty())
                {
                    return Long.parseLong(s);
                }
            }
        }
        catch (NumberFormatException ignored)
        {
            // fall through to default
        }
        return 0L;
    }

    private String getString(JsonObject obj, String name)
    {
        JsonPrimitive primitive = getPrimitiveOrNull(obj, name);
        // Any scalar (string, number, boolean) is rendered as its string form so a value sent under an
        // unexpected type is preserved rather than lost.
        return primitive != null ? primitive.getAsString() : "";
    }

    private JsonPrimitive getPrimitiveOrNull(JsonObject obj, String name)
    {
        JsonPrimitive primitive = null;
        try
        {
            primitive = obj.getAsJsonPrimitive(name);
        }
        catch (Exception e)
        {
            // Just catch the exception instead of checking to get some log
            privacyIDEA.error("Cannot get " + name + " from JSON");
            privacyIDEA.error(e);
        }
        return primitive;
    }

    public Map<String, String> parseFIDO2RegistrationResponse(String registrationResponse)
    {
        Map<String, String> params = new LinkedHashMap<>();
        // The text comes from the browser, so the log gets a fixed text and no part of it
        JsonObject obj = parseObject(registrationResponse);
        if (obj == null)
        {
            privacyIDEA.error("The passkey registration response is not a JSON object.");
            return null;
        }

        params.put(CREDENTIAL_ID, getString(obj, CREDENTIAL_ID));
        params.put(CLIENTDATAJSON, getString(obj, CLIENTDATAJSON));
        params.put(ATTESTATION_OBJECT, getString(obj, ATTESTATION_OBJECT));
        params.put(AUTHENTICATOR_ATTACHMENT, getString(obj, AUTHENTICATOR_ATTACHMENT));
        params.put(RAW_ID, getString(obj, RAW_ID));
        return params;
    }
}