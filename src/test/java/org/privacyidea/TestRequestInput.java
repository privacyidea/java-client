/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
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

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The parameters and headers that the client sends for its input: the configured realm on every request that names a
 * user, nothing for browser JSON that is not an object, and no exception for headers that are null.
 */
public class TestRequestInput
{
    private static final String ORIGIN = "https://login.example.org";
    private static final String WEBAUTHN_SIGN_RESPONSE = "{\"credentialid\":\"cred-1\",\"clientdata\":\"client-data\"," +
                                                         "\"signaturedata\":\"sig\",\"authenticatordata\":\"auth-data\"}";
    private static final String PASSKEY_RESPONSE = "{\"credential_id\":\"cred-1\",\"clientDataJSON\":\"client-data\"," +
                                                   "\"signature\":\"sig\",\"authenticatorData\":\"auth-data\"}";
    private static final String REGISTRATION_RESPONSE = "{\"credential_id\":\"cred-1\",\"clientDataJSON\":\"client-data\"," +
                                                        "\"attestationObject\":\"attestation\",\"rawId\":\"raw-1\"}";
    private static final String[] NOT_AN_OBJECT = {null, "", "not json", "{\"open\":", "[1,2]", "5", "\"text\""};

    private ClientAndServer mockServer;
    private PrivacyIDEA privacyIDEA;
    private final List<String> logMessages = new ArrayList<>();

    private final IPILogger capturingLogger = new IPILogger()
    {
        @Override public void log(String message) {logMessages.add(message);}
        @Override public void error(String message) {logMessages.add(message);}
        @Override public void log(Throwable t) {logMessages.add(String.valueOf(t));}
        @Override public void error(Throwable t) {logMessages.add(String.valueOf(t));}
    };

    @Before
    public void setup()
    {
        mockServer = ClientAndServer.startClientAndServer(1080);
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_AUTH))
                  .respond(HttpResponse.response().withBody(Utils.postAuthSuccessResponse()));
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_TOKEN_INIT))
                  .respond(HttpResponse.response().withBody(Utils.rolloutSuccess()));
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_VALIDATE_CHECK))
                  .respond(HttpResponse.response().withBody(Utils.matchingOneToken()));
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_TRIGGERCHALLENGE))
                  .respond(HttpResponse.response().withBody(Utils.triggerChallengeSuccess()));
    }

    @After
    public void teardown() throws Exception
    {
        if (privacyIDEA != null)
        {
            privacyIDEA.close();
        }
        mockServer.stop();
    }

    private PrivacyIDEA build(String realm)
    {
        return PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                          .verifySSL(false)
                          .serviceAccount("admin", "admin")
                          .realm(realm)
                          .logger(capturingLogger)
                          .build();
    }

    private HttpRequest[] recorded(String path)
    {
        return mockServer.retrieveRecordedRequests(HttpRequest.request().withPath(path));
    }

    /**
     * Each request that names a user sends the configured realm. Without it, privacyIDEA enrolls the token for the user
     * of the same name in its default realm. Without a configured realm, no realm parameter is sent.
     */
    @Test
    public void realmIsSentWithEveryEnrollment() throws java.io.IOException
    {
        for (String realm : new String[]{"myrealm", null, ""})
        {
            mockServer.clear(HttpRequest.request().withPath(PIConstants.ENDPOINT_TOKEN_INIT), org.mockserver.model.ClearType.LOG);
            mockServer.clear(HttpRequest.request().withPath(PIConstants.ENDPOINT_VALIDATE_CHECK), org.mockserver.model.ClearType.LOG);
            privacyIDEA = build(realm);

            assertNotNull(privacyIDEA.tokenRollout("games", "hotp"));
            assertNotNull(privacyIDEA.tokenInit("games", "hotp", "12345"));
            assertNotNull(privacyIDEA.validateCheckCompletePasskeyRegistration("123", "PIPK1", "games", REGISTRATION_RESPONSE,
                                                                               ORIGIN, null));

            List<String> bodies = new ArrayList<>();
            for (HttpRequest r : recorded(PIConstants.ENDPOINT_TOKEN_INIT))
            {
                bodies.add(r.getBodyAsString());
            }
            for (HttpRequest r : recorded(PIConstants.ENDPOINT_VALIDATE_CHECK))
            {
                bodies.add(r.getBodyAsString());
            }
            assertEquals("rollout, init and registration", 3, bodies.size());
            for (String body : bodies)
            {
                if ("myrealm".equals(realm))
                {
                    assertTrue("realm missing: " + body, body.contains("realm=myrealm"));
                }
                else
                {
                    assertFalse("realm sent without a configured realm: " + body, body.contains("realm="));
                }
            }
            privacyIDEA.close();
            privacyIDEA = null;
        }
    }

    /**
     * Browser JSON that is not a JSON object sends no request and gives null. The log has a fixed text, never the input.
     */
    @Test
    public void browserJsonThatIsNotAnObjectSendsNothing()
    {
        privacyIDEA = build(null);
        List<Function<String, PIResponse>> methods = List.of(
                in -> privacyIDEA.validateCheckWebAuthn("games", "123", in, ORIGIN, null, null),
                in -> privacyIDEA.validateCheckPasskey("123", in, ORIGIN, null, null),
                in -> privacyIDEA.validateCheckCompletePasskeyRegistration("123", "PIPK1", "games", in, ORIGIN, null));
        for (Function<String, PIResponse> method : methods)
        {
            for (String input : NOT_AN_OBJECT)
            {
                logMessages.clear();
                assertNull("input: " + input, method.apply(input));
                if (input != null && !input.isEmpty())
                {
                    assertFalse("input in the log: " + logMessages, String.join("\n", logMessages).contains(input));
                }
            }
        }
        assertEquals(0, recorded(PIConstants.ENDPOINT_VALIDATE_CHECK).length);
    }

    /**
     * Headers are optional. A null map sends the request with the Origin header and does not throw.
     */
    @Test
    public void nullHeadersAreAccepted()
    {
        privacyIDEA = build(null);
        assertNotNull(privacyIDEA.validateCheckWebAuthn("games", "123", WEBAUTHN_SIGN_RESPONSE, ORIGIN, null, null));
        assertNotNull(privacyIDEA.validateCheckPasskey("123", PASSKEY_RESPONSE, ORIGIN, null, null));
        assertNotNull(privacyIDEA.validateCheckPasskey("123", PASSKEY_RESPONSE, ORIGIN, null));
        assertNotNull(privacyIDEA.validateCheckCompletePasskeyRegistration("123", "PIPK1", "games", REGISTRATION_RESPONSE,
                                                                           ORIGIN, null));
        assertNotNull(privacyIDEA.triggerChallenges("games", null, null));

        HttpRequest[] checks = recorded(PIConstants.ENDPOINT_VALIDATE_CHECK);
        assertEquals(4, checks.length);
        for (HttpRequest r : checks)
        {
            assertEquals(ORIGIN, r.getFirstHeader(PIConstants.HEADER_ORIGIN));
        }
        assertEquals(1, recorded(PIConstants.ENDPOINT_TRIGGERCHALLENGE).length);
    }
}
