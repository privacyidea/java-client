/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 * <p>
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * <p>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p>
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.privacyidea;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;
import org.mockserver.model.MediaType;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * The API key set with {@link PrivacyIDEA.Builder#apiKey(String)} is sent once in the X-API-Key header of every
 * request, also of the requests that take no headers from the caller, and never written to the log.
 */
public class TestApiKey
{
    private static final String API_KEY = "pi_0123456789abcdef_secretpart";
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
        respond("POST", "/auth", Utils.postAuthSuccessResponse());
        respond("POST", "/validate/check", Utils.matchingOneToken());
        respond("POST", "/validate/triggerchallenge", Utils.triggerChallengeSuccess());
        respond("POST", "/validate/initialize", Utils.matchingOneToken());
        respond("GET", "/validate/polltransaction", Utils.matchingOneToken());
    }

    @After
    public void tearDown() throws IOException
    {
        if (privacyIDEA != null)
        {
            privacyIDEA.close();
        }
        mockServer.stop();
    }

    @Test
    public void everyRequestCarriesTheKeyOnce()
    {
        // The service account makes the constructor log in at /auth, and triggerChallenges needs that JWT
        privacyIDEA = builder().apiKey(API_KEY).serviceAccount("service", "pass").build();

        privacyIDEA.triggerChallenges("testuser");
        privacyIDEA.validateCheck("testuser", "123456");
        privacyIDEA.validateInitialize("passkey");
        privacyIDEA.pollTransaction("123");

        for (String path : List.of("/auth", "/validate/triggerchallenge", "/validate/check", "/validate/initialize",
                                   "/validate/polltransaction"))
        {
            assertEquals(path, List.of(API_KEY), apiKeyHeaders(path));
        }
    }

    @Test
    public void callerKeyIsSentInsteadOfTheConfiguredOne()
    {
        privacyIDEA = builder().apiKey(API_KEY).build();
        Map<String, String> headers = new HashMap<>();
        headers.put("x-api-key", "pi_fedcba9876543210_callerkey");

        privacyIDEA.validateCheck("testuser", "123456", headers);

        assertEquals(List.of("pi_fedcba9876543210_callerkey"), apiKeyHeaders("/validate/check"));
    }

    @Test
    public void noKeyConfiguredSendsNoHeader()
    {
        privacyIDEA = builder().build();

        privacyIDEA.validateCheck("testuser", "123456");

        assertEquals(Collections.emptyList(), apiKeyHeaders("/validate/check"));
    }

    @Test
    public void blankKeySendsNoHeader()
    {
        privacyIDEA = builder().apiKey("   ").build();

        privacyIDEA.validateCheck("testuser", "123456");

        assertEquals(Collections.emptyList(), apiKeyHeaders("/validate/check"));
    }

    @Test
    public void surroundingWhitespaceIsRemoved()
    {
        privacyIDEA = builder().apiKey("  " + API_KEY + "\n").build();

        privacyIDEA.validateCheck("testuser", "123456");

        assertEquals(List.of(API_KEY), apiKeyHeaders("/validate/check"));
    }

    @Test
    public void keyThatCannotBeAHeaderValueIsRefusedWithoutShowingIt()
    {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                                                   () -> builder().apiKey("pi_0123_sécret").build());
        assertFalse(e.getMessage().contains("sécret"));
    }

    @Test
    public void keyIsNeverLogged()
    {
        privacyIDEA = builder().apiKey(API_KEY).build();

        privacyIDEA.validateCheck("testuser", "123456");

        String logs = String.join("\n", logMessages);
        assertFalse("API key leaked to the log", logs.contains("secretpart"));
        assertTrue(logs.contains("X-API-Key: <hidden>"));
    }

    private PrivacyIDEA.Builder builder()
    {
        return PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test").verifySSL(false).logger(capturingLogger);
    }

    private void respond(String method, String path, String body)
    {
        mockServer.when(HttpRequest.request().withMethod(method).withPath(path))
                  .respond(HttpResponse.response().withContentType(MediaType.APPLICATION_JSON).withBody(body));
    }

    /**
     * @return the X-API-Key header values of the requests to the path, which must all have the same values
     */
    private List<String> apiKeyHeaders(String path)
    {
        HttpRequest[] recorded = mockServer.retrieveRecordedRequests(HttpRequest.request().withPath(path));
        assertTrue("no request to " + path, recorded.length > 0);
        List<String> first = recorded[0].getHeader("X-API-Key");
        for (HttpRequest request : recorded)
        {
            assertEquals("requests to " + path + " differ", first, request.getHeader("X-API-Key"));
        }
        return first;
    }
}
