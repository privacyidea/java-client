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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;
import org.mockserver.model.MediaType;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Behaviour tests for {@link Endpoint}: request-parameter encoding (must be single, not double) and the
 * log-hygiene guarantees (secrets redacted, no log forging). Each corresponds to an audit finding.
 */
public class TestEndpointBehavior
{
    private ClientAndServer mockServer;
    private final List<String> logMessages = new ArrayList<>();

    /** Capturing logger so assertions can inspect exactly what the client would write to the IdP log. */
    private final IPILogger capturingLogger = new IPILogger()
    {
        @Override public void log(String message) {logMessages.add(message);}
        @Override public void error(String message) {logMessages.add(message);}
        @Override public void log(Throwable t) {logMessages.add(String.valueOf(t));}
        @Override public void error(Throwable t) {logMessages.add(String.valueOf(t));}
    };

    private PrivacyIDEA privacyIDEA;

    @Before
    public void setup()
    {
        mockServer = ClientAndServer.startClientAndServer(1080);
        privacyIDEA = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                                 .verifySSL(false)
                                 .logger(capturingLogger)
                                 .build();
    }

    private String allLogs()
    {
        return String.join("\n", logMessages);
    }

    private void respondOk()
    {
        mockServer.when(HttpRequest.request().withMethod("POST").withPath("/validate/check"))
                  .respond(HttpResponse.response()
                                       .withContentType(MediaType.APPLICATION_JSON)
                                       .withBody(Utils.matchingOneToken())
                                       .withDelay(TimeUnit.MILLISECONDS, 20));
    }

    // H5 — a value with reserved characters must be encoded exactly once, not twice.
    @Test
    public void parametersAreEncodedExactlyOnce()
    {
        respondOk();
        // '+' -> %2B, '&' -> %26 with a single form-encode. A double encode would produce %252B / %2526.
        privacyIDEA.validateCheck("testuser", "a+b&c");

        HttpRequest[] recorded = mockServer.retrieveRecordedRequests(HttpRequest.request().withPath("/validate/check"));
        assertTrue("expected a recorded request", recorded.length > 0);
        String body = recorded[0].getBodyAsString();
        assertTrue("single-encoded pass expected, was: " + body, body.contains("pass=a%2Bb%26c"));
        assertFalse("value must not be double-encoded: " + body, body.contains("%252B"));
        assertFalse("value must not be double-encoded: " + body, body.contains("%2526"));
    }

    // H1 — the Authorization header (bearer JWT) must never be logged in clear.
    @Test
    public void authorizationHeaderIsMasked()
    {
        respondOk();
        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer super-secret-jwt-value");
        privacyIDEA.validateCheck("testuser", "123456", headers);

        assertFalse("JWT leaked to log: " + allLogs(), allLogs().contains("super-secret-jwt-value"));
        assertTrue(allLogs().contains("Authorization: <hidden>"));
    }

    // H2 / length-leak — secret params are redacted, and the mask does not disclose the secret's length.
    @Test
    public void secretParamsAreRedactedWithoutRevealingLength()
    {
        respondOk();
        privacyIDEA.validateCheck("testuser", "hunter2secret");

        assertFalse("OTP/pass leaked to log: " + allLogs(), allLogs().contains("hunter2secret"));
        assertTrue(allLogs().contains("pass=<hidden>"));
        // Old behaviour replaced the value with one '*' per char, disclosing the length.
        assertFalse("length disclosed via '*' mask", allLogs().contains("*************"));
    }

    // M10 — a value containing CR/LF must not forge extra log lines.
    @Test
    public void controlCharsInValueAreSanitizedInLog()
    {
        respondOk();
        privacyIDEA.validateCheck("evil\nINJECTED-LINE", "123456");

        assertFalse("raw newline reached the log (forgeable)", allLogs().contains("evil\nINJECTED-LINE"));
        assertTrue("newline should be replaced by a space", allLogs().contains("user=evil INJECTED-LINE"));
    }

    private void respondWith(String body)
    {
        mockServer.when(HttpRequest.request().withMethod("POST").withPath("/validate/check"))
                  .respond(HttpResponse.response().withBody(body));
    }

    /**
     * An enrollment answer of /validate/check holds the seed of the new token in the otpauth link and in the QR code,
     * and a push enrollment holds the enrollment credential. The log shows the answer, but not these values. An empty
     * value stays visible, so the log shows that the field is empty.
     */
    @Test
    public void enrollmentSecretsAreHiddenButTheAnswerIsLogged()
    {
        String qr = "data:image/png;base64,QRQRQRSECRET";
        String link = "otpauth://totp/TOTP0001?secret=SEEDSEEDSEED&digits=6";
        respondWith("{\"detail\":{\"image\":\"" + qr + "\",\"link\":\"" + link + "\"," +
                    "\"enrollment_credential\":\"CREDCREDCRED\",\"message\":\"Scan the QR code\"," +
                    "\"googleurl\":{\"img\":\"" + qr + "\",\"value\":\"" + link + "\"}," +
                    "\"otpkey\":{\"value\":\"seed://SEEDSEEDSEED\",\"value_b32\":\"SEEDSEEDSEED\"}," +
                    "\"multi_challenge\":[{\"image\":\"" + qr + "\",\"link\":\"" + link + "\",\"img\":\"\"," +
                    "\"transaction_id\":\"4711\",\"type\":\"totp\",\"client_mode\":\"interactive\"}]," +
                    "\"transaction_id\":\"4711\"}," +
                    "\"result\":{\"status\":true,\"value\":false,\"authentication\":\"CHALLENGE\"}}");

        PIResponse response = privacyIDEA.validateCheck("testuser", "123456");

        String logs = allLogs();
        assertTrue("the answer must be logged: " + logs, logs.contains("/validate/check (200):"));
        assertTrue(logs.contains("Scan the QR code"));
        assertTrue(logs.contains("\"transaction_id\": \"4711\""));
        assertTrue(logs.contains("\"link\": \"<hidden>\""));
        assertTrue(logs.contains("\"otpkey\": \"<hidden>\""));
        assertTrue("an empty value stays visible", logs.contains("\"img\": \"\""));
        for (String secret : new String[]{"SEEDSEEDSEED", "QRQRQRSECRET", "CREDCREDCRED"})
        {
            assertFalse(secret + " in the log: " + logs, logs.contains(secret));
        }
        // Only the log hides the values. The caller gets the answer as it is.
        assertEquals(qr, response.image);
        assertEquals(link, response.enrollmentLink);
    }

    /**
     * A body that is not a JSON object is logged as text without control characters, and it does not fail the request.
     */
    @Test
    public void bodyThatIsNotAnObjectIsLoggedWithoutControlCharacters()
    {
        for (String body : new String[]{"502 Bad Gateway\r\nINJECTED-LINE", "[1,2]", "5", "{\"open\":"})
        {
            mockServer.reset();
            logMessages.clear();
            respondWith(body);

            PIResponse response = privacyIDEA.validateCheck("testuser", "123456");

            assertNotNull("body: " + body, response);
            assertNotNull("body: " + body, response.error);
            assertFalse(response.authenticationSuccessful());
            String logs = allLogs();
            assertTrue("body: " + body + " log: " + logs, logs.contains("/validate/check (200):"));
            assertFalse("raw line break in the log: " + logs, logs.contains("\nINJECTED-LINE") || logs.contains("\r"));
            assertFalse("the log line failed: " + logs, logs.contains("could not be logged"));
        }
        assertTrue(allLogs().contains("{\"open\":"));
    }

    /**
     * OkHttp throws for a header name or value with a character that HTTP does not allow. Such a header is not sent.
     * The request goes out with the other headers, and the log names the header but never shows its value.
     */
    @Test
    public void headerThatHttpDoesNotAllowIsSkipped()
    {
        respondOk();
        Map<String, String> headers = new java.util.LinkedHashMap<>();
        headers.put("X-Umlaut", "sécretvalue1");
        headers.put("X-Linefeed", "secretvalue2\r\nX-Injected: yes");
        headers.put("Bad Name", "secretvalue3");
        headers.put("", "secretvalue4");
        headers.put("X-Null\n", null);
        headers.put("X-Good", "ok\tfine");

        PIResponse response = privacyIDEA.validateCheck("testuser", "123456", headers);

        assertNotNull(response);
        HttpRequest[] recorded = mockServer.retrieveRecordedRequests(HttpRequest.request().withPath("/validate/check"));
        assertEquals(1, recorded.length);
        assertEquals("ok\tfine", recorded[0].getFirstHeader("X-Good"));
        for (String name : new String[]{"X-Umlaut", "X-Linefeed", "X-Injected", "Bad Name"})
        {
            assertFalse(name + " was sent", recorded[0].containsHeader(name));
        }
        String logs = allLogs();
        assertTrue(logs, logs.contains("The header X-Umlaut is not sent"));
        assertTrue(logs, logs.contains("The header X-Linefeed is not sent"));
        assertTrue(logs, logs.contains("The header Bad Name is not sent"));
        assertTrue("the name of a null header is logged without control characters: " + logs,
                   logs.contains("Unable to add header X-Null  because the value is null"));
        assertFalse(logs.contains("X-Null\n"));
        assertFalse("a header value in the log: " + logs, logs.contains("cretvalue"));
    }

    /**
     * A caller header replaces the configured User-Agent or API key only if it is sent. For a null value or a value that
     * HTTP does not allow, the configured header is sent.
     */
    @Test
    public void configuredHeaderStaysIfTheCallerHeaderIsNotSent() throws Exception
    {
        respondOk();
        try (PrivacyIDEA client = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "configured-agent")
                                             .verifySSL(false)
                                             .apiKey("configured-key")
                                             .logger(capturingLogger)
                                             .build())
        {
            Object[][] table = {
                    // caller names, caller value, expected X-API-Key and User-Agent
                    {"x-api-key", "user-agent", null, "configured-key", "configured-agent"},
                    {"x-api-key", "user-agent", "k\u00e9y", "configured-key", "configured-agent"},
                    {"x-api-key", "user-agent", "key\r\nX-Injected: 1", "configured-key", "configured-agent"},
                    {"x-api-key", "user-agent", "caller-value", "caller-value", "caller-value"},
                    // equalsIgnoreCase matches the Kelvin sign to "K", but HTTP does not allow it in a name
                    {"X-API-\u212Aey", "User-Agent", "caller-value", "configured-key", "caller-value"},
                    {"X-API-Key", "User-Agent", "caller-value", "caller-value", "caller-value"},
                    };
            for (Object[] row : table)
            {
                mockServer.clear(HttpRequest.request().withPath("/validate/check"), org.mockserver.model.ClearType.LOG);
                Map<String, String> headers = new HashMap<>();
                headers.put((String) row[0], (String) row[2]);
                headers.put((String) row[1], (String) row[2]);
                client.validateCheck("testuser", "123456", headers);

                HttpRequest[] recorded = mockServer.retrieveRecordedRequests(HttpRequest.request().withPath("/validate/check"));
                assertEquals(1, recorded.length);
                String context = "caller header " + row[0] + ": " + row[2];
                assertEquals(context, List.of((String) row[3]), recorded[0].getHeader("X-API-Key"));
                assertEquals(context, List.of((String) row[4]), recorded[0].getHeader("User-Agent"));
            }
        }
    }

    /**
     * The checks match what OkHttp accepts: visible ASCII for a name, and tab, space and visible ASCII for a value.
     */
    @Test
    public void headerCheckTable()
    {
        Object[][] names = {{"X-Api-Key", true}, {"a", true}, {"!#$%&'*+-.^_`|~", true}, {"", false}, {null, false},
                            {"Bad Name", false}, {"X\tTab", false}, {"Xé", false}, {"X\u007f", false}};
        for (Object[] row : names)
        {
            assertEquals("name " + row[0], row[1], Endpoint.isValidHeaderName((String) row[0]));
        }
        Object[][] values = {{"", true}, {"a b\tc ~", true}, {null, false}, {"a\nb", false}, {"a\rb", false},
                             {"é", false}, {"\u007f", false}, {"\u0000", false}};
        for (Object[] row : values)
        {
            assertEquals("value " + row[0], row[1], Endpoint.isValidHeaderValue((String) row[0]));
        }
        // OkHttp agrees with the table
        for (Object[] row : names)
        {
            if (row[0] != null)
            {
                assertEquals("OkHttp name " + row[0], row[1], okHttpAccepts((String) row[0], "v"));
            }
        }
        for (Object[] row : values)
        {
            if (row[0] != null)
            {
                assertEquals("OkHttp value " + row[0], row[1], okHttpAccepts("X-Test", (String) row[0]));
            }
        }
    }

    private static boolean okHttpAccepts(String name, String value)
    {
        try
        {
            new okhttp3.Request.Builder().url("https://127.0.0.1").addHeader(name, value);
            return true;
        }
        catch (IllegalArgumentException e)
        {
            return false;
        }
    }

    /**
     * Without a logger, or with the log turned off, the answer is not formatted for the log.
     */
    @Test
    public void noLoggerMeansNoLog() throws Exception
    {
        try (PrivacyIDEA quiet = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test").verifySSL(false).build();
             PrivacyIDEA disabled = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test").verifySSL(false)
                                               .logger(capturingLogger).disableLog().build())
        {
            assertFalse(quiet.logEnabled());
            assertFalse(disabled.logEnabled());
            assertTrue(privacyIDEA.logEnabled());
        }
    }

    @After
    public void tearDown()
    {
        mockServer.stop();
    }
}
