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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * How the parser handles answers that are errors or have an unexpected format, and what it writes to the log for them.
 */
public class TestParserErrors
{
    private PrivacyIDEA privacyIDEA;
    private JSONParser parser;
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
        privacyIDEA = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test").logger(capturingLogger).build();
        parser = privacyIDEA.parser;
        logMessages.clear();
    }

    @After
    public void teardown() throws Exception
    {
        privacyIDEA.close();
    }

    private String logs()
    {
        return String.join("\n", logMessages);
    }

    /**
     * Only a successful answer with a token list gives a list. An error answer, for example a 401 because the JWT
     * expired, gives null, so that it does not look like a user without tokens.
     */
    @Test
    public void tokenListTable()
    {
        Object[][] table = {
                // body, expected size (-1 for null), text in the log
                {Utils.getTokenResponse(), 1, null},
                {Utils.getTokenNoTokenResponse(), 0, null},
                {"{\"result\":{\"status\":false,\"error\":{\"code\":4033,\"message\":\"Missing Authorization header.\"}}}",
                 -1, "privacyIDEA sent no token list: 4033 Missing Authorization header."},
                {"{\"result\":{\"status\":false,\"error\":{\"code\":403,\"message\":\"a\\nb\"}}}", -1,
                 "privacyIDEA sent no token list: 403 a b"},
                {"{\"result\":{\"status\":true,\"value\":{}}}", -1, "privacyIDEA sent no token list: no error in the answer"},
                {"{\"result\":{\"status\":false,\"value\":{\"tokens\":[]}}}", -1, "privacyIDEA sent no token list"},
                {"{\"jsonrpc\":\"2.0\"}", -1, "privacyIDEA sent no token list: no error in the answer"},
                {"{\"result\":{\"status\":true,\"value\":{\"tokens\":5}}}", -1,
                 "The token list from privacyIDEA has an unexpected format."},
                {"<html>502 Bad Gateway</html>", -1, "The token list from privacyIDEA is not a JSON object."},
                {"[1,2]", -1, "The token list from privacyIDEA is not a JSON object."},
                {"", -1, null},
                {null, -1, null},
                };
        for (Object[] row : table)
        {
            logMessages.clear();
            List<TokenInfo> list = parser.parseTokenInfoList((String) row[0]);
            int size = (int) row[1];
            if (size < 0)
            {
                assertNull("body: " + row[0], list);
            }
            else
            {
                assertNotNull("body: " + row[0], list);
                assertEquals("body: " + row[0], size, list.size());
            }
            if (row[2] != null)
            {
                assertTrue("body: " + row[0] + " log: " + logs(), logs().contains((String) row[2]));
            }
            else if (size < 0)
            {
                assertTrue("an empty body is not an error: " + logs(), logMessages.isEmpty());
            }
        }
    }

    /**
     * The FIDO2 parsers read text from the browser. For text that is not a JSON object, they give null and log a fixed
     * text, never a part of the input.
     */
    @Test
    public void fido2ParsersLogAFixedText()
    {
        Map<String, Function<String, Map<String, String>>> parsers = new LinkedHashMap<>();
        parsers.put("The WebAuthn sign response is not a JSON object.", parser::parseWebAuthnSignResponse);
        parsers.put("The passkey sign response is not a JSON object.", parser::parseFIDO2AuthenticationResponse);
        parsers.put("The passkey registration response is not a JSON object.", parser::parseFIDO2RegistrationResponse);
        String[] inputs = {"{\"credential_id\":\"BROWSERINPUT", "BROWSERINPUT\nFORGED", "[\"BROWSERINPUT\"]", "\"BROWSERINPUT\""};
        for (Map.Entry<String, Function<String, Map<String, String>>> entry : parsers.entrySet())
        {
            for (String input : inputs)
            {
                logMessages.clear();
                assertNull(entry.getValue().apply(input));
                assertEquals(List.of(entry.getKey()), logMessages);
            }
            assertNotNull(entry.getValue().apply("{}"));
        }
    }

    /**
     * If the parse fails after it read a success, the response is an error and never a success.
     */
    @Test
    public void partialParseFailsClosed()
    {
        String accept = "\"result\":{\"status\":true,\"value\":true,\"authentication\":\"ACCEPT\"}";
        String[] bodies = {
                "{" + accept + ",\"detail\":\"broken\"}",
                "{" + accept + ",\"detail\":[1]}",
                "{" + accept + ",\"detail\":{\"multi_challenge\":\"broken\"}}",
                "{" + accept + ",\"detail\":{\"multi_challenge\":[5]}}",
                };
        for (String body : bodies)
        {
            PIResponse response = parser.parsePIResponse(body);
            assertNotNull(body, response.error);
            assertFalse(body, response.value);
            assertEquals(body, AuthenticationStatus.NONE, response.authentication);
            assertFalse(body, response.authenticationSuccessful());
        }
        // The same answer without the broken part is a success
        assertTrue(parser.parsePIResponse("{" + accept + "}").authenticationSuccessful());
    }

    /**
     * A response with an error is never a success, whatever else it has.
     */
    @Test
    public void responseWithErrorIsNoSuccess()
    {
        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.ACCEPT;
        response.value = true;
        assertTrue(response.authenticationSuccessful());
        response.error = new PIError(4711, "error");
        assertFalse(response.authenticationSuccessful());
    }

    private static String authAnswer(String payloadJson, String time)
    {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String jwt = header + "." + payload + ".c2lnbmF0dXJl";
        return "{\"result\":{\"status\":true,\"value\":{\"token\":\"" + jwt + "\"}},\"time\":" + time + "}";
    }

    /**
     * The JWT payload is base64url without padding. The validity is the expiry minus the time of the server in the same
     * answer, so it does not depend on the local clock.
     */
    @Test
    public void jwtValidityTable()
    {
        // "???" encodes to "Pz8_" in base64url and to "Pz8/" in base64. So the plain decoder fails for this payload.
        String urlPayload = "{\"sub\":\"???>>>\",\"exp\":1600}";
        assertTrue(Base64.getUrlEncoder().encodeToString(urlPayload.getBytes(StandardCharsets.UTF_8)).contains("_"));
        Object[][] table = {
                // payload, server time, expected validity (null: no JWT)
                {urlPayload, "1000", "600"},
                {"{\"exp\":1600}", "1000.9", "600"},
                {"{\"exp\":1600}", "1599", "1"},
                {"{\"exp\":1600}", "1600", null},
                {"{\"exp\":1600}", "2000", null},
                {"{\"exp\":4102444800}", "4102441200", "3600"},
                };
        for (Object[] row : table)
        {
            logMessages.clear();
            LinkedHashMap<String, String> map = parser.getJWT(authAnswer((String) row[0], (String) row[1]));
            if (row[2] == null)
            {
                assertNull("payload " + row[0], map);
                assertTrue(logs(), logs().contains("The JWT of the service account expired before the server sent it."));
            }
            else
            {
                assertNotNull("payload " + row[0] + " log: " + logs(), map);
                assertEquals(row[2], map.get(PIConstants.JWT_VALIDITY));
                assertNotNull(map.get(PIConstants.JWT));
            }
        }
    }

    /**
     * Only an AuthError of privacyIDEA is a refused login: 403, 4031 to 4033, or 4304 to 4307. Other codes, also
     * unknown codes next to them, are no refusal.
     */
    @Test
    public void loginRefusedTable()
    {
        Object[][] table = {
                {403, true}, {4031, true}, {4032, true}, {4033, true}, {4304, true}, {4307, true},
                {0, false}, {401, false}, {404, false}, {500, false}, {-500, false}, {905, false}, {4040, false},
                {303, false}, {601, false}, {4030, false}, {4034, false}, {4039, false}, {4300, false},
                {4303, false}, {4308, false}, {4399, false}, {430, false},
                };
        for (Object[] row : table)
        {
            String body = "{\"result\":{\"status\":false,\"error\":{\"code\":" + row[0] + ",\"message\":\"m\"}}}";
            assertEquals("code " + row[0], row[1], parser.isLoginRefused(body));
        }
        String[] noRefusal = {null, "", "502 Bad Gateway", "[1]", "{\"result\":{\"status\":true,\"value\":{}}}",
                              "{\"result\":{\"status\":false,\"error\":\"text\"}}", "{\"result\":5}"};
        for (String body : noRefusal)
        {
            assertFalse("body " + body, parser.isLoginRefused(body));
        }
    }

    /**
     * A failed login of the service account logs the code and message of privacyIDEA, without control characters.
     */
    @Test
    public void jwtErrorAnswerLogsTheReason()
    {
        String body = "{\"result\":{\"status\":false,\"error\":{\"code\":4031,\"message\":\"Wrong credentials.\\nFORGED\"}}}";
        assertNull(parser.getJWT(body));
        assertEquals(List.of("The service account login failed: 4031 Wrong credentials. FORGED"), logMessages);
    }
}
