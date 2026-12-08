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

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * Tests for {@link JSONParser#parseRememberDeviceCapability(String)} — the /validate/capabilities parse.
 * The capability lives at result.value.capabilities.remember_device (the JSON-RPC envelope); a top-level
 * lookup was a false negative that suppressed the remember-device checkbox. Tri-state: TRUE/FALSE when the answer
 * tells something about this client, null when it does not (so the caller asks again later).
 */
public class TestParseRememberDeviceCapability
{
    private PrivacyIDEA privacyIDEA;
    private JSONParser parser;

    @Before
    public void setup()
    {
        privacyIDEA = PrivacyIDEA.newBuilder("https://localhost", "test").build();
        parser = privacyIDEA.parser;
    }

    @After
    public void teardown() throws Exception
    {
        privacyIDEA.close();
    }

    @Test
    public void capabilityTrue()
    {
        String body = "{\"result\":{\"status\":true,\"value\":{\"capabilities\":{\"remember_device\":true}}}}";
        assertEquals(Boolean.TRUE, parser.parseRememberDeviceCapability(body));
    }

    @Test
    public void capabilityFalse()
    {
        String body = "{\"result\":{\"status\":true,\"value\":{\"capabilities\":{\"remember_device\":false}}}}";
        assertEquals(Boolean.FALSE, parser.parseRememberDeviceCapability(body));
    }

    /**
     * The answers that privacyIDEA can send, and the result for each. Only an answer that tells something about this
     * client gives FALSE: a successful answer without the capability, or 4033 (no API client is identified, which is
     * also the answer for an invalid key). Any other error says nothing about the capability, so the result is null and
     * the caller asks again later.
     */
    @Test
    public void answerTable()
    {
        Object[][] table = {
                {"{\"result\":{\"status\":true,\"value\":{}}}", Boolean.FALSE},
                {"{\"result\":{\"status\":true,\"value\":{\"capabilities\":{}}}}", Boolean.FALSE},
                {"{\"result\":{\"status\":false,\"error\":{\"code\":4033,\"message\":\"A valid API key is required.\"}}}",
                 Boolean.FALSE},
                {"{\"result\":{\"status\":false,\"error\":{\"code\":4031,\"message\":\"Wrong credentials\"}}}", null},
                {"{\"result\":{\"status\":false,\"error\":{\"code\":500,\"message\":\"Internal error\"}}}", null},
                {"{\"result\":{\"status\":false}}", null},
                {"{\"result\":{\"status\":true,\"value\":{\"capabilities\":5}}}", null},
                {"{\"jsonrpc\":\"2.0\"}", null},
                {"[1,2]", null},
                {"502 Bad Gateway", null},
                };
        for (Object[] row : table)
        {
            assertEquals((String) row[0], row[1], parser.parseRememberDeviceCapability((String) row[0]));
        }
    }

    @Test
    public void nonPrivacyIdeaBodyIsNull()
    {
        // e.g. an old server's 404 HTML page — unknown, so the caller retries rather than caches.
        assertNull(parser.parseRememberDeviceCapability("<html><body>404 Not Found</body></html>"));
    }

    @Test
    public void emptyBodyIsNull()
    {
        assertNull(parser.parseRememberDeviceCapability(""));
        assertNull(parser.parseRememberDeviceCapability(null));
    }
}
