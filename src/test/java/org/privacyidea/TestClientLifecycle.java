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

import org.junit.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;
import org.mockserver.model.MediaType;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Lifecycle / builder contract tests: fail-fast construction, safe {@code getJWT()} without a service
 * account, and idempotent {@code close()}.
 */
public class TestClientLifecycle
{
    // L4 — a missing server URL must fail fast at build() instead of producing a half-built client.
    @Test
    public void buildRejectsNullServerUrl()
    {
        try
        {
            PrivacyIDEA.newBuilder(null, "test").build();
            fail("expected IllegalArgumentException for null serverURL");
        }
        catch (IllegalArgumentException expected)
        {
            // ok
        }
    }

    /**
     * A timeout below 1 ms fails at build(), because OkHttp reads 0 as no timeout and throws for a negative value. A proxy
     * port outside 1 to 65535 fails if a proxy host is set. A null or blank host means no proxy, whatever the port.
     */
    @Test
    public void buildChecksTimeoutAndProxy() throws IOException
    {
        Object[][] table = {
                // timeout, proxy host, proxy port, expected error (null: build() works)
                {0, null, 0, "httpTimeoutMs must be at least 1"},
                {-1, null, 0, "httpTimeoutMs must be at least 1"},
                {Integer.MIN_VALUE, null, 0, "httpTimeoutMs must be at least 1"},
                {1, null, 0, null},
                {30000, null, 0, null},
                {30000, "", -5, null},
                {30000, "   ", 0, null},
                {30000, "proxy.example.org", 0, "proxyPort must be from 1 to 65535"},
                {30000, "proxy.example.org", -1, "proxyPort must be from 1 to 65535"},
                {30000, "proxy.example.org", 65536, "proxyPort must be from 1 to 65535"},
                {30000, "proxy.example.org", 1, null},
                {30000, " proxy.example.org ", 65535, null},
                };
        for (Object[] row : table)
        {
            PrivacyIDEA.Builder builder = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                                                     .httpTimeoutMs((int) row[0])
                                                     .proxy((String) row[1], (int) row[2]);
            String context = "timeout " + row[0] + ", proxy '" + row[1] + "':" + row[2];
            if (row[3] == null)
            {
                builder.build().close();
            }
            else
            {
                try
                {
                    builder.build().close();
                    fail("expected IllegalArgumentException for " + context);
                }
                catch (IllegalArgumentException e)
                {
                    assertEquals(context, row[3], e.getMessage());
                }
            }
        }
    }

    @Test
    public void buildRejectsEmptyUserAgent()
    {
        try
        {
            PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "  ").build();
            fail("expected IllegalArgumentException for blank userAgent");
        }
        catch (IllegalArgumentException expected)
        {
            // ok
        }
    }

    // Every request goes to serverURL + endpoint, so a URL that is not http or https fails at build(), not at each request
    @Test
    public void buildAcceptsOnlyHttpAndHttpsServerUrls()
    {
        // server URL, accepted
        Object[][] table = {
                {"https://pi.example.com", true},
                {"http://127.0.0.1:5000", true},
                {"https://pi.example.com/", true},
                {"https://pi.example.com:8443/pi", true},
                {"HTTPS://pi.example.com", true},
                {"pi.example.com", false},
                {"pi.example.com:5000", false},
                {"ftp://pi.example.com", false},
                {"https://", false},
                {"https://pi.example.com:port", false},
                {"https://pi.example.com /pi", false},
                // Surrounding whitespace is removed
                {"https://pi.example.com ", true},
                {"\t https://pi.example.com/pi\n", true},
                {" ", false},
                {"https://user:secret@pi.example.com:port", false},
                // Each request appends its endpoint to the URL. After a query or a fragment, the endpoint is not in the path.
                {"https://pi.example.com?", false},
                {"https://pi.example.com?x=1", false},
                {"https://pi.example.com/pi?x=1", false},
                {"https://pi.example.com#", false},
                {"https://pi.example.com#x", false},
                {"https://user:secret@pi.example.com?x", false},
                };
        for (Object[] row : table)
        {
            String url = (String) row[0];
            try
            {
                PrivacyIDEA.newBuilder(url, "test").verifySSL(false).logger(new PILogImplementation()).build().close();
                assertTrue(url + " was refused", (Boolean) row[1]);
            }
            catch (IllegalArgumentException e)
            {
                assertFalse(url + " was accepted", (Boolean) row[1]);
                assertFalse("the message shows the URL", e.getMessage().contains("secret") || e.getMessage().contains("pi.example"));
            }
            catch (IOException e)
            {
                fail(e.getMessage());
            }
        }
    }

    @Test
    public void requestsGoToTheServerUrlWithoutSurroundingWhitespace() throws IOException
    {
        ClientAndServer mockServer = ClientAndServer.startClientAndServer(1080);
        try (PrivacyIDEA privacyIDEA = PrivacyIDEA.newBuilder(" https://127.0.0.1:1080\n", "test")
                                                  .verifySSL(false)
                                                  .logger(new PILogImplementation())
                                                  .build())
        {
            mockServer.when(HttpRequest.request().withMethod("POST").withPath("/validate/check"))
                      .respond(HttpResponse.response().withContentType(MediaType.APPLICATION_JSON).withBody(Utils.matchingOneToken()));

            assertNotNull(privacyIDEA.validateCheck("testuser", "123456"));
        }
        finally
        {
            mockServer.stop();
        }
    }

    // getJWT() on a client without a service account must return null, not NPE on an uninitialised latch.
    @Test
    public void getJwtWithoutServiceAccountReturnsNull() throws IOException
    {
        try (PrivacyIDEA privacyIDEA = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                                                  .verifySSL(false)
                                                  .logger(new PILogImplementation())
                                                  .build())
        {
            assertNull(privacyIDEA.getJWT());
        }
    }

    // close() must be safe to call twice.
    @Test
    public void closeIsIdempotent() throws IOException
    {
        PrivacyIDEA privacyIDEA = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                                             .verifySSL(false)
                                             .logger(new PILogImplementation())
                                             .build();
        privacyIDEA.close();
        privacyIDEA.close();
    }
}
