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

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import java.util.Date;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.After;
import org.junit.Test;
import org.mockserver.integration.ClientAndServer;
import org.mockserver.matchers.Times;
import org.mockserver.model.Delay;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * When the client refreshes the JWT of the service account, and what getJWT() returns meanwhile.
 */
public class TestJWTRefresh
{
    // The server clock is one day behind the local clock. The client must use the validity from the server answer.
    private static final long SERVER_CLOCK_OFFSET_SECONDS = -86400;
    private static final long VALIDITY_SECONDS = 10;
    private static final long REFRESH_ANSWER_DELAY_MS = 3000;

    private ClientAndServer mockServer;
    private PrivacyIDEA privacyIDEA;

    @After
    public void teardown() throws Exception
    {
        if (privacyIDEA != null)
        {
            privacyIDEA.close();
        }
        if (mockServer != null)
        {
            mockServer.stop();
        }
    }

    /**
     * The refresh comes 60 seconds before the expiry. For a validity under 5 minutes, it comes at 80 % of the validity.
     * It never comes before 1 s.
     */
    @Test
    public void refreshDelayTable()
    {
        long[][] table = {{0, 1}, {1, 1}, {4, 4}, {5, 4}, {10, 8}, {299, 240}, {300, 240}, {301, 241}, {3600, 3540},
                          {86400, 86340}};
        for (long[] row : table)
        {
            assertEquals("validity " + row[0], row[1], PrivacyIDEA.refreshDelaySeconds(row[0]));
        }
    }

    /**
     * The refresh counts from the start of the /auth request, like the local expiry. So the time of the request is
     * subtracted, rounded up to whole seconds.
     */
    @Test
    public void nextRefreshTable()
    {
        long ms = TimeUnit.MILLISECONDS.toNanos(1);
        long[][] table = {
                // validity, request time in ms, expected wait
                {10, 0, 8}, {10, 1, 7}, {10, 1000, 7}, {10, 1001, 6}, {10, 3000, 5}, {10, 7500, 1}, {10, 60_000, 1},
                {3600, 200, 3539}, {3600, -5, 3540}, {300, 2500, 237},
                };
        for (long[] row : table)
        {
            assertEquals("validity " + row[0] + ", request " + row[1] + " ms", row[2],
                         PrivacyIDEA.nextRefreshSeconds(row[0], row[1] * ms));
        }
    }

    /**
     * Only a refused login makes the wait longer. After each refusal, the wait doubles, up to the maximum. Any other
     * failure, for example no answer during a restart of privacyIDEA, waits the minimum and keeps the wait for refusals.
     */
    @Test
    public void retryDelaySequence() throws Exception
    {
        try (PrivacyIDEA client = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test").build())
        {
            // refused?, expected wait
            Object[][] sequence = {{false, 10L}, {true, 10L}, {true, 20L}, {false, 10L}, {true, 40L}, {true, 80L},
                                   {true, 160L}, {true, 320L}, {true, 600L}, {true, 600L}, {false, 10L}, {true, 600L}};
            for (int i = 0; i < sequence.length; i++)
            {
                assertEquals("step " + i, sequence[i][1], client.retryDelaySeconds((boolean) sequence[i][0]));
            }
        }
    }

    private static String authAnswer()
    {
        long serverNow = System.currentTimeMillis() / 1000L + SERVER_CLOCK_OFFSET_SECONDS;
        String jwt = JWT.create()
                        .withSubject("admin")
                        .withExpiresAt(new Date((serverNow + VALIDITY_SECONDS) * 1000L))
                        .sign(Algorithm.HMAC256("secret"));
        return "{\"result\":{\"status\":true,\"value\":{\"token\":\"" + jwt + "\"}},\"time\":" + serverNow + "}";
    }

    /**
     * While the refresh waits for its answer, getJWT() returns the current JWT at once, because it is still valid. The
     * server clock is one day behind, so a client that compares the expiry with the local clock sees an expired JWT.
     */
    @Test
    public void getJwtDoesNotWaitForTheRefreshWhileTheJwtIsValid() throws Exception
    {
        mockServer = ClientAndServer.startClientAndServer(1080);
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_AUTH), Times.once())
                  .respond(req -> HttpResponse.response().withBody(authAnswer()));
        mockServer.when(HttpRequest.request().withPath(PIConstants.ENDPOINT_AUTH))
                  .respond(req -> HttpResponse.response().withBody(authAnswer()),
                           new Delay(TimeUnit.MILLISECONDS, REFRESH_ANSWER_DELAY_MS));

        CountDownLatch refreshStarted = new CountDownLatch(2);
        IPILogger logger = new IPILogger()
        {
            @Override
            public void log(String message)
            {
                if (message.startsWith("Getting new JWT"))
                {
                    refreshStarted.countDown();
                }
            }

            @Override public void error(String message) {}
            @Override public void log(Throwable t) {}
            @Override public void error(Throwable t) {}
        };
        privacyIDEA = PrivacyIDEA.newBuilder("https://127.0.0.1:1080", "test")
                                 .verifySSL(false)
                                 .serviceAccount("admin", "admin")
                                 .httpTimeoutMs(15000)
                                 .logger(logger)
                                 .build();

        String first = privacyIDEA.getJWT();
        assertTrue("no JWT", first != null && !first.isEmpty());

        // The refresh starts after 8 s (80 % of 10 s). The JWT is valid locally for 9 s (10 s minus 1 s for whole seconds).
        assertTrue("the refresh did not start", refreshStarted.await(15, TimeUnit.SECONDS));
        // Give the refresh time to send its request, so that it waits for the delayed answer
        Thread.sleep(300);

        long start = System.nanoTime();
        String during = privacyIDEA.getJWT();
        long waitedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        assertEquals("the current JWT is returned during the refresh", first, during);
        assertTrue("getJWT() waited " + waitedMs + " ms for the refresh", waitedMs < REFRESH_ANSWER_DELAY_MS / 3);
        assertEquals(2, mockServer.retrieveRecordedRequests(HttpRequest.request().withPath(PIConstants.ENDPOINT_AUTH)).length);
    }
}
