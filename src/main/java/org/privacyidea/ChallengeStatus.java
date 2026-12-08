/*
 * Copyright 2024 NetKnights GmbH - lukas.matusiewicz@netknights.it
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

/**
 * The status of a challenge that /validate/polltransaction reports. declined: the user refused a challenge that the user
 * did not trigger. cancelled: the user stopped a challenge that the user triggered (privacyIDEA 3.14 and later). none: no
 * answer, an error, or a status that this client does not know.
 */
public enum ChallengeStatus
{
    accept, declined, cancelled, pending, none
}
