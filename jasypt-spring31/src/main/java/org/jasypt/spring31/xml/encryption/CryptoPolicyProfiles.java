/*
 * =============================================================================
 *
 *   Copyright (c) 2007-2010, The JASYPT team (http://www.jasypt.org)
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *
 * =============================================================================
 */
package org.jasypt.spring31.xml.encryption;

import java.util.Set;
import java.util.TreeSet;

import org.jasypt.crypto.CryptoPolicy;

/*
 * Validation of the "profile" attribute of the encryptor and digester
 * elements of the encryption namespace, shared by EncryptorFactoryBean and
 * DigesterFactoryBean.
 *
 * The profile is resolved through CryptoPolicy, so that an unknown profile
 * name, a profile of the wrong kind (a PBE profile on a digester or the
 * other way round) or an invalid externally configured profile value makes
 * the creation of the bean (and therefore the context startup) fail with a
 * clear message. The resolved values are NOT copied into explicit setters:
 * the profile is only selected on the encryptor/digester with setProfile(),
 * so that explicit attributes and config beans keep their precedence over
 * it (the encryptor/digester resolves the profile again at initialize()).
 *
 * @since 1.9.4
 */
final class CryptoPolicyProfiles {

    private static final String[] PBE_PREFIXES = new String[] { "pbe." };
    private static final String[] DIGEST_PREFIXES = new String[] { "digest.", "password." };


    static void validatePBEProfile(final String profileName) {
        validate(profileName, PBE_PREFIXES, "PBE encryptor");
    }


    static void validateDigesterProfile(final String profileName) {
        validate(profileName, DIGEST_PREFIXES, "digester");
    }


    private static void validate(
            final String profileName, final String[] prefixes, final String target) {

        if (profileName == null || profileName.trim().length() == 0) {
            throw new IllegalArgumentException(
                    "The \"profile\" of a " + target + " cannot be empty. Valid profiles: " +
                    validProfiles(prefixes));
        }
        if (!CryptoPolicy.getProfileNames().contains(profileName)) {
            throw new IllegalArgumentException(
                    "Unknown crypto policy profile \"" + profileName + "\" for a " + target +
                    ". Valid profiles: " + validProfiles(prefixes));
        }
        if (!hasPrefix(profileName, prefixes)) {
            throw new IllegalArgumentException(
                    "Crypto policy profile \"" + profileName + "\" cannot be used for a " +
                    target + ". Valid profiles: " + validProfiles(prefixes));
        }
        // Resolves the externally configured values of the profile now, so
        // that invalid values fail the context startup.
        CryptoPolicy.get(profileName);

    }


    private static boolean hasPrefix(final String profileName, final String[] prefixes) {
        for (int i = 0; i < prefixes.length; i++) {
            if (profileName.startsWith(prefixes[i])) {
                return true;
            }
        }
        return false;
    }


    private static Set<String> validProfiles(final String[] prefixes) {
        final Set<String> result = new TreeSet<String>();
        for (final String name : CryptoPolicy.getProfileNames()) {
            if (hasPrefix(name, prefixes)) {
                result.add(name);
            }
        }
        return result;
    }


    private CryptoPolicyProfiles() {
        super();
    }

}
