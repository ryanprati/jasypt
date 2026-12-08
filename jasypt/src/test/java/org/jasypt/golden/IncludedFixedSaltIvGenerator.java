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
package org.jasypt.golden;

import org.jasypt.iv.IvGenerator;
import org.jasypt.salt.SaltGenerator;

/**
 * Test-only fixed salt AND IV generator that, unlike
 * {@link org.jasypt.salt.FixedStringSaltGenerator} and
 * {@link org.jasypt.iv.StringFixedIvGenerator}, asks the encryptor/digester
 * to include the plain salt/IV in the result. This makes the "salt/IV
 * included in output" code paths (and the
 * invertPositionOfPlainSaltInEncryptionResults flag) deterministic so that
 * they can be pinned by golden vectors.
 */
public final class IncludedFixedSaltIvGenerator implements SaltGenerator, IvGenerator {

    private final byte[] bytes;

    public IncludedFixedSaltIvGenerator(final byte[] bytes) {
        super();
        this.bytes = (byte[]) bytes.clone();
    }

    public byte[] generateSalt(final int lengthBytes) {
        return generate(lengthBytes);
    }

    public byte[] generateIv(final int lengthBytes) {
        return generate(lengthBytes);
    }

    private byte[] generate(final int lengthBytes) {
        if (this.bytes.length < lengthBytes) {
            throw new IllegalStateException("Requested " + lengthBytes
                    + " bytes but only " + this.bytes.length + " configured");
        }
        final byte[] result = new byte[lengthBytes];
        System.arraycopy(this.bytes, 0, result, 0, lengthBytes);
        return result;
    }

    public boolean includePlainSaltInEncryptionResults() {
        return true;
    }

    public boolean includePlainIvInEncryptionResults() {
        return true;
    }

}
