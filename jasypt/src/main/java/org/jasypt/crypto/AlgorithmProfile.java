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
package org.jasypt.crypto;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * <p>
 * Immutable description of a named algorithm profile, as resolved by
 * {@link CryptoPolicy}: which algorithm, iteration count, salt size, IV
 * generator, secure random algorithm, legacy (fallback) algorithms and
 * output type a family of jasypt classes uses by default.
 * </p>
 * <p>
 * Not every field applies to every profile. Fields that do not apply hold a
 * neutral value:
 * </p>
 * <ul>
 *   <li><tt>algorithm</tt>, <tt>secureRandomAlgorithm</tt>,
 *       <tt>outputType</tt>: <tt>null</tt> (for example the algorithm of the
 *       <tt>random.*</tt> profiles, or the output type of
 *       <tt>digest.plain</tt>, which produces bytes).</li>
 *   <li><tt>iterations</tt>, <tt>saltSizeBytes</tt>, <tt>ivSizeBytes</tt>:
 *       <tt>0</tt> (for example the IV size of digest profiles).</li>
 *   <li><tt>ivGenerator</tt>: {@link #IV_GENERATOR_NONE} (digest, password
 *       and random profiles).</li>
 *   <li><tt>legacyAlgorithms</tt>: an empty list.</li>
 * </ul>
 * <p>
 * Instances are created with {@link #builder(String)} (or
 * {@link #toBuilder()} for modified copies). Most users obtain them from
 * {@link CryptoPolicy#get(String)}.
 * </p>
 * <p>
 * This class is <i>thread-safe</i>.
 * </p>
 *
 * @since 1.9.4
 *
 * @author The JASYPT team
 *
 */
public final class AlgorithmProfile {

    /**
     * IV generator type meaning "no IV" (<tt>NoIvGenerator</tt>): <tt>none</tt>.
     */
    public static final String IV_GENERATOR_NONE = "none";

    /**
     * IV generator type meaning "random IV" (<tt>RandomIvGenerator</tt>):
     * <tt>random</tt>.
     */
    public static final String IV_GENERATOR_RANDOM = "random";

    /**
     * Output type for Base64-encoded String output: <tt>base64</tt> (same
     * value as <tt>CommonUtils.STRING_OUTPUT_TYPE_BASE64</tt>).
     */
    public static final String OUTPUT_TYPE_BASE64 = "base64";

    /**
     * Output type for hexadecimal String output: <tt>hexadecimal</tt> (same
     * value as <tt>CommonUtils.STRING_OUTPUT_TYPE_HEXADECIMAL</tt>).
     */
    public static final String OUTPUT_TYPE_HEXADECIMAL = "hexadecimal";



    /**
     * <p>
     * Immutable entry of the legacy (fallback) list of a profile: an
     * algorithm and, optionally, an iteration count and an IV generator
     * type. When the iteration count is not specified, the iteration count
     * of the profile applies; when the IV generator type is not specified,
     * the IV generator of the profile (or of the primary encryptor) applies.
     * </p>
     * <p>
     * The text form is <tt>algorithm</tt>, <tt>algorithm:iterations</tt>,
     * <tt>algorithm:iterations:ivGenerator</tt> or
     * <tt>algorithm::ivGenerator</tt> (empty iteration count: the profile's
     * one applies), where <tt>ivGenerator</tt> is {@link #IV_GENERATOR_NONE}
     * or {@link #IV_GENERATOR_RANDOM}. The IV generator type is only
     * meaningful for PBE (<tt>pbe.*</tt>) profiles: it lets a legacy entry
     * decrypt data whose IV layout differs from the primary configuration's
     * (for example <tt>PBEWithMD5AndDES::none</tt> after rotating to an AES
     * algorithm with <tt>ivGenerator=random</tt>).
     * </p>
     *
     * @since 1.9.4
     */
    public static final class LegacyAlgorithm {

        private final String algorithm;
        private final Integer iterations;
        private final String ivGenerator;

        /**
         * <p>
         * Creates a legacy entry without IV generator type (the IV generator
         * of the primary configuration applies).
         * </p>
         *
         * @param algorithm the algorithm (not <tt>null</tt>).
         * @param iterations the iteration count, or <tt>null</tt> to use the
         *        iteration count of the profile.
         */
        public LegacyAlgorithm(final String algorithm, final Integer iterations) {
            this(algorithm, iterations, null);
        }

        /**
         * <p>
         * Creates a legacy entry.
         * </p>
         *
         * @param algorithm the algorithm (not <tt>null</tt>).
         * @param iterations the iteration count, or <tt>null</tt> to use the
         *        iteration count of the profile.
         * @param ivGenerator the IV generator type ({@link #IV_GENERATOR_NONE}
         *        or {@link #IV_GENERATOR_RANDOM}), or <tt>null</tt> to use the
         *        IV generator of the primary configuration.
         * @throws IllegalArgumentException if the algorithm is <tt>null</tt>
         *         or the IV generator type is not <tt>null</tt>,
         *         {@link #IV_GENERATOR_NONE} or {@link #IV_GENERATOR_RANDOM}.
         * @since 1.9.4
         */
        public LegacyAlgorithm(final String algorithm, final Integer iterations,
                final String ivGenerator) {
            super();
            if (algorithm == null) {
                throw new IllegalArgumentException("Legacy algorithm cannot be null");
            }
            if (ivGenerator != null
                    && !IV_GENERATOR_NONE.equals(ivGenerator)
                    && !IV_GENERATOR_RANDOM.equals(ivGenerator)) {
                throw new IllegalArgumentException(
                        "Legacy IV generator must be \"" + IV_GENERATOR_NONE + "\" or \"" +
                        IV_GENERATOR_RANDOM + "\", but was \"" + ivGenerator + "\"");
            }
            this.algorithm = algorithm;
            this.iterations = iterations;
            this.ivGenerator = ivGenerator;
        }

        /**
         * @return the algorithm.
         */
        public String getAlgorithm() {
            return this.algorithm;
        }

        /**
         * @return the iteration count, or <tt>null</tt> if the iteration
         *         count of the profile applies.
         */
        public Integer getIterations() {
            return this.iterations;
        }

        /**
         * @return whether an iteration count was specified.
         */
        public boolean hasIterations() {
            return this.iterations != null;
        }

        /**
         * @return the IV generator type ({@link #IV_GENERATOR_NONE} or
         *         {@link #IV_GENERATOR_RANDOM}), or <tt>null</tt> if the IV
         *         generator of the primary configuration applies.
         * @since 1.9.4
         */
        public String getIvGenerator() {
            return this.ivGenerator;
        }

        /**
         * @return whether an IV generator type was specified.
         * @since 1.9.4
         */
        public boolean hasIvGenerator() {
            return this.ivGenerator != null;
        }

        public boolean equals(final Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof LegacyAlgorithm)) {
                return false;
            }
            final LegacyAlgorithm other = (LegacyAlgorithm) obj;
            return this.algorithm.equals(other.algorithm) &&
                   equal(this.iterations, other.iterations) &&
                   equal(this.ivGenerator, other.ivGenerator);
        }

        public int hashCode() {
            final int result = 31 * this.algorithm.hashCode() +
                   (this.iterations == null ? 0 : this.iterations.hashCode());
            // Unchanged for entries without IV generator type
            return (this.ivGenerator == null ? result : 31 * result + this.ivGenerator.hashCode());
        }

        /**
         * @return the text form (<tt>algorithm</tt>,
         *         <tt>algorithm:iterations</tt>,
         *         <tt>algorithm:iterations:ivGenerator</tt> or
         *         <tt>algorithm::ivGenerator</tt>), which
         *         {@link CryptoPolicy#parseLegacy(String)} parses back to an
         *         equal entry.
         */
        public String toString() {
            if (this.ivGenerator == null) {
                if (this.iterations == null) {
                    return this.algorithm;
                }
                return this.algorithm + ":" + this.iterations;
            }
            return this.algorithm + ":" + (this.iterations == null ? "" : this.iterations.toString()) +
                   ":" + this.ivGenerator;
        }

    }



    /**
     * <p>
     * Builder for {@link AlgorithmProfile}. Every field starts with its
     * neutral value. Not thread-safe.
     * </p>
     *
     * @since 1.9.4
     */
    public static final class Builder {

        private final String name;
        private String algorithm = null;
        private int iterations = 0;
        private int saltSizeBytes = 0;
        private String ivGenerator = IV_GENERATOR_NONE;
        private int ivSizeBytes = 0;
        private String secureRandomAlgorithm = null;
        private List<LegacyAlgorithm> legacyAlgorithms =
            Collections.<LegacyAlgorithm>emptyList();
        private String outputType = null;
        private boolean formatBound = false;

        private Builder(final String name) {
            super();
            if (name == null) {
                throw new IllegalArgumentException("Profile name cannot be null");
            }
            this.name = name;
        }

        /**
         * @param algorithm the algorithm (or <tt>null</tt>).
         * @return this builder.
         */
        public Builder algorithm(final String algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        /**
         * @param iterations the iteration count (or <tt>0</tt>).
         * @return this builder.
         */
        public Builder iterations(final int iterations) {
            this.iterations = iterations;
            return this;
        }

        /**
         * @param saltSizeBytes the salt size in bytes.
         * @return this builder.
         */
        public Builder saltSizeBytes(final int saltSizeBytes) {
            this.saltSizeBytes = saltSizeBytes;
            return this;
        }

        /**
         * @param ivGenerator the IV generator type
         *        ({@link AlgorithmProfile#IV_GENERATOR_NONE} or
         *        {@link AlgorithmProfile#IV_GENERATOR_RANDOM}).
         * @return this builder.
         */
        public Builder ivGenerator(final String ivGenerator) {
            this.ivGenerator = ivGenerator;
            return this;
        }

        /**
         * @param ivSizeBytes the IV size in bytes.
         * @return this builder.
         */
        public Builder ivSizeBytes(final int ivSizeBytes) {
            this.ivSizeBytes = ivSizeBytes;
            return this;
        }

        /**
         * @param secureRandomAlgorithm the secure random algorithm (or
         *        <tt>null</tt>).
         * @return this builder.
         */
        public Builder secureRandomAlgorithm(final String secureRandomAlgorithm) {
            this.secureRandomAlgorithm = secureRandomAlgorithm;
            return this;
        }

        /**
         * @param legacyAlgorithms the legacy list (<tt>null</tt> means empty).
         *        The list is copied.
         * @return this builder.
         */
        public Builder legacyAlgorithms(final List<LegacyAlgorithm> legacyAlgorithms) {
            if (legacyAlgorithms == null || legacyAlgorithms.isEmpty()) {
                this.legacyAlgorithms = Collections.<LegacyAlgorithm>emptyList();
            } else {
                final List<LegacyAlgorithm> copy = new ArrayList<LegacyAlgorithm>(legacyAlgorithms);
                if (copy.contains(null)) {
                    throw new IllegalArgumentException("Legacy list cannot contain null entries");
                }
                this.legacyAlgorithms = Collections.unmodifiableList(copy);
            }
            return this;
        }

        /**
         * @param outputType the output type
         *        ({@link AlgorithmProfile#OUTPUT_TYPE_BASE64},
         *        {@link AlgorithmProfile#OUTPUT_TYPE_HEXADECIMAL} or
         *        <tt>null</tt>).
         * @return this builder.
         */
        public Builder outputType(final String outputType) {
            this.outputType = outputType;
            return this;
        }

        /**
         * @param formatBound whether the profile is format-bound.
         * @return this builder.
         */
        public Builder formatBound(final boolean formatBound) {
            this.formatBound = formatBound;
            return this;
        }

        /**
         * @return a new immutable profile.
         */
        public AlgorithmProfile build() {
            return new AlgorithmProfile(this);
        }

    }



    private final String name;
    private final String algorithm;
    private final int iterations;
    private final int saltSizeBytes;
    private final String ivGenerator;
    private final int ivSizeBytes;
    private final String secureRandomAlgorithm;
    private final List<LegacyAlgorithm> legacyAlgorithms;
    private final String outputType;
    private final boolean formatBound;


    private AlgorithmProfile(final Builder builder) {
        super();
        this.name = builder.name;
        this.algorithm = builder.algorithm;
        this.iterations = builder.iterations;
        this.saltSizeBytes = builder.saltSizeBytes;
        this.ivGenerator = builder.ivGenerator;
        this.ivSizeBytes = builder.ivSizeBytes;
        this.secureRandomAlgorithm = builder.secureRandomAlgorithm;
        this.legacyAlgorithms = builder.legacyAlgorithms;
        this.outputType = builder.outputType;
        this.formatBound = builder.formatBound;
    }


    /**
     * <p>
     * Creates a new builder for a profile with the specified name.
     * </p>
     *
     * @param name the profile name (for example <tt>pbe.default</tt>).
     * @return the builder.
     */
    public static Builder builder(final String name) {
        return new Builder(name);
    }


    /**
     * <p>
     * Creates a new builder initialized with all the values of this profile.
     * </p>
     *
     * @return the builder.
     */
    public Builder toBuilder() {
        return new Builder(this.name)
                .algorithm(this.algorithm)
                .iterations(this.iterations)
                .saltSizeBytes(this.saltSizeBytes)
                .ivGenerator(this.ivGenerator)
                .ivSizeBytes(this.ivSizeBytes)
                .secureRandomAlgorithm(this.secureRandomAlgorithm)
                .legacyAlgorithms(this.legacyAlgorithms)
                .outputType(this.outputType)
                .formatBound(this.formatBound);
    }


    /**
     * @return the profile name (for example <tt>pbe.default</tt>).
     */
    public String getName() {
        return this.name;
    }

    /**
     * @return the PBE or digest algorithm, or <tt>null</tt> if not
     *         applicable.
     */
    public String getAlgorithm() {
        return this.algorithm;
    }

    /**
     * @return the key-obtention (PBE) or hash (digest) iteration count, or
     *         <tt>0</tt> if not applicable.
     */
    public int getIterations() {
        return this.iterations;
    }

    /**
     * @return the salt size in bytes (<tt>0</tt> if no salt or not
     *         applicable).
     */
    public int getSaltSizeBytes() {
        return this.saltSizeBytes;
    }

    /**
     * @return the IV generator type: {@link #IV_GENERATOR_NONE} or
     *         {@link #IV_GENERATOR_RANDOM}.
     */
    public String getIvGenerator() {
        return this.ivGenerator;
    }

    /**
     * @return the IV size in bytes, or <tt>0</tt> if not applicable.
     */
    public int getIvSizeBytes() {
        return this.ivSizeBytes;
    }

    /**
     * @return the secure random algorithm used for salts and IVs, or
     *         <tt>null</tt> if not applicable.
     */
    public String getSecureRandomAlgorithm() {
        return this.secureRandomAlgorithm;
    }

    /**
     * @return the legacy (fallback) algorithms, as an unmodifiable list
     *         (empty by default, never <tt>null</tt>).
     */
    public List<LegacyAlgorithm> getLegacyAlgorithms() {
        return this.legacyAlgorithms;
    }

    /**
     * @return the String output type ({@link #OUTPUT_TYPE_BASE64} or
     *         {@link #OUTPUT_TYPE_HEXADECIMAL}), or <tt>null</tt> if not
     *         applicable.
     */
    public String getOutputType() {
        return this.outputType;
    }

    /**
     * <p>
     * Returns whether this profile is <i>format-bound</i>: its algorithm,
     * iteration count and salt size are mandated by an external format (the
     * LDAP RFC2307 <tt>{MD5}</tt>, <tt>{SMD5}</tt>, <tt>{SHA}</tt> and
     * <tt>{SSHA}</tt> prefixes) and cannot be changed by configuration.
     * </p>
     *
     * @return whether this profile is format-bound.
     */
    public boolean isFormatBound() {
        return this.formatBound;
    }


    private static boolean equal(final Object a, final Object b) {
        return (a == null ? b == null : a.equals(b));
    }


    public boolean equals(final Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof AlgorithmProfile)) {
            return false;
        }
        final AlgorithmProfile other = (AlgorithmProfile) obj;
        return this.name.equals(other.name) &&
               equal(this.algorithm, other.algorithm) &&
               this.iterations == other.iterations &&
               this.saltSizeBytes == other.saltSizeBytes &&
               equal(this.ivGenerator, other.ivGenerator) &&
               this.ivSizeBytes == other.ivSizeBytes &&
               equal(this.secureRandomAlgorithm, other.secureRandomAlgorithm) &&
               this.legacyAlgorithms.equals(other.legacyAlgorithms) &&
               equal(this.outputType, other.outputType) &&
               this.formatBound == other.formatBound;
    }


    public int hashCode() {
        int result = this.name.hashCode();
        result = 31 * result + (this.algorithm == null ? 0 : this.algorithm.hashCode());
        result = 31 * result + this.iterations;
        result = 31 * result + this.saltSizeBytes;
        result = 31 * result + (this.ivGenerator == null ? 0 : this.ivGenerator.hashCode());
        result = 31 * result + this.ivSizeBytes;
        result = 31 * result + (this.secureRandomAlgorithm == null ? 0 : this.secureRandomAlgorithm.hashCode());
        result = 31 * result + this.legacyAlgorithms.hashCode();
        result = 31 * result + (this.outputType == null ? 0 : this.outputType.hashCode());
        result = 31 * result + (this.formatBound ? 1 : 0);
        return result;
    }


    public String toString() {
        final StringBuffer sb = new StringBuffer();
        sb.append("AlgorithmProfile[name=").append(this.name);
        sb.append(", algorithm=").append(this.algorithm);
        sb.append(", iterations=").append(this.iterations);
        sb.append(", saltSizeBytes=").append(this.saltSizeBytes);
        sb.append(", ivGenerator=").append(this.ivGenerator);
        sb.append(", ivSizeBytes=").append(this.ivSizeBytes);
        sb.append(", secureRandomAlgorithm=").append(this.secureRandomAlgorithm);
        sb.append(", legacy=").append(this.legacyAlgorithms);
        sb.append(", outputType=").append(this.outputType);
        sb.append(", formatBound=").append(this.formatBound);
        sb.append("]");
        return sb.toString();
    }

}
