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

import java.beans.Statement;
import java.security.Provider;

import org.jasypt.crypto.CryptoPolicy;
import org.jasypt.crypto.CryptoProvider;
import org.jasypt.digest.ByteDigester;
import org.jasypt.digest.PooledByteDigester;
import org.jasypt.digest.PooledStringDigester;
import org.jasypt.digest.StandardByteDigester;
import org.jasypt.digest.StandardStringDigester;
import org.jasypt.digest.StringDigester;
import org.jasypt.digest.config.DigesterConfig;
import org.jasypt.salt.SaltGenerator;
import org.springframework.beans.factory.FactoryBean;
import org.springframework.beans.factory.InitializingBean;

/**
 * <p>
 *   Factory bean for creating digester objects from the <tt>encryption</tt> namespace
 *   elements. <strong>Do not use directly</strong>.
 * </p>
 * <p>
 *   Since 1.9.4, the <tt>profile</tt> attribute (property <tt>profile</tt>) selects
 *   the {@link CryptoPolicy} profile that supplies the default settings of the
 *   created digester (only <tt>digest.*</tt> and <tt>password.*</tt> profiles,
 *   for example <tt>password.strong</tt>).
 *   The profile is applied with the digester's own <tt>setProfile</tt> method, so it
 *   only supplies defaults: explicitly set attributes (<tt>algorithm</tt>, <tt>iterations</tt>,
 *   <tt>salt-size-bytes</tt>, <tt>string-output-type</tt>...)
 *   and the <tt>config-bean</tt> always take precedence over it, and the profile
 *   values can be overridden externally (system properties, environment variables,
 *   <tt>jasypt-crypto.properties</tt>). The profile name is validated and resolved
 *   through {@link CryptoPolicy} when the object is created, so an unknown name, a
 *   profile of the wrong kind or an invalid configured profile value makes the bean
 *   creation fail with an <tt>IllegalArgumentException</tt> (or an
 *   <tt>EncryptionInitializationException</tt> for invalid configured values).
 * </p>
 * <p>
 *   Since 1.9.4, the <tt>crypto-provider</tt> attribute (property
 *   <tt>cryptoProvider</tt>) references a {@link CryptoProvider} bean that the
 *   created digester uses for all its cryptographic primitives, with precedence over
 *   the <tt>CryptoProvider</tt> of the <tt>config-bean</tt> and over the global default
 *   provider.
 * </p>
 * <p>
 *   When neither is specified, the created object behaves exactly as before.
 * </p>
 * 
 * @since 1.9.0
 * 
 * @author Daniel Fern&aacute;ndez
 * 
 */
public final class DigesterFactoryBean 
        implements FactoryBean<Object>, InitializingBean {

    static final int DIGESTER_TYPE_BYTE = 0;
    static final int DIGESTER_TYPE_STRING = 1;
    
    private final int digesterType;

    private boolean singleton = true;
    private Object singletonInstance = null;
    
    
    private boolean algorithmSet = false;
    private String algorithm = null;
    
    private boolean configSet = false;
    private DigesterConfig config = null;
    
    private boolean iterationsSet = false;
    private Integer iterations = null;

    private boolean invertPositionOfPlainSaltInEncryptionResultsSet = false;
    private Boolean invertPositionOfPlainSaltInEncryptionResults = null;

    private boolean invertPositionOfSaltInMessageBeforeDigestingSet = false;
    private Boolean invertPositionOfSaltInMessageBeforeDigesting = null;
    
    private boolean providerSet = false;
    private Provider provider = null;
    
    private boolean providerNameSet = false;
    private String providerName = null;
    
    private boolean poolSizeSet = false;
    private Integer poolSize = null;
    
    private boolean saltGeneratorSet = false;
    private SaltGenerator saltGenerator = null;
    
    private boolean saltSizeBytesSet = false;
    private Integer saltSizeBytes = null;
    
    private boolean useLenientSaltSizeCheckSet = false;
    private Boolean useLenientSaltSizeCheck = null;
    
    private boolean stringOutputTypeSet = false;
    private String stringOutputType = null;
    
    private boolean unicodeNormalizationIgnoredSet = false;
    private Boolean unicodeNormalizationIgnored = null;
    
    private boolean prefixSet = false;
    private String prefix = null;
    
    private boolean suffixSet = false;
    private String suffix = null;

    private boolean profileSet = false;
    private String profile = null;

    private boolean cryptoProviderSet = false;
    private CryptoProvider cryptoProvider = null;

    
    
    
    public DigesterFactoryBean(final int encryptorType) {
        super();
        this.digesterType = encryptorType;
    }



    public final void setSingleton(boolean singleton) {
        this.singleton = singleton;
    }
    
    
    public final boolean isSingleton() {
        return this.singleton;
    }

    

    public void setAlgorithm(final String algorithm) {
        this.algorithm = algorithm;
        this.algorithmSet = true;
    }

    
    public void setConfig(final DigesterConfig config) {
        this.config = config;
        this.configSet = true;
    }


    public void setIterations(final Integer iterations) {
        this.iterations = iterations;
        this.iterationsSet =  true;
    }


    public void setPoolSize(final Integer poolSize) {
        this.poolSize = poolSize;
        this.poolSizeSet = true;
    }


    public void setProvider(final Provider provider) {
        this.provider = provider;
        this.providerSet = true;
    }

    
    public void setProviderName(final String providerName) {
        this.providerName = providerName;
        this.providerNameSet = true;
    }


    public void setSaltGenerator(final SaltGenerator saltGenerator) {
        this.saltGenerator = saltGenerator;
        this.saltGeneratorSet = true;
    }
    
    
    public void setInvertPositionOfPlainSaltInEncryptionResults(
            final Boolean invertPositionOfPlainSaltInEncryptionResults) {
        this.invertPositionOfPlainSaltInEncryptionResults = invertPositionOfPlainSaltInEncryptionResults;
        this.invertPositionOfPlainSaltInEncryptionResultsSet = true;
    }


    public void setInvertPositionOfSaltInMessageBeforeDigesting(
            final Boolean invertPositionOfSaltInMessageBeforeDigesting) {
        this.invertPositionOfSaltInMessageBeforeDigesting = invertPositionOfSaltInMessageBeforeDigesting;
        this.invertPositionOfSaltInMessageBeforeDigestingSet = true;
    }


    public void setSaltSizeBytes(final Integer saltSizeBytes) {
        this.saltSizeBytes = saltSizeBytes;
        this.saltSizeBytesSet = true;
    }


    public void setUseLenientSaltSizeCheck(final Boolean useLenientSaltSizeCheck) {
        this.useLenientSaltSizeCheck = useLenientSaltSizeCheck;
        this.useLenientSaltSizeCheckSet = true;
    }


    public void setStringOutputType(final String stringOutputType) {
        this.stringOutputType = stringOutputType;
        this.stringOutputTypeSet = true;
    }


    public void setUnicodeNormalizationIgnored(final Boolean unicodeNormalizationIgnored) {
        this.unicodeNormalizationIgnored = unicodeNormalizationIgnored;
        this.unicodeNormalizationIgnoredSet = true;
    }


    public void setPrefix(final String prefix) {
        this.prefix = prefix;
        this.prefixSet = true;
    }


    public void setSuffix(final String suffix) {
        this.suffix = suffix;
        this.suffixSet = true;
    }


    /**
     * Sets the name of the {@link CryptoPolicy} profile (<tt>digest.*</tt> or
     * <tt>password.*</tt>) that supplies the default settings of the created
     * digester.
     *
     * @param profile the profile name.
     * @since 1.9.4
     */
    public void setProfile(final String profile) {
        this.profile = profile;
        this.profileSet = true;
    }


    /**
     * Sets the {@link CryptoProvider} to be used by the created digester.
     *
     * @param cryptoProvider the crypto provider.
     * @since 1.9.4
     */
    public void setCryptoProvider(final CryptoProvider cryptoProvider) {
        this.cryptoProvider = cryptoProvider;
        this.cryptoProviderSet = true;
    }



    public final void afterPropertiesSet() throws Exception {
        if (this.singleton) {
            this.singletonInstance = computeObject();
        }
    }


    public Object getObject() throws Exception {
        if (this.singleton) {
            return this.singletonInstance;
        }
        return computeObject();
    }



    private synchronized Object computeObject() throws Exception {

        Object digester = null;
        
        if (isPooled()) {
            
            if (this.digesterType == DIGESTER_TYPE_BYTE) {
                digester = new PooledByteDigester();
            } else if (this.digesterType == DIGESTER_TYPE_STRING) {
                digester = new PooledStringDigester();
            } else  {
                throw new IllegalArgumentException("Unknown digester type: " + this.digesterType);
            }
            
            if (this.poolSizeSet && this.poolSize != null) {
                final Statement st = 
                        new Statement(
                                digester, 
                                "setPoolSize", 
                                new Object[] { this.poolSize });
                st.execute();
            }
            
        } else {
            
            if (this.digesterType == DIGESTER_TYPE_BYTE) {
                digester = new StandardByteDigester();
            } else if (this.digesterType == DIGESTER_TYPE_STRING) {
                digester = new StandardStringDigester();
            } else  {
                throw new IllegalArgumentException("Unknown digester type: " + this.digesterType);
            }
            
        }
        
        if (this.profileSet && this.profile != null) {
            CryptoPolicyProfiles.validateDigesterProfile(this.profile);
            final Statement st = 
                    new Statement(
                            digester, 
                            "setProfile", 
                            new Object[] { this.profile });
            st.execute();
        }
        if (this.cryptoProviderSet && this.cryptoProvider != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setCryptoProvider", 
                            new Object[] { this.cryptoProvider });
            st.execute();
        }
        if (this.algorithmSet) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setAlgorithm", 
                            new Object[] { this.algorithm });
            st.execute();
        }
        if (this.configSet) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setConfig", 
                            new Object[] { this.config });
            st.execute();
        }
        if (this.iterationsSet && this.iterations != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setIterations", 
                            new Object[] { this.iterations });
            st.execute();
        }
        if (this.invertPositionOfSaltInMessageBeforeDigestingSet && this.invertPositionOfSaltInMessageBeforeDigesting != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setInvertPositionOfSaltInMessageBeforeDigesting", 
                            new Object[] { this.invertPositionOfSaltInMessageBeforeDigesting });
            st.execute();
        }
        if (this.invertPositionOfPlainSaltInEncryptionResultsSet && this.invertPositionOfPlainSaltInEncryptionResults != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setInvertPositionOfPlainSaltInEncryptionResults", 
                            new Object[] { this.invertPositionOfPlainSaltInEncryptionResults });
            st.execute();
        }
        if (this.providerSet) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setProvider", 
                            new Object[] { this.provider });
            st.execute();
        }
        if (this.providerNameSet) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setProviderName", 
                            new Object[] { this.providerName });
            st.execute();
        }
        if (this.saltGeneratorSet) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setSaltGenerator", 
                            new Object[] { this.saltGenerator });
            st.execute();
        }
        if (this.saltSizeBytesSet && this.saltSizeBytes != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setSaltSizeBytes", 
                            new Object[] { this.saltSizeBytes });
            st.execute();
        }
        if (this.useLenientSaltSizeCheckSet && this.useLenientSaltSizeCheck != null) {
            final Statement st = 
                    new Statement(
                            digester, 
                            "setUseLenientSaltSizeCheck", 
                            new Object[] { this.useLenientSaltSizeCheck });
            st.execute();
        }
        
        if (digester instanceof StringDigester) {
            
            if (this.stringOutputTypeSet) {
                final Statement st = 
                        new Statement(
                                digester, 
                                "setStringOutputType", 
                                new Object[] { this.stringOutputType });
                st.execute();
            }
            if (this.unicodeNormalizationIgnoredSet) {
                final Statement st = 
                        new Statement(
                                digester, 
                                "setUnicodeNormalizationIgnored", 
                                new Object[] { this.unicodeNormalizationIgnored });
                st.execute();
            }
            if (this.prefixSet) {
                final Statement st = 
                        new Statement(
                                digester, 
                                "setPrefix", 
                                new Object[] { this.prefix });
                st.execute();
            }
            if (this.suffixSet) {
                final Statement st = 
                        new Statement(
                                digester, 
                                "setSuffix", 
                                new Object[] { this.suffix });
                st.execute();
            }
            
        }
        
        return digester;
    
    }

    
    
    public Class<?> getObjectType() {
        if (this.digesterType == DIGESTER_TYPE_BYTE) {
            return ByteDigester.class;
        } else if (this.digesterType == DIGESTER_TYPE_STRING) {
            return StringDigester.class;
        } else {
            throw new IllegalArgumentException("Unknown digester type: " + this.digesterType);
        }
    }

    
    
    
    private boolean isPooled() {
        if (this.poolSizeSet && this.poolSize != null) {
            return true;
        }
        if (this.configSet && this.config != null) {
            return this.config.getPoolSize() != null;
        }
        return false;
    }
    


    



}

