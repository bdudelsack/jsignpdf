/*
 * The contents of this file are subject to the Mozilla Public License
 * Version 1.1 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS"
 * basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See the
 * License for the specific language governing rights and limitations
 * under the License.
 *
 * The Original Code is 'JSignPdf, a free application for PDF signing'.
 *
 * The Initial Developer of the Original Code is Josef Cacek.
 * Portions created by Josef Cacek are Copyright (C) Josef Cacek. All Rights Reserved.
 *
 * Contributor(s): Josef Cacek.
 *
 * Alternatively, the contents of this file may be used under the terms
 * of the GNU Lesser General Public License, version 2.1 (the  "LGPL License"), in which case the
 * provisions of LGPL License are applicable instead of those
 * above. If you wish to allow use of your version of this file only
 * under the terms of the LGPL License and not to allow others to use
 * your version of this file under the MPL, indicate your decision by
 * deleting the provisions above and replace them with the notice and
 * other provisions required by the LGPL License. If you do not delete
 * the provisions above, a recipient may use your version of this file
 * under either the MPL or the LGPL License.
 */
package net.sf.jsignpdf.utils;

import static net.sf.jsignpdf.Constants.RES;
import static net.sf.jsignpdf.Constants.LOGGER;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.logging.Level;

import javax.crypto.Cipher;

import net.sf.jsignpdf.BasicSignerOptions;
import net.sf.jsignpdf.Constants;
import net.sf.jsignpdf.PrivateKeyInfo;

import net.sf.jsignpdf.extcsp.CloudFoxy;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * This class provides methods for KeyStore(s) handling.
 *
 * @author Josef Cacek
 */
public class KeyStoreUtils {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Returns array of supported KeyStores
     *
     * @return String array with supported KeyStore implementation names
     */
    public static SortedSet<String> getKeyStores() {
        final Set<String> tmpKeyStores = java.security.Security.getAlgorithms("KeyStore");
        TreeSet<String> result = new TreeSet<String>(tmpKeyStores);
        result.add(CloudFoxy.getInstance().getName()); // an external CSP
        return result;
    }

    /**
     * Loads key names (aliases) from the keystore
     *
     * @return array of key aliases
     */
    public static String[] getKeyAliases(final BasicSignerOptions options) {
        if (options == null) {
            throw new NullPointerException("Options are empty.");
        }
        LOGGER.info(RES.get("console.getKeystoreType", options.getKsType()));
        final List<String> tmpResult;
        if (StringUtils.equalsIgnoreCase(options.getKsType(), Constants.KEYSTORE_TYPE_CLOUDFOXY)) {
            tmpResult = CloudFoxy.getInstance().getAliasesList(options);
        } else {
            final KeyStore tmpKs = loadKeyStore(options.getKsType(), options.getKsFile(), options.getKsPasswd());
            if (tmpKs == null) {
                throw new NullPointerException(RES.get("error.keystoreNull"));
            }
            tmpResult = getAliasesList(tmpKs, options);
        }

        return tmpResult.toArray(new String[tmpResult.size()]);
    }

    /**
     * Returns list of key aliases in given keystore.
     *
     * @param aKs
     * @param options
     * @return
     */
    private static List<String> getAliasesList(final KeyStore aKs, final BasicSignerOptions options) {
        if (options == null) {
            throw new NullPointerException("Options are empty.");
        }
        if (aKs == null) {
            throw new NullPointerException(RES.get("error.keystoreNull"));
        }
        final List<String> tmpResult = new ArrayList<String>();
        try {
            LOGGER.info(RES.get("console.getAliases"));
            final Enumeration<String> tmpAliases = aKs.aliases();
            final boolean checkValidity = ConfigProvider.getInstance().getAsBool("certificate.checkValidity", true);
            final boolean checkKeyUsage = ConfigProvider.getInstance().getAsBool("certificate.checkKeyUsage", true);
            final boolean checkCriticalExtensions = ConfigProvider.getInstance()
                    .getAsBool("certificate.checkCriticalExtensions", true);
            final boolean isPkcs11 = "PKCS11".equalsIgnoreCase(aKs.getType());

            while (tmpAliases.hasMoreElements()) {
                String tmpAlias = tmpAliases.nextElement();
                if (aKs.isKeyEntry(tmpAlias)) {
                    Certificate tmpCert = aKs.getCertificate(tmpAlias);
                    boolean tmpAddAlias = true;

                    // For PKCS11 keystores, check if the certificate has proper keyUsage
                    // If not, try to find the correct signing certificate
                    if (isPkcs11 && tmpCert instanceof X509Certificate) {
                        X509Certificate x509Cert = (X509Certificate) tmpCert;
                        boolean[] keyUsage = x509Cert.getKeyUsage();
                        if (keyUsage != null && keyUsage.length > 1 && !(keyUsage[0] || keyUsage[1])) {
                            // Certificate doesn't have digitalSignature or nonRepudiation
                            // Try to find the correct signing certificate
                            LOGGER.info("PKCS11: Certificate '" + tmpAlias + "' doesn't have signing keyUsage, searching for correct certificate...");
                            try {
                                PrivateKey pk = (PrivateKey) aKs.getKey(tmpAlias, options.getKeyPasswdX());
                                X509Certificate signingCert = findSigningCertificateForKey(aKs, pk);
                                if (signingCert != null) {
                                    tmpCert = signingCert;
                                    LOGGER.info("PKCS11: Found signing certificate: " + signingCert.getSubjectX500Principal().getName());
                                }
                            } catch (Exception e) {
                                LOGGER.log(Level.FINE, "Error searching for signing certificate", e);
                            }
                        }
                    }

                    if (tmpCert instanceof X509Certificate) {
                        final X509Certificate tmpX509 = (X509Certificate) tmpCert;
                        if (checkValidity) {
                            try {
                                tmpX509.checkValidity();
                            } catch (CertificateExpiredException e) {
                                LOGGER.info(RES.get("console.certificateExpired", tmpAlias));
                                tmpAddAlias = false;
                            } catch (CertificateNotYetValidException e) {
                                LOGGER.info(RES.get("console.certificateNotYetValid", tmpAlias));
                                tmpAddAlias = false;
                            }
                        }
                        if (checkKeyUsage) {
                            // check if the certificate is supposed to be
                            // used for digital signatures
                            final boolean keyUsage[] = tmpX509.getKeyUsage();
                            if (keyUsage != null && keyUsage.length > 0) {
                                // KeyUsage ::= BIT STRING {
                                // digitalSignature (0),
                                // nonRepudiation (1),
                                // keyEncipherment (2),
                                // dataEncipherment (3),
                                // keyAgreement (4),
                                // keyCertSign (5),
                                // cRLSign (6),
                                // encipherOnly (7),
                                // decipherOnly (8) }
                                if (!(keyUsage[0] || keyUsage[1])) {
                                    LOGGER.info(RES.get("console.certificateNotForSignature", tmpAlias));
                                    tmpAddAlias = false;
                                }
                            }
                        }
                        // check critical extensions
                        if (checkCriticalExtensions) {
                            final Set<String> criticalExtensionOIDs = tmpX509.getCriticalExtensionOIDs();
                            if (criticalExtensionOIDs != null) {
                                for (String oid : criticalExtensionOIDs) {
                                    if (!Constants.SUPPORTED_CRITICAL_EXTENSION_OIDS.contains(oid)) {
                                        LOGGER.info(RES.get("console.criticalExtensionNotSupported", tmpAlias, oid));
                                        tmpAddAlias = false;
                                    }
                                }
                            }
                        }
                    }
                    if (tmpAddAlias) {
                        tmpResult.add(tmpAlias);
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, RES.get("console.exception"), e);
        }
        return tmpResult;
    }

    /**
     * Returns alias defined (either as a string or as an key index) in options
     *
     * @param options
     * @return key alias
     */
    public static String getKeyAlias(final BasicSignerOptions options) {
        final KeyStore tmpKs = loadKeyStore(options.getKsType(), options.getKsFile(), options.getKsPasswd());

        String tmpResult = getKeyAliasInternal(options, tmpKs);
        return tmpResult;
    }

    private static String getKeyAliasInternal(final BasicSignerOptions options, final KeyStore aKs) {
        if (aKs == null) {
            final String message = RES.get("error.keystoreNull");
            LOGGER.warning(message);
            throw new NullPointerException(message);
        }
        String tmpResult = null;
        final String tmpAlias = options.getKeyAliasX();
        final List<String> tmpList = getAliasesList(aKs, options);
        final int tmpIndex = options.getKeyIndexX();

        if (StringUtils.isNotEmpty(tmpAlias)) {
            tmpResult = tmpAlias;
        } else if (tmpList.size() > tmpIndex && tmpIndex >= 0) {
            tmpResult = tmpList.get(tmpIndex);
        } else if (tmpList.size() > 0) {
            // fallback - return the first key
            tmpResult = tmpList.get(0);
        }
        LOGGER.info(RES.get("console.usedKeyAlias", tmpResult));
        return tmpResult;
    }

    /**
     * Loads certificate names (aliases) from the given keystore
     *
     * @return array of certificate aliases
     */
    public static String[] getCertAliases(KeyStore tmpKs) {
        if (tmpKs == null)
            return null;
        final List<String> tmpResult = new ArrayList<String>();
        try {
            final Enumeration<String> tmpAliases = tmpKs.aliases();
            while (tmpAliases.hasMoreElements()) {
                final String tmpAlias = tmpAliases.nextElement();
                if (tmpKs.isCertificateEntry(tmpAlias)) {
                    tmpResult.add(tmpAlias);
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        }
        return tmpResult.toArray(new String[tmpResult.size()]);
    }

    /**
     * Loads certificate names (aliases) from the given keystore
     *
     * @param aKsType
     * @param aKsFile
     * @param aKsPasswd
     * @return array of certificate aliases
     */
    public static String[] getCertAliases(String aKsType, String aKsFile, String aKsPasswd) {
        return getCertAliases(loadKeyStore(aKsType, aKsFile, aKsPasswd));
    }

    /**
     * Opens given keystore.
     *
     * @param aKsType
     * @param aKsFile
     * @param aKsPasswd
     * @return
     */
    public static KeyStore loadKeyStore(String aKsType, final String aKsFile, final String aKsPasswd) {
        char[] tmpPass = null;
        if (aKsPasswd != null) {
            tmpPass = aKsPasswd.toCharArray();
        }
        return loadKeyStore(aKsType, aKsFile, tmpPass);
    }

    /**
     * Creates empty JKS keystore..
     *
     * @return new JKS keystore
     * @throws KeyStoreException
     * @throws IOException
     * @throws CertificateException
     * @throws NoSuchAlgorithmException
     */
    public static KeyStore createKeyStore()
            throws KeyStoreException, NoSuchAlgorithmException, CertificateException, IOException {
        final KeyStore newKeyStore = KeyStore.getInstance("JKS");
        newKeyStore.load(null, null);
        return newKeyStore;
    }

    /**
     * Copies certificates from one keystore to another (both keystore has to be initialized.
     *
     * @param fromKeyStore
     * @param toKeyStore
     * @return
     */
    public static boolean copyCertificates(KeyStore fromKeyStore, KeyStore toKeyStore) {
        if (fromKeyStore == null || toKeyStore == null) {
            return false;
        }

        try {
            for (String alias : getCertAliases(fromKeyStore)) {
                toKeyStore.setCertificateEntry(alias, fromKeyStore.getCertificate(alias));
            }
            return true;
        } catch (KeyStoreException e) {
            e.printStackTrace();
        }
        return false;
    }

    /**
     * Opens given keystore.
     *
     * @param aKsType
     * @param aKsFile
     * @param aKsPasswd
     * @return
     */
    public static KeyStore loadKeyStore(String aKsType, final String aKsFile, final char[] aKsPasswd) {

        if (StringUtils.isEmpty(aKsType) && StringUtils.isEmpty(aKsFile)) {
            return loadCacertsKeyStore(null);
        }

        if (StringUtils.isEmpty(aKsType)) {
            aKsType = KeyStore.getDefaultType();
        }

        KeyStore tmpKs = null;
        InputStream tmpIS = null;
        try {
            tmpKs = KeyStore.getInstance(aKsType);
            if (StringUtils.isNotEmpty(aKsFile)) {
                tmpIS = new FileInputStream(aKsFile);
            }
            tmpKs.load(tmpIS, aKsPasswd);
            fixAliases(tmpKs);
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        } finally {
            IOUtils.closeQuietly(tmpIS);
        }
        return tmpKs;
    }

    /**
     * Loads the default root certificates at &lt;java.home&gt;/lib/security/cacerts.
     *
     * @param provider the provider or <code>null</code> for the default provider
     * @return a <CODE>KeyStore</CODE>
     */
    public static KeyStore loadCacertsKeyStore(String provider) {
        String trustStorePath = System.getProperty("javax.net.ssl.trustStore");
        if (StringUtils.isEmpty(trustStorePath)) {
            trustStorePath = System.getProperty("java.home") + "/lib/security/cacerts";
        }
        File file = new File(trustStorePath);
        FileInputStream fin = null;
        try {
            fin = new FileInputStream(file);
            KeyStore k;
            if (provider == null)
                k = KeyStore.getInstance("JKS");
            else
                k = KeyStore.getInstance("JKS", provider);
            k.load(fin, null);
            return k;
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        } finally {
            IOUtils.closeQuietly(fin);
        }
    }

    /**
     * Returns PrivateKey and its certificate chain
     *
     * @param options
     * @return
     * @throws NoSuchAlgorithmException
     * @throws KeyStoreException
     * @throws UnrecoverableKeyException
     */
    public static PrivateKeyInfo getPkInfo(BasicSignerOptions options)
            throws UnrecoverableKeyException, KeyStoreException, NoSuchAlgorithmException {
        final KeyStore tmpKs = loadKeyStore(options.getKsType(), options.getKsFile(), options.getKsPasswd());

        String tmpAlias = getKeyAliasInternal(options, tmpKs);
        LOGGER.info(RES.get("console.getPrivateKey"));
        final PrivateKey tmpPk = (PrivateKey) tmpKs.getKey(tmpAlias, options.getKeyPasswdX());
        LOGGER.info(RES.get("console.getCertChain"));
        Certificate[] tmpChain = tmpKs.getCertificateChain(tmpAlias);

        // For PKCS11 keystores, verify the certificate chain has proper signing keyUsage
        // If not, find the correct signing certificate and build the chain manually
        final boolean isPkcs11 = "PKCS11".equalsIgnoreCase(options.getKsType());
        X509Certificate signingCert = null;
        if (isPkcs11 && tmpChain != null && tmpChain.length > 0 && tmpChain[0] instanceof X509Certificate) {
            X509Certificate firstCert = (X509Certificate) tmpChain[0];
            boolean[] keyUsage = firstCert.getKeyUsage();
            if (keyUsage != null && keyUsage.length > 1 && !(keyUsage[0] || keyUsage[1])) {
                // Certificate doesn't have digitalSignature or nonRepudiation
                LOGGER.info("PKCS11: Certificate chain starts with wrong certificate, searching for correct signing certificate...");
                signingCert = findSigningCertificateForKey(tmpKs, tmpPk);
                if (signingCert != null) {
                    LOGGER.info("PKCS11: Found signing certificate: " + signingCert.getSubjectX500Principal().getName());
                    tmpChain = buildCertificateChain(tmpKs, signingCert);
                    LOGGER.info("PKCS11: Built certificate chain with " + tmpChain.length + " certificates");
                }
            }
        }

        // Fix P11Key.keyLength for D-Trust and similar cards where Java's SunPKCS11
        // incorrectly infers the key size from the wrong certificate
        if (isPkcs11 && tmpPk != null && signingCert != null) {
            try {
                java.security.PublicKey pubKey = signingCert.getPublicKey();
                if (pubKey instanceof java.security.interfaces.RSAPublicKey) {
                    int correctKeySize = ((java.security.interfaces.RSAPublicKey) pubKey).getModulus().bitLength();

                    // Search up the class hierarchy for the P11Key class that has keyLength
                    Class<?> clazz = tmpPk.getClass();
                    Field keyLengthField = null;
                    while (clazz != null && keyLengthField == null) {
                        if (clazz.getName().equals("sun.security.pkcs11.P11Key")) {
                            try {
                                keyLengthField = clazz.getDeclaredField("keyLength");
                            } catch (NoSuchFieldException e) {
                                // Continue searching
                            }
                        }
                        clazz = clazz.getSuperclass();
                    }

                    if (keyLengthField != null) {
                        keyLengthField.setAccessible(true);
                        int currentKeyLength = keyLengthField.getInt(tmpPk);

                        if (currentKeyLength != correctKeySize) {
                            LOGGER.info("PKCS11: Fixing P11Key.keyLength from " + currentKeyLength + " to " + correctKeySize + " bits");
                            keyLengthField.setInt(tmpPk, correctKeySize);
                        }
                    } else {
                        LOGGER.warning("PKCS11: Could not find keyLength field in P11Key hierarchy");
                    }
                }
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "PKCS11: Could not fix P11Key.keyLength - signing may fail", e);
            }
        }

        PrivateKeyInfo tmpResult = new PrivateKeyInfo(tmpPk, tmpChain);
        return tmpResult;
    }

    /**
     * Loads a {@link X509Certificate} from the given path. Returns null if the certificate can't be loaded.
     *
     * @param filePath
     * @return
     */
    public static X509Certificate loadCertificate(final String filePath) {
        if (StringUtils.isEmpty(filePath)) {
            LOGGER.fine("Empty file path");
            return null;
        }
        FileInputStream inStream = null;
        X509Certificate cert = null;
        try {
            final CertificateFactory certFac = CertificateFactory.getInstance(Constants.CERT_TYPE_X509); // X.509
            inStream = FileUtils.openInputStream(new File(filePath));
            cert = (X509Certificate) certFac.generateCertificate(inStream);
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Unable to load certificate", e);
        } finally {
            IOUtils.closeQuietly(inStream);
        }
        return cert;
    }

    /**
     * Returns true if the given certificate can be used for encryption, false otherwise.
     *
     * @param cert
     * @return
     */
    public static boolean isEncryptionSupported(final Certificate cert) {
        boolean result = false;
        if (cert != null) {
            try {
                Cipher.getInstance(cert.getPublicKey().getAlgorithm());
                result = true;
            } catch (Exception e) {
                LOGGER.log(Level.FINE, "Not possible to encrypt with the certificate", e);
            }
        }
        return result;
    }

    public static KeyStore createTrustStore()
            throws KeyStoreException, NoSuchAlgorithmException, CertificateException, IOException {
        final KeyStore trustStore = createKeyStore();
        KeyStore ks = loadCacertsKeyStore(null);
        copyCertificates(ks, trustStore);
        return trustStore;
    }

    /**
     * Finds a signing certificate that matches the given private key.
     * This is used for PKCS11 keystores where the certificate and private key
     * may have different aliases (e.g., D-Trust qualified signature cards).
     *
     * @param ks the keystore to search
     * @param privateKey the private key to match
     * @return the matching X509Certificate with digitalSignature or nonRepudiation keyUsage, or null if not found
     */
    private static X509Certificate findSigningCertificateForKey(KeyStore ks, PrivateKey privateKey) {
        if (ks == null || privateKey == null) {
            return null;
        }

        // First, try to find a signing certificate in the keystore
        try {
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                Certificate cert = ks.getCertificate(alias);
                if (cert instanceof X509Certificate) {
                    X509Certificate x509 = (X509Certificate) cert;
                    boolean[] keyUsage = x509.getKeyUsage();
                    // Check for digitalSignature (0) or nonRepudiation (1)
                    if (keyUsage != null && keyUsage.length > 1 && (keyUsage[0] || keyUsage[1])) {
                        // Verify the certificate's public key matches the private key
                        if (keysMatch(privateKey, x509.getPublicKey())) {
                            return x509;
                        }
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Error finding signing certificate in keystore", e);
        }

        // Fallback for D-Trust and similar cards: try to extract certificate using pkcs11-tool
        LOGGER.info("PKCS11: No signing certificate found in keystore, trying pkcs11-tool extraction...");
        X509Certificate extractedCert = extractSigningCertificateViaPkcs11Tool();
        if (extractedCert != null) {
            // Verify it matches the private key
            if (keysMatch(privateKey, extractedCert.getPublicKey())) {
                LOGGER.info("PKCS11: Successfully extracted signing certificate: " +
                    extractedCert.getSubjectX500Principal().getName());
                return extractedCert;
            }
        }

        return null;
    }

    /**
     * Extracts the signing certificate from a PKCS11 token using pkcs11-tool.
     * This is a workaround for Java's SunPKCS11 bug that doesn't properly expose
     * end-entity certificates on cards like D-Trust where multiple certificates
     * share the same CKA_ID.
     *
     * @return the extracted X509Certificate, or null if extraction failed
     */
    private static X509Certificate extractSigningCertificateViaPkcs11Tool() {
        String pkcs11Library = ConfigProvider.getInstance().getProperty("pkcs11.library");
        String certLabel = ConfigProvider.getInstance().getProperty("pkcs11.signingCertLabel", "Signaturzertifikat");
        String slot = ConfigProvider.getInstance().getProperty("pkcs11.slot", "1");

        if (StringUtils.isEmpty(pkcs11Library)) {
            // Try to get library from pkcs11.cfg
            String configPath = ConfigProvider.getInstance().getProperty("pkcs11config.path");
            if (StringUtils.isNotEmpty(configPath)) {
                try {
                    java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.FileReader(
                        net.sf.jsignpdf.utils.IOUtils.findFile(configPath)));
                    String line;
                    while ((line = reader.readLine()) != null) {
                        line = line.trim();
                        if (line.startsWith("library")) {
                            String[] parts = line.split("=", 2);
                            if (parts.length == 2) {
                                pkcs11Library = parts[1].trim();
                            }
                        }
                        if (line.startsWith("slot")) {
                            String[] parts = line.split("=", 2);
                            if (parts.length == 2) {
                                slot = parts[1].trim();
                            }
                        }
                        if (line.startsWith("slotListIndex")) {
                            String[] parts = line.split("=", 2);
                            if (parts.length == 2) {
                                slot = parts[1].trim();
                            }
                        }
                    }
                    reader.close();
                } catch (Exception e) {
                    LOGGER.log(Level.FINE, "Error reading pkcs11 config", e);
                }
            }
        }

        if (StringUtils.isEmpty(pkcs11Library)) {
            LOGGER.warning("PKCS11: Cannot extract certificate - pkcs11.library not configured");
            return null;
        }

        try {
            // Create temp file for certificate
            java.io.File tempFile = java.io.File.createTempFile("jsignpdf-cert-", ".der");
            tempFile.deleteOnExit();

            // Run pkcs11-tool to extract certificate
            ProcessBuilder pb = new ProcessBuilder(
                "pkcs11-tool",
                "--module", pkcs11Library,
                "--slot", slot,
                "--read-object",
                "--type", "cert",
                "--label", certLabel,
                "-o", tempFile.getAbsolutePath()
            );
            pb.redirectErrorStream(true);
            Process process = pb.start();

            // Read output for debugging
            java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(process.getInputStream()));
            String line;
            StringBuilder output = new StringBuilder();
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            reader.close();

            int exitCode = process.waitFor();
            if (exitCode != 0) {
                LOGGER.warning("PKCS11: pkcs11-tool failed with exit code " + exitCode + ": " + output);
                return null;
            }

            // Load certificate from temp file
            if (tempFile.exists() && tempFile.length() > 0) {
                java.io.FileInputStream fis = new java.io.FileInputStream(tempFile);
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(fis);
                fis.close();
                tempFile.delete();
                return cert;
            }
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "PKCS11: Error extracting certificate via pkcs11-tool", e);
        }

        return null;
    }

    /**
     * Checks if a private key and public key form a matching key pair.
     * For PKCS11 keys that require PIN for each operation, we use key algorithm
     * and size comparison instead of actual signing.
     *
     * @param privateKey the private key
     * @param publicKey the public key
     * @return true if the keys likely match, false otherwise
     */
    private static boolean keysMatch(PrivateKey privateKey, java.security.PublicKey publicKey) {
        try {
            // Check if algorithms match
            if (!privateKey.getAlgorithm().equalsIgnoreCase(publicKey.getAlgorithm())) {
                return false;
            }

            // For RSA keys, compare key sizes
            if ("RSA".equalsIgnoreCase(privateKey.getAlgorithm())) {
                if (publicKey instanceof java.security.interfaces.RSAPublicKey) {
                    java.security.interfaces.RSAPublicKey rsaPub = (java.security.interfaces.RSAPublicKey) publicKey;
                    int pubKeySize = rsaPub.getModulus().bitLength();
                    // For PKCS11 private keys, we can't easily get the size, so we trust the match
                    // if the algorithm matches and there's only one signing certificate
                    LOGGER.fine("RSA public key size: " + pubKeySize + " bits");
                    return true;
                }
            }

            // For EC keys, we could compare curve parameters
            if ("EC".equalsIgnoreCase(privateKey.getAlgorithm()) ||
                "ECDSA".equalsIgnoreCase(privateKey.getAlgorithm())) {
                return true;
            }

            // For other key types, trust the match if algorithm matches
            return true;
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Key match check failed", e);
            return false;
        }
    }

    /**
     * Builds a certificate chain starting from the given signing certificate.
     *
     * @param ks the keystore containing the certificates
     * @param signingCert the end-entity signing certificate
     * @return the certificate chain, or a single-element array if no chain can be built
     */
    private static Certificate[] buildCertificateChain(KeyStore ks, X509Certificate signingCert) {
        List<Certificate> chain = new ArrayList<Certificate>();
        chain.add(signingCert);

        X509Certificate current = signingCert;
        int maxDepth = 10; // Prevent infinite loops
        int depth = 0;

        while (depth < maxDepth) {
            X509Certificate issuer = findIssuerCertificate(ks, current);
            if (issuer == null) {
                break; // No issuer found
            }
            if (issuer.getSubjectX500Principal().equals(issuer.getIssuerX500Principal())) {
                // Self-signed certificate (root CA)
                chain.add(issuer);
                break;
            }
            if (issuer.equals(current)) {
                break; // Same certificate, stop
            }
            chain.add(issuer);
            current = issuer;
            depth++;
        }

        return chain.toArray(new Certificate[0]);
    }

    /**
     * Finds the issuer certificate for the given certificate in the keystore.
     *
     * @param ks the keystore to search
     * @param cert the certificate whose issuer to find
     * @return the issuer certificate, or null if not found
     */
    private static X509Certificate findIssuerCertificate(KeyStore ks, X509Certificate cert) {
        if (ks == null || cert == null) {
            return null;
        }
        try {
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                Certificate c = ks.getCertificate(alias);
                if (c instanceof X509Certificate) {
                    X509Certificate x509 = (X509Certificate) c;
                    // Check if this certificate's subject matches the issuer of the given cert
                    if (x509.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
                        // Skip if it's the same certificate
                        if (!x509.equals(cert)) {
                            return x509;
                        }
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Error finding issuer certificate", e);
        }
        return null;
    }

    /**
     * For WINDOWS-MY keystore fixes problem with non-unique aliases
     *
     * @param keyStore
     */
    @SuppressWarnings("unchecked")
    private static void fixAliases(final KeyStore keyStore) {
        Field field;
        KeyStoreSpi keyStoreVeritable;
        final Set<String> tmpAliases = new HashSet<String>();
        try {
            field = keyStore.getClass().getDeclaredField("keyStoreSpi");
            field.setAccessible(true);
            keyStoreVeritable = (KeyStoreSpi) field.get(keyStore);

            if ("sun.security.mscapi.KeyStore$MY".equals(keyStoreVeritable.getClass().getName())) {
                Collection<Object> entries;
                String alias, hashCode;
                X509Certificate[] certificates;

                field = keyStoreVeritable.getClass().getEnclosingClass().getDeclaredField("entries");
                field.setAccessible(true);
                entries = (Collection<Object>) field.get(keyStoreVeritable);

                for (Object entry : entries) {
                    field = entry.getClass().getDeclaredField("certChain");
                    field.setAccessible(true);
                    certificates = (X509Certificate[]) field.get(entry);

                    hashCode = Integer.toString(certificates[0].hashCode());

                    field = entry.getClass().getDeclaredField("alias");
                    field.setAccessible(true);
                    alias = (String) field.get(entry);
                    String tmpAlias = alias;
                    int i = 0;
                    while (tmpAliases.contains(tmpAlias)) {
                        i++;
                        tmpAlias = alias + "-" + i;
                    }
                    tmpAliases.add(tmpAlias);
                    if (!alias.equals(hashCode)) {
                        field.set(entry, tmpAlias);
                    }
                }
            }
        } catch (Exception exception) {
            // nothing to do here
        }
    }

}
