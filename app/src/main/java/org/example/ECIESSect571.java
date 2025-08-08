package org.example;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

public class ECIESSect571 {
    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static KeyPair generateECKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg =
            KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        ECGenParameterSpec ecSpec = new ECGenParameterSpec("sect571r1");
        kpg.initialize(ecSpec, new SecureRandom());
        return kpg.generateKeyPair();
    }

    public static byte[] encrypt(byte[] plaintext, PublicKey publicKey)
        throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("ECIES", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, new SecureRandom());
        return cipher.doFinal(plaintext);
    }

    public static byte[] decrypt(byte[] ciphertext, PrivateKey privateKey)
        throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("ECIES", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(ciphertext);
    }

    public static String publicKeyToBase64(PublicKey publicKey) {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    public static PublicKey publicKeyFromBase64(String b64) throws GeneralSecurityException {
        byte[] encoded = Base64.getDecoder().decode(b64);
        KeyFactory kf = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(encoded);
        return kf.generatePublic(spec);
    }

    public static String publicKeyToPEM(PublicKey publicKey) throws IOException {
        return writePEM("PUBLIC KEY", publicKey.getEncoded());
    }

    public static String privateKeyToPEM(PrivateKey privateKey) throws IOException {
        return writePEM("PRIVATE KEY", privateKey.getEncoded());
    }

    private static String writePEM(String type, byte[] encoded) throws IOException {
        StringWriter sw = new StringWriter();
        try (PemWriter pw = new PemWriter(sw)) {
            pw.writeObject(new PemObject(type, encoded));
        }
        return sw.toString();
    }

    public static PublicKey publicKeyFromPEM(String pem)
        throws IOException, GeneralSecurityException {
        byte[] keyBytes = readPEM(pem);
        KeyFactory kf = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        return kf.generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    public static PrivateKey privateKeyFromPEM(String pem)
        throws IOException, GeneralSecurityException {
        byte[] keyBytes = readPEM(pem);
        KeyFactory kf = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        return kf.generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
    }

    private static byte[] readPEM(String pem) throws IOException {
        try (Reader sr = new StringReader(pem); PemReader pr = new PemReader(sr)) {
            PemObject po = pr.readPemObject();
            return po.getContent();
        }
    }
}
