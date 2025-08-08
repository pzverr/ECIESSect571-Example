package org.example;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

public class App {
    public static void main(String[] args) {
        try {
            KeyPair keyPair = ECIESSect571.generateECKeyPair();

            PublicKey pk = keyPair.getPublic();
            System.out.println("publicKey=" + BinASCII.hexlify(pk.getEncoded()));
            PrivateKey prk = keyPair.getPrivate();
            System.out.println("privateKey=" + BinASCII.hexlify(prk.getEncoded()));

            String message = "Привет, ECIES на sect571r1!";

            byte[] cipherBytes = ECIESSect571.encrypt(message.getBytes(StandardCharsets.UTF_8), pk);
            System.out.println("cipherBytes=" + BinASCII.hexlify(cipherBytes));

            byte[] decrypted = ECIESSect571.decrypt(cipherBytes, prk);
            String decryptedText = new String(decrypted, StandardCharsets.UTF_8);
            System.out.println("decryptedText=" + decryptedText);

        } catch (GeneralSecurityException e) {
            e.printStackTrace();
            System.err.println(e.getMessage());
        }
    }
}
