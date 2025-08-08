package org.example;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ECIESSect571Test {
    @Test
    @DisplayName("Генерация ключей sect571r1 должна возвращать корректные EC-ключи")
    void keyGenerationShouldProduceECKeys() throws Exception {
        KeyPair kp = ECIESSect571.generateECKeyPair();

        assertNotNull(kp.getPublic(), "Публичный ключ не должен быть null");
        assertNotNull(kp.getPrivate(), "Приватный ключ не должен быть null");
        assertEquals(
            "EC", kp.getPublic().getAlgorithm(), "Алгоритм публичного ключа должен быть EC");
        assertEquals(
            "EC", kp.getPrivate().getAlgorithm(), "Алгоритм приватного ключа должен быть EC");
    }

    @Test
    @DisplayName("ECIES должен корректно шифровать и расшифровывать сообщение")
    void eciesShouldEncryptAndDecryptCorrectly() throws Exception {
        KeyPair kp = ECIESSect571.generateECKeyPair();
        String message = "Тестовое сообщение ECIES";

        byte[] encrypted =
            ECIESSect571.encrypt(message.getBytes(StandardCharsets.UTF_8), kp.getPublic());

        assertNotNull(encrypted, "Шифротекст не должен быть null");
        assertNotEquals(0, encrypted.length, "Шифротекст не должен быть пустым");

        byte[] decrypted = ECIESSect571.decrypt(encrypted, kp.getPrivate());
        String decryptedText = new String(decrypted, StandardCharsets.UTF_8);

        assertEquals(message, decryptedText, "Расшифрованный текст должен совпадать с оригиналом");
    }

    @Test
    @DisplayName("PEM сериализация и восстановление ключей должны сохранять их идентичность")
    void pemSerializationShouldPreserveKeys() throws Exception {
        KeyPair kp = ECIESSect571.generateECKeyPair();

        String pubPem = ECIESSect571.publicKeyToPEM(kp.getPublic());
        String privPem = ECIESSect571.privateKeyToPEM(kp.getPrivate());

        assertTrue(pubPem.contains("BEGIN PUBLIC KEY"),
            "PEM публичного ключа должен содержать BEGIN PUBLIC KEY");
        assertTrue(privPem.contains("BEGIN PRIVATE KEY"),
            "PEM приватного ключа должен содержать BEGIN PRIVATE KEY");

        PublicKey restoredPub = ECIESSect571.publicKeyFromPEM(pubPem);
        PrivateKey restoredPriv = ECIESSect571.privateKeyFromPEM(privPem);

        assertEquals(kp.getPublic(),
            restoredPub,
            "Восстановленный публичный ключ должен совпадать с оригиналом");
        assertEquals(kp.getPrivate(),
            restoredPriv,
            "Восстановленный приватный ключ должен совпадать с оригиналом");
    }

    @Test
    @DisplayName("Шифрование/расшифровка должны работать с ключами, восстановленными из PEM")
    void encryptDecryptWithRestoredKeysShouldWork() throws Exception {
        KeyPair kp = ECIESSect571.generateECKeyPair();

        String pubPem = ECIESSect571.publicKeyToPEM(kp.getPublic());
        String privPem = ECIESSect571.privateKeyToPEM(kp.getPrivate());

        PublicKey restoredPub = ECIESSect571.publicKeyFromPEM(pubPem);
        PrivateKey restoredPriv = ECIESSect571.privateKeyFromPEM(privPem);

        String message = "ECIES + PEM тест!";

        byte[] encrypted =
            ECIESSect571.encrypt(message.getBytes(StandardCharsets.UTF_8), restoredPub);
        String encB64 = Base64.getEncoder().encodeToString(encrypted);

        byte[] decrypted = ECIESSect571.decrypt(Base64.getDecoder().decode(encB64), restoredPriv);
        String decryptedText = new String(decrypted, StandardCharsets.UTF_8);

        assertEquals(message,
            decryptedText,
            "Сообщение должно корректно восстанавливаться после шифрования и расшифровки");
    }
}
