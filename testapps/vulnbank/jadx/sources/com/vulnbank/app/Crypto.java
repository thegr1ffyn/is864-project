package com.vulnbank.app;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/* loaded from: classes.dex */
public class Crypto {
    public static final String API_SECRET = "EXAMPLE_payment_api_secret_do_not_hardcode";
    private static final byte[] KEY = "1234567890ABCDEF".getBytes();

    public static byte[] encrypt(byte[] plaintext) throws Exception {
        SecretKeySpec spec = new SecretKeySpec(KEY, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, spec);
        return cipher.doFinal(plaintext);
    }
}
