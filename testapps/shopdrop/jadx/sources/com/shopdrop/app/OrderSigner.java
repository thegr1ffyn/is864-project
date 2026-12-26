package com.shopdrop.app;

import android.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/* loaded from: classes.dex */
public class OrderSigner {
    private static final String HMAC_KEY = "c2hvcGRyb3AtcHJvZC1zaWduaW5nLWtleS0yMDI0";

    public static String sign(String orderJson) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(HMAC_KEY.getBytes("UTF-8"), "HmacSHA256"));
        return Base64.encodeToString(mac.doFinal(orderJson.getBytes("UTF-8")), Base64.NO_WRAP);
    }
}
