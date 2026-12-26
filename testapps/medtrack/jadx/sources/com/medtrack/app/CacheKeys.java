package com.medtrack.app;

import java.math.BigInteger;
import java.security.MessageDigest;

/* loaded from: classes.dex */
public class CacheKeys {
    public static String forUrl(String imageUrl) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return "img_" + new BigInteger(1, md.digest(imageUrl.getBytes("UTF-8"))).toString(16) + ".cache";
    }
}
