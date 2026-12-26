package com.medtrack.app;

import android.content.Context;
import android.content.SharedPreferences;
import java.math.BigInteger;
import java.security.MessageDigest;

/* loaded from: classes.dex */
public class PinManager {
    private final SharedPreferences prefs;

    public PinManager(Context context) {
        this.prefs = context.getSharedPreferences("lock", Context.MODE_PRIVATE);
    }

    private static String hash(String pin) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new BigInteger(1, md.digest(pin.getBytes("UTF-8"))).toString(16);
    }

    public void setPin(String pin) throws Exception {
        prefs.edit().putString("pin_hash", hash(pin)).apply();
    }

    public boolean check(String pin) throws Exception {
        return hash(pin).equals(prefs.getString("pin_hash", ""));
    }
}
