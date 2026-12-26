package com.shopdrop.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

/* loaded from: classes.dex */
public class CartSync extends BroadcastReceiver {
    static Object lastCart;

    @Override
    public void onReceive(Context context, Intent intent) {
        byte[] blob = intent.getByteArrayExtra("cart");
        if (blob == null) {
            return;
        }
        try {
            ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(blob));
            lastCart = in.readObject();
            in.close();
        } catch (Exception e) {
            Log.w("CartSync", "bad cart payload");
        }
    }
}
