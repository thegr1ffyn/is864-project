package com.shopdrop.app;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;

/* loaded from: classes.dex */
public class PaymentActivity extends Activity {
    public void saveCard(String holder, String number, String expiry, String cvv) {
        SharedPreferences prefs = getSharedPreferences("wallet", Context.MODE_PRIVATE);
        prefs.edit()
                .putString("card_holder", holder)
                .putString("card_number", number)
                .putString("card_expiry", expiry)
                .putString("card_cvv", cvv)
                .apply();
    }

    public String maskedCard() {
        String number = getSharedPreferences("wallet", Context.MODE_PRIVATE).getString("card_number", "");
        return number.length() < 4 ? "" : "**** **** **** " + number.substring(number.length() - 4);
    }
}
