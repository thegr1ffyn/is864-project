package com.vulnbank.app;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

/* loaded from: classes.dex */
public class LoginActivity extends Activity {
    private SQLiteDatabase db;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        this.db = openOrCreateDatabase("bank.db", Context.MODE_PRIVATE, null);
    }

    public boolean login(String username, String password) {
        Log.d("VulnBank", "login attempt user=" + username + " pass=" + password);

        SharedPreferences prefs = getSharedPreferences("creds", Context.MODE_PRIVATE);
        prefs.edit().putString("password", password).apply();

        String sql = "SELECT * FROM users WHERE name = '" + username
                + "' AND pass = '" + password + "'";
        Cursor c = db.rawQuery(sql, null);
        return c.getCount() > 0;
    }

    public void openSupport(WebView web, String url) {
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new SupportBridge(), "Android");
        web.loadUrl(url);
    }

    class SupportBridge {
        @JavascriptInterface
        public String getToken() {
            return Crypto.API_SECRET;
        }
    }
}
