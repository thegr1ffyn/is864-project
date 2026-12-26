package com.vulnbank.app;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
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
        SharedPreferences prefs = getSharedPreferences("creds", Context.MODE_PRIVATE);
        prefs.edit().putString("password", password).apply();

        Cursor c = db.rawQuery("SELECT * FROM users WHERE name = ? AND pass = ?", new String[] {username, password});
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
            return getSharedPreferences("creds", Context.MODE_PRIVATE).getString("session", "");
        }
    }
}
