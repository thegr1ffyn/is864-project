package com.shopdrop.app;

import android.content.Context;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

/* loaded from: classes.dex */
public class PromoWebView {
    private final Context context;

    public PromoWebView(Context context) {
        this.context = context;
    }

    public void show(WebView web, String campaignUrl) {
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new Bridge(), "ShopDrop");
        web.loadUrl(campaignUrl);
    }

    class Bridge {
        @JavascriptInterface
        public String savedCard() {
            return context.getSharedPreferences("wallet", Context.MODE_PRIVATE).getString("card_number", "");
        }

        @JavascriptInterface
        public String locale() {
            return context.getResources().getConfiguration().locale.toString();
        }
    }
}
