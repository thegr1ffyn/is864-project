package com.shopdrop.app;

import android.util.Log;
import java.io.OutputStream;
import java.net.URL;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/* loaded from: classes.dex */
public class NetworkClient {
    public static final String BASE_URL = "https://api.shopdrop.example.com/";

    private static SSLSocketFactory socketFactory() throws Exception {
        TrustManager[] managers = new TrustManager[] {
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] chain, String authType) { }
                public void checkServerTrusted(X509Certificate[] chain, String authType) { }
            }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, managers, new SecureRandom());
        return context.getSocketFactory();
    }

    public static int charge(String cardNumber, String cvv, int amountCents) throws Exception {
        String body = "{\"card\":\"" + cardNumber + "\",\"cvv\":\"" + cvv + "\",\"amount\":" + amountCents + "}";
        Log.d("ShopDropNet", "POST /charge " + body);
        HttpsURLConnection conn = (HttpsURLConnection) new URL(BASE_URL + "charge").openConnection();
        conn.setSSLSocketFactory(socketFactory());
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setRequestProperty("X-Signature", OrderSigner.sign(body));
        OutputStream os = conn.getOutputStream();
        os.write(body.getBytes("UTF-8"));
        os.close();
        return conn.getResponseCode();
    }
}
