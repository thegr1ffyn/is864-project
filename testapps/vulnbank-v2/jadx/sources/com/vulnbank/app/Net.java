package com.vulnbank.app;

import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

/* loaded from: classes.dex */
public class Net {
    public static final String BASE_URL = "https://api.vulnbank.example.com/v1/";

    public static HttpsURLConnection open(String path) throws Exception {
        return (HttpsURLConnection) new URL(BASE_URL + path).openConnection();
    }
}
