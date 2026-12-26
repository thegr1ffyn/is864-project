package com.shopdrop.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/* loaded from: classes.dex */
public class DeepLinkActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent next = (Intent) getIntent().getParcelableExtra("next");
        if (next != null) {
            startActivity(next);
        }
        finish();
    }
}
