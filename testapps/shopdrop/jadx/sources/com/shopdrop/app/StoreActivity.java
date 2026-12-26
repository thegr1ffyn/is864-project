package com.shopdrop.app;

import android.app.Activity;
import android.os.Bundle;
import java.util.Arrays;
import java.util.List;

/* loaded from: classes.dex */
public class StoreActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
    }

    public List<String> featured() {
        return Recommendations.shuffle(Arrays.asList("SKU-1001", "SKU-1002", "SKU-1003", "SKU-1004"));
    }
}
