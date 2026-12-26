package com.medtrack.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/* loaded from: classes.dex */
public class MainActivity extends Activity {
    private PinManager pins;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        this.pins = new PinManager(this);
    }

    public boolean unlock(String pin) throws Exception {
        return pins.check(pin);
    }

    public void syncRecord(String patientId, String recordJson) {
        Intent intent = new Intent(this, SyncService.class);
        intent.putExtra("patient_id", patientId);
        intent.putExtra("record", recordJson);
        startService(intent);
    }
}
