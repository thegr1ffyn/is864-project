package com.medtrack.app;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/* loaded from: classes.dex */
public class SyncService extends Service {
    private static final String ENDPOINT = "http://sync.medtrack.example.org/api/records";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        final String patientId = intent.getStringExtra("patient_id");
        final String record = intent.getStringExtra("record");
        new Thread(new Runnable() {
            @Override
            public void run() {
                upload(patientId, record);
            }
        }).start();
        return START_NOT_STICKY;
    }

    void upload(String patientId, String record) {
        try {
            Log.i("MedTrackSync", "uploading record for " + patientId + ": " + record);
            HttpURLConnection conn = (HttpURLConnection) new URL(ENDPOINT).openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("X-Session", TokenFactory.newSessionToken());
            OutputStream os = conn.getOutputStream();
            os.write(record.getBytes("UTF-8"));
            os.close();
            conn.getResponseCode();
        } catch (Exception e) {
            Log.e("MedTrackSync", "sync failed", e);
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
