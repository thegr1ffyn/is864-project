package com.medtrack.app;

import android.content.Context;
import android.os.Environment;
import java.io.File;
import java.io.FileOutputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/* loaded from: classes.dex */
public class RecordStore {
    private static final byte[] KEY = "M3dTr4ck!Rec0rds".getBytes();
    private static final byte[] IV = new byte[16];
    private final Context context;

    public RecordStore(Context context) {
        this.context = context;
    }

    public byte[] seal(String recordJson) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new IvParameterSpec(IV));
        return cipher.doFinal(recordJson.getBytes("UTF-8"));
    }

    public File exportForDoctor(String patientId, String recordJson) throws Exception {
        File dir = new File(Environment.getExternalStorageDirectory(), "MedTrack/exports");
        dir.mkdirs();
        File out = new File(dir, patientId + "-records.json");
        FileOutputStream fos = new FileOutputStream(out);
        fos.write(recordJson.getBytes("UTF-8"));
        fos.close();
        return out;
    }
}
