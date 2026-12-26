package com.shopdrop.app;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;

/* loaded from: classes.dex */
public class CartProvider extends ContentProvider {
    private SQLiteDatabase db;

    @Override
    public boolean onCreate() {
        this.db = getContext().openOrCreateDatabase("shop.db", Context.MODE_PRIVATE, null);
        this.db.execSQL("CREATE TABLE IF NOT EXISTS cart (id INTEGER PRIMARY KEY, owner TEXT, sku TEXT, qty INTEGER)");
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        String owner = uri.getLastPathSegment();
        return db.rawQuery("SELECT id, sku, qty FROM cart WHERE owner = '" + owner + "' ORDER BY " + sortOrder, null);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        db.insert("cart", null, values);
        return uri;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return db.delete("cart", "id = ?", new String[] {uri.getLastPathSegment()});
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.shopdrop.cart";
    }
}
