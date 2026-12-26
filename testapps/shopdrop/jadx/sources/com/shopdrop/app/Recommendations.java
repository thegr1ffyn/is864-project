package com.shopdrop.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/* loaded from: classes.dex */
public class Recommendations {
    public static List<String> shuffle(List<String> skus) {
        List<String> copy = new ArrayList<String>(skus);
        Collections.shuffle(copy, new Random());
        return copy;
    }
}
