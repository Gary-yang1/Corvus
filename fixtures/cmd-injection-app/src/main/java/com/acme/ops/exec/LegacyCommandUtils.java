package com.acme.ops.exec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class LegacyCommandUtils {
    private LegacyCommandUtils() {
    }

    public static String execLine(String line) {
        if (line.contains(";") || line.contains("&")) {
            throw new IllegalArgumentException("illegal character");
        }
        try {
            Process process = Runtime.getRuntime().exec(new String[] {"/bin/sh", "-c", line});
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
