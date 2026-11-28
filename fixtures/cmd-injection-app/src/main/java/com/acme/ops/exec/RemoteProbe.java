package com.acme.ops.exec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class RemoteProbe {
    private static final Pattern HOSTNAME = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$");

    public String uptime(String target) {
        try {
            Process process = new ProcessBuilder("ssh", "-o", "BatchMode=yes", target, "uptime").start();
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public String safePing(String host) {
        if (!HOSTNAME.matcher(host).matches()) {
            throw new IllegalArgumentException("invalid hostname");
        }
        try {
            Process process = new ProcessBuilder("ping", "-c", "1", host).start();
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public String kernelVersion() {
        try {
            Process process = new ProcessBuilder("uname", "-r").start();
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
