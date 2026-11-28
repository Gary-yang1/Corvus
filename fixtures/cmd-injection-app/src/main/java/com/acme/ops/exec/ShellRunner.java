package com.acme.ops.exec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;

@Component
public class ShellRunner {
    public String run(String commandLine) {
        try {
            Process process = new ProcessBuilder("sh", "-c", commandLine).start();
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
