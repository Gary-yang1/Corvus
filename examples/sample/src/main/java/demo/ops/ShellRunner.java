package demo.ops;

import java.io.IOException;

final class ShellRunner {
    String runShell(String cmdExpr) {
        try {
            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();
            return new String(p.getInputStream().readAllBytes());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    String runArgs(String... command) {
        try {
            Process p = new ProcessBuilder(command).start();
            return new String(p.getInputStream().readAllBytes());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
