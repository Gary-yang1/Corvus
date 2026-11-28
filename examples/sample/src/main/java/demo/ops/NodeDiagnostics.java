package demo.ops;

import java.util.regex.Pattern;

final class NodeDiagnostics {
    private static final Pattern HOST_WHITELIST = Pattern.compile("^[a-zA-Z0-9.-]+$");
    private final ShellRunner shell;

    NodeDiagnostics(ShellRunner shell) {
        this.shell = shell;
    }

    String pingNode(String targetHost) {
        return shell.runShell("ping -c 1 " + targetHost);
    }

    String traceNode(String routeTarget) {
        return shell.runShell("traceroute -m 4 " + routeTarget);
    }

    String safeArpLookup(String host) {
        if (!HOST_WHITELIST.matcher(host).matches()) {
            throw new IllegalArgumentException("Invalid host");
        }
        return shell.runArgs("arp", "-n", host);
    }

    String agentVersion() {
        return shell.runArgs("uname", "-r");
    }
}
