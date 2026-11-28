package com.acme.ops.web;

import com.acme.ops.exec.LegacyCommandUtils;
import com.acme.ops.exec.RemoteProbe;
import com.acme.ops.exec.ShellRunner;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/diag")
public class DiagnosticsController {
    private final ShellRunner shellRunner;
    private final RemoteProbe remoteProbe;

    public DiagnosticsController(ShellRunner shellRunner, RemoteProbe remoteProbe) {
        this.shellRunner = shellRunner;
        this.remoteProbe = remoteProbe;
    }

    @GetMapping("/ping")
    public String ping(@RequestParam String host) {
        return shellRunner.run("ping -c 1 " + host);
    }

    @GetMapping("/trace")
    public String trace(@RequestParam String target) {
        return shellRunner.run("traceroute -m 6 " + target);
    }

    @GetMapping("/nslookup")
    public String nslookup(@RequestParam String domain) {
        return LegacyCommandUtils.execLine("nslookup " + domain);
    }

    @PostMapping("/uptime")
    public String uptime(@RequestParam String node) {
        return remoteProbe.uptime(node);
    }

    @GetMapping("/safe-ping")
    public String safePing(@RequestParam String host) {
        return remoteProbe.safePing(host);
    }

    @GetMapping("/kernel")
    public String kernel() {
        return remoteProbe.kernelVersion();
    }
}
