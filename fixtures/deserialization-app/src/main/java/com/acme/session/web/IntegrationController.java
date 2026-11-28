package com.acme.session.web;

import com.acme.session.dto.SessionDto;
import com.alibaba.fastjson.JSON;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@RestController
@RequestMapping("/api/integration")
public class IntegrationController {
    @PostMapping("/webhook")
    public Object webhook(@RequestBody String body) {
        return JSON.parseObject(body);
    }

    @PostMapping("/rules/import")
    public Object importRules(@RequestBody String document) {
        Yaml yaml = new Yaml();
        return yaml.load(document);
    }

    @PostMapping("/rules/preview")
    public Object previewRules(@RequestBody String document) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(document);
    }

    @PostMapping("/session/restore")
    public SessionDto restoreSession(@RequestBody byte[] payload) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(payload))) {
            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.session.dto.SessionDto;java.lang.String;!*"));
            return (SessionDto) in.readObject();
        }
    }
}
