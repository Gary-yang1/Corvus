package com.acme.session.mq;

import com.acme.session.support.SerialHelper;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

@Component
public class SessionSyncListener {
    @KafkaListener(topics = "session-sync")
    public void onMessage(byte[] payload) throws Exception {
        Object session = SerialHelper.deserialize(payload);
        System.out.println("synced " + session);
    }
}
