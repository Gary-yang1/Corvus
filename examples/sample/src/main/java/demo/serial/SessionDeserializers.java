package demo.serial;

import com.alibaba.fastjson.JSON;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Base64;

final class SessionDeserializers {
    Object rememberMeFilter(String cookieBase64) throws Exception {
        byte[] raw = Base64.getDecoder().decode(cookieBase64);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return ois.readObject();
        }
    }

    Object parseWebhookPayload(String jsonBody) {
        return JSON.parseObject(jsonBody);
    }

    CardProfile importSafeProfile(byte[] payload) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(payload))) {
            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.serial.CardProfile;!*"));
            return (CardProfile) ois.readObject();
        }
    }
}

final class CardProfile implements java.io.Serializable {}
