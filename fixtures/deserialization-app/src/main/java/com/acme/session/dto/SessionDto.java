package com.acme.session.dto;

import java.io.Serializable;

public class SessionDto implements Serializable {
    private static final long serialVersionUID = 1L;
    private String userId;
    private long expiresAt;

    public String getUserId() {
        return userId;
    }

    public long getExpiresAt() {
        return expiresAt;
    }
}
