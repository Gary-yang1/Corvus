package com.acme.portal.security;

public final class CurrentUser {
    private static final ThreadLocal<String> TENANT = new ThreadLocal<>();

    private CurrentUser() {
    }

    public static String tenantId() {
        return TENANT.get();
    }
}
