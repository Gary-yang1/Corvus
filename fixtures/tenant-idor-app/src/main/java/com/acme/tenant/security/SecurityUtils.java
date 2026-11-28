package com.acme.tenant.security;

public final class SecurityUtils {
    private static final ThreadLocal<String> TENANT = new ThreadLocal<>();

    private SecurityUtils() {
    }

    public static String currentTenantId() {
        return TENANT.get();
    }
}
