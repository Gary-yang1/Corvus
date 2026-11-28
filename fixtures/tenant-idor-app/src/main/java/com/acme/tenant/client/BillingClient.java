package com.acme.tenant.client;

import java.util.List;

/** Implemented by the external billing-client jar (com.acme.billing:billing-client), not in this repository. */
public interface BillingClient {
    List<String> listStatements(String tenantId, String accountNo);
}
