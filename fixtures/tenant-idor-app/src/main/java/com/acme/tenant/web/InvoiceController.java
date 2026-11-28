package com.acme.tenant.web;

import com.acme.tenant.client.BillingClient;
import com.acme.tenant.mapper.InvoiceMapper;
import com.acme.tenant.security.SecurityUtils;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/invoices")
public class InvoiceController {
    private final InvoiceMapper invoiceMapper;
    private final BillingClient billingClient;

    public InvoiceController(InvoiceMapper invoiceMapper, BillingClient billingClient) {
        this.invoiceMapper = invoiceMapper;
        this.billingClient = billingClient;
    }

    @GetMapping("/{invoiceId}/pdf")
    public String download(@PathVariable Long invoiceId) {
        return invoiceMapper.selectPdfPath(invoiceId);
    }

    @GetMapping("/statements/{accountNo}")
    public List<String> statements(@PathVariable String accountNo) {
        return billingClient.listStatements(SecurityUtils.currentTenantId(), accountNo);
    }
}
