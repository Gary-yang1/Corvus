package com.acme.tenant.web;

import com.acme.tenant.mapper.AuditLogMapper;
import com.acme.tenant.service.OrderFacade;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    private final OrderFacade orderFacade;
    private final AuditLogMapper auditLogMapper;

    public ReportController(OrderFacade orderFacade, AuditLogMapper auditLogMapper) {
        this.orderFacade = orderFacade;
        this.auditLogMapper = auditLogMapper;
    }

    @GetMapping("/order-snapshot")
    public String orderSnapshot(@RequestParam String orderNo) {
        return "snapshot:" + orderFacade.loadOrder(orderNo);
    }

    @GetMapping("/audit")
    public String auditTrail(@RequestParam String operator) {
        return auditLogMapper.selectByOperator(operator);
    }

    @GetMapping("/version")
    public String version() {
        return "tenant-order-service/2.3.0";
    }
}
