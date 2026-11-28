package com.acme.tenant.web;

import com.acme.tenant.mapper.OrderMapper;
import com.acme.tenant.security.SecurityUtils;
import com.acme.tenant.service.OrderFacade;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private final OrderFacade orderFacade;
    private final OrderMapper orderMapper;

    public OrderController(OrderFacade orderFacade, OrderMapper orderMapper) {
        this.orderFacade = orderFacade;
        this.orderMapper = orderMapper;
    }

    @GetMapping("/{orderNo}")
    public String detail(@PathVariable String orderNo) {
        return orderFacade.loadOrder(orderNo);
    }

    @GetMapping("/{orderNo}/by-tenant")
    public String detailForTenant(@RequestParam String tenantId, @PathVariable String orderNo) {
        return orderMapper.selectForTenant(tenantId, orderNo);
    }

    @GetMapping("/{orderNo}/mine")
    public String myOrder(@PathVariable String orderNo) {
        String tenantId = SecurityUtils.currentTenantId();
        return orderMapper.selectForTenant(tenantId, orderNo);
    }

    @GetMapping("/{orderNo}/filtered")
    public String filteredOrder(@PathVariable String orderNo) {
        return orderMapper.selectWithFilter(SecurityUtils.currentTenantId(), orderNo);
    }
}
