package com.acme.tenant.service;

import com.acme.tenant.mapper.OrderMapper;
import org.springframework.stereotype.Component;

@Component
public class OrderFacade {
    private final OrderMapper orderMapper;

    public OrderFacade(OrderMapper orderMapper) {
        this.orderMapper = orderMapper;
    }

    public String loadOrder(String orderNo) {
        String detail = orderMapper.selectByNo(orderNo);
        if (detail == null) {
            throw new IllegalArgumentException("order not found");
        }
        return detail;
    }
}
