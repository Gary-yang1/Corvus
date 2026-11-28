package com.acme.tenant.mapper;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface OrderMapper {
    String selectByNo(@Param("orderNo") String orderNo);

    String selectForTenant(@Param("tenantId") String tenantId, @Param("orderNo") String orderNo);

    String selectWithFilter(@Param("tenantId") String tenantId, @Param("orderNo") String orderNo);
}
