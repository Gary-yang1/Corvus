package com.acme.tenant.mapper;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface InvoiceMapper {
    String selectPdfPath(@Param("invoiceId") Long invoiceId);
}
