package com.acme.portal.mapper;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ProfileMapper {
    String selectActive(@Param("tenantId") String tenantId, @Param("memberId") Long memberId);

    String selectArchived(@Param("memberId") Long memberId);
}
