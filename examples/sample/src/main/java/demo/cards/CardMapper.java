package demo.cards;

import org.apache.ibatis.annotations.Param;

interface CardMapper {
    String previewTitle(@Param("code") String cardCode);

    String memberTitle(@Param("tenantId") String tenantId, @Param("code") String cardCode);
}
