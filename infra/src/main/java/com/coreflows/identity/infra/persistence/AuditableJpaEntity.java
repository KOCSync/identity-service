package com.coreflows.identity.infra.persistence;

import com.coreflows.identity.core.domain.model.AuditInfo;
import jakarta.persistence.Column;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.MappedSuperclass;
import org.springframework.data.annotation.CreatedBy;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedBy;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;
import java.util.UUID;

/**
 * 4 cột base của mọi bảng. JPA auditing tự điền: insert → cả 4, update → updated_at/updated_by.
 * created_* mang theo từ domain khi lưu lại để merge không ghi đè giá trị cũ.
 */
@MappedSuperclass
@EntityListeners(AuditingEntityListener.class)
public abstract class AuditableJpaEntity {

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @CreatedBy
    @Column(name = "created_by", updatable = false)
    private UUID createdBy;

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @LastModifiedBy
    @Column(name = "updated_by")
    private UUID updatedBy;

    protected AuditableJpaEntity() {
    }

    protected AuditableJpaEntity(AuditInfo audit) {
        if (audit != null) {
            this.createdAt = audit.createdAt();
            this.createdBy = audit.createdBy();
            this.updatedAt = audit.updatedAt();
            this.updatedBy = audit.updatedBy();
        }
    }

    public AuditInfo toAuditInfo() {
        return new AuditInfo(createdAt, createdBy, updatedAt, updatedBy);
    }
}
