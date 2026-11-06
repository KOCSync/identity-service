package com.coreflows.identity.infra.persistence;

import com.coreflows.identity.core.domain.model.AuditInfo;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "users")
public class UserJpaEntity extends AuditableJpaEntity {

    @Id
    private UUID id;

    @Column(nullable = false, unique = true)
    private String email;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private String role;

    @Column(name = "business_profile_id")
    private UUID businessProfileId;

    @Column(name = "koc_profile_id")
    private UUID kocProfileId;

    @Column(nullable = false)
    private String status;

    protected UserJpaEntity() {
    }

    public UserJpaEntity(UUID id, String email, String passwordHash, String role, UUID businessProfileId,
                         UUID kocProfileId, String status, AuditInfo audit) {
        super(audit);
        this.id = id;
        this.email = email;
        this.passwordHash = passwordHash;
        this.role = role;
        this.businessProfileId = businessProfileId;
        this.kocProfileId = kocProfileId;
        this.status = status;
    }

    public UUID getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getRole() {
        return role;
    }

    public UUID getBusinessProfileId() {
        return businessProfileId;
    }

    public UUID getKocProfileId() {
        return kocProfileId;
    }

    public String getStatus() {
        return status;
    }
}
