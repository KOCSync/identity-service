package com.coreflows.identity.core.domain.model;

import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;

import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Aggregate root của identity-service. Là nơi duy nhất giữ email/password_hash trong toàn hệ thống.
 */
public class User {

    private final UUID id;
    private final String email;
    private String passwordHash;
    private UserRole role;
    private UUID businessProfileId;
    private UUID kocProfileId;
    private UserStatus status;
    private final AuditInfo audit;

    private User(UUID id, String email, String passwordHash, UserRole role,
                 UUID businessProfileId, UUID kocProfileId, UserStatus status, AuditInfo audit) {
        this.id = Objects.requireNonNull(id, "id");
        this.email = normalizeEmail(email);
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash");
        this.role = Objects.requireNonNull(role, "role");
        this.status = Objects.requireNonNull(status, "status");
        this.audit = Objects.requireNonNull(audit, "audit");
        assignBusinessProfile(businessProfileId);
        assignKocProfile(kocProfileId);
    }

    public static User register(String email, String passwordHash, UserRole role, Instant now) {
        return new User(UUID.randomUUID(), email, passwordHash, role, null, null, UserStatus.ACTIVE,
                AuditInfo.createdAt(now));
    }

    /** Dựng lại từ persistence — không sinh id/timestamp mới. */
    public static User restore(UUID id, String email, String passwordHash, UserRole role,
                               UUID businessProfileId, UUID kocProfileId, UserStatus status, AuditInfo audit) {
        return new User(id, email, passwordHash, role, businessProfileId, kocProfileId, status, audit);
    }

    public static String normalizeEmail(String email) {
        Objects.requireNonNull(email, "email");
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public boolean isActive() {
        return status == UserStatus.ACTIVE;
    }

    public void lock() {
        changeStatus(UserStatus.LOCKED);
    }

    public void activate() {
        changeStatus(UserStatus.ACTIVE);
    }

    /** banned là trạng thái cuối (State Machine 4). */
    public void changeStatus(UserStatus newStatus) {
        Objects.requireNonNull(newStatus, "status");
        if (status == UserStatus.BANNED && newStatus != UserStatus.BANNED) {
            throw new DomainRuleViolationException("Banned account cannot be reactivated");
        }
        this.status = newStatus;
    }

    /** Đổi role; rời role business/koc thì mất luôn liên kết profile tương ứng. */
    public void changeRole(UserRole newRole) {
        this.role = Objects.requireNonNull(newRole, "role");
        if (newRole != UserRole.BUSINESS) {
            this.businessProfileId = null;
        }
        if (newRole != UserRole.KOC) {
            this.kocProfileId = null;
        }
    }

    /** Gắn user vào 1 doanh nghiệp — khóa cô lập tenant nhét vào JWT (BR-8.3). */
    public void linkBusinessProfile(UUID businessProfileId) {
        assignBusinessProfile(Objects.requireNonNull(businessProfileId, "businessProfileId"));
    }

    /** Gắn user KOC với koc_profile — nhét vào JWT để service khác biết koc_id của người đang đăng nhập. */
    public void linkKocProfile(UUID kocProfileId) {
        assignKocProfile(Objects.requireNonNull(kocProfileId, "kocProfileId"));
    }

    public void changePasswordHash(String newPasswordHash) {
        this.passwordHash = Objects.requireNonNull(newPasswordHash, "passwordHash");
    }

    private void assignBusinessProfile(UUID businessProfileId) {
        if (businessProfileId != null && role != UserRole.BUSINESS) {
            throw new DomainRuleViolationException("business_profile_id is only allowed for role business");
        }
        this.businessProfileId = businessProfileId;
    }

    private void assignKocProfile(UUID kocProfileId) {
        if (kocProfileId != null && role != UserRole.KOC) {
            throw new DomainRuleViolationException("koc_profile_id is only allowed for role koc");
        }
        this.kocProfileId = kocProfileId;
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

    public UserRole getRole() {
        return role;
    }

    public UUID getBusinessProfileId() {
        return businessProfileId;
    }

    public UUID getKocProfileId() {
        return kocProfileId;
    }

    public UserStatus getStatus() {
        return status;
    }

    public AuditInfo getAudit() {
        return audit;
    }
}
