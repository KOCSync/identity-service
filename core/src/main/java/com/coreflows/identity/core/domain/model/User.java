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
    private UserStatus status;
    private final Instant createdAt;

    private User(UUID id, String email, String passwordHash, UserRole role,
                 UUID businessProfileId, UserStatus status, Instant createdAt) {
        this.id = Objects.requireNonNull(id, "id");
        this.email = normalizeEmail(email);
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash");
        this.role = Objects.requireNonNull(role, "role");
        this.status = Objects.requireNonNull(status, "status");
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt");
        assignBusinessProfile(businessProfileId);
    }

    public static User register(String email, String passwordHash, UserRole role, Instant now) {
        return new User(UUID.randomUUID(), email, passwordHash, role, null, UserStatus.ACTIVE, now);
    }

    /** Dựng lại từ persistence — không sinh id/timestamp mới. */
    public static User restore(UUID id, String email, String passwordHash, UserRole role,
                               UUID businessProfileId, UserStatus status, Instant createdAt) {
        return new User(id, email, passwordHash, role, businessProfileId, status, createdAt);
    }

    public static String normalizeEmail(String email) {
        Objects.requireNonNull(email, "email");
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public boolean isActive() {
        return status == UserStatus.ACTIVE;
    }

    public void lock() {
        this.status = UserStatus.LOCKED;
    }

    public void activate() {
        this.status = UserStatus.ACTIVE;
    }

    public void changeStatus(UserStatus newStatus) {
        if (newStatus == UserStatus.LOCKED) {
            lock();
        } else {
            activate();
        }
    }

    /** Đổi role; rời role business thì mất luôn liên kết tenant. */
    public void changeRole(UserRole newRole) {
        this.role = Objects.requireNonNull(newRole, "role");
        if (newRole != UserRole.BUSINESS) {
            this.businessProfileId = null;
        }
    }

    /** Gắn user vào 1 doanh nghiệp — khóa cô lập tenant nhét vào JWT (BR-8.3). */
    public void linkBusinessProfile(UUID businessProfileId) {
        assignBusinessProfile(Objects.requireNonNull(businessProfileId, "businessProfileId"));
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

    public UserStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
