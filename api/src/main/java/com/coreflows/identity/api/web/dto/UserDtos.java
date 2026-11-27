package com.coreflows.identity.api.web.dto;

import com.coreflows.identity.core.application.port.in.PageResult;
import com.coreflows.identity.core.domain.model.AuditInfo;
import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class UserDtos {

    private UserDtos() {
    }

    public record CreateUserRequest(
            @NotBlank @Email @Size(max = 255) String email,
            @NotBlank @Size(min = 8, max = 72) String password,
            @NotNull UserRole role,
            UUID businessProfileId) {
    }

    public record ChangeRoleRequest(@NotNull UserRole role) {
    }

    public record ChangeStatusRequest(@NotNull UserStatus status) {
    }

    public record LinkBusinessProfileRequest(@NotNull UUID businessProfileId) {
    }

    public record LinkKocProfileRequest(@NotNull UUID kocProfileId) {
    }

    /** Trạng thái hiện hành của user — cho internal status check (chống BANNED dùng token cũ). */
    public record UserStatusResponse(String status) {
    }

    /** Tra userId từ profileId — cho campaign resolved userId để gửi notification. */
    public record UserIdResponse(UUID id, String email) {
    }

    public record ChangePasswordRequest(
            @NotBlank String currentPassword,
            @NotBlank @Size(min = 8, max = 72) String newPassword) {
    }

    /** Không bao giờ trả password_hash ra ngoài. */
    public record UserResponse(UUID id, String email, UserRole role, UUID businessProfileId, UUID kocProfileId,
                               UserStatus status, Instant createdAt, UUID createdBy, Instant updatedAt,
                               UUID updatedBy) {

        public static UserResponse from(User user) {
            AuditInfo audit = user.getAudit();
            return new UserResponse(user.getId(), user.getEmail(), user.getRole(), user.getBusinessProfileId(),
                    user.getKocProfileId(), user.getStatus(), audit.createdAt(), audit.createdBy(),
                    audit.updatedAt(), audit.updatedBy());
        }
    }

    public record PageResponse<T>(List<T> items, int page, int size, long totalElements) {

        public static <T> PageResponse<T> from(PageResult<T> result) {
            return new PageResponse<>(result.items(), result.page(), result.size(), result.totalElements());
        }
    }
}
