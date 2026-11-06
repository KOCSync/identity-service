package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;

import java.util.UUID;

/**
 * Quản lý tài khoản người dùng (BR-8.1, BR-10.1, FR-28).
 */
public interface ManageUserUseCase {

    /** Admin tạo tài khoản với bất kỳ role nào. */
    User createUser(CreateUserCommand command);

    /** Chỉ Admin được đổi role (BR-8.1). */
    User changeRole(UUID userId, UserRole newRole);

    /** Admin khóa/mở mọi tài khoản; Moderator chỉ với business/koc (BR-10.1). */
    User changeStatus(Actor actor, UUID userId, UserStatus newStatus);

    /** Gắn user business vào business_profile (tenant boundary — BR-8.3). */
    User linkBusinessProfile(UUID userId, UUID businessProfileId);

    /** Gắn user koc vào koc_profile (campaign-service đọc claim koc_profile_id để biết koc_id). */
    User linkKocProfile(UUID userId, UUID kocProfileId);

    User changePassword(UUID userId, String currentRawPassword, String newRawPassword);

    record CreateUserCommand(String email, String rawPassword, UserRole role, UUID businessProfileId) {
    }
}
