package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.domain.model.User;
import com.coreflows.identity.core.domain.model.UserRole;

/**
 * Tự đăng ký tài khoản — chỉ cho role business/koc.
 */
public interface RegisterUserUseCase {

    User register(RegisterUserCommand command);

    record RegisterUserCommand(String email, String rawPassword, UserRole role) {
    }
}
