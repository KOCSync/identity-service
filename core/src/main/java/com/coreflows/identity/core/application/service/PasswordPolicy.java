package com.coreflows.identity.core.application.service;

import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;

final class PasswordPolicy {

    static final int MIN_LENGTH = 8;
    /** bcrypt chỉ dùng 72 byte đầu. */
    static final int MAX_LENGTH = 72;

    private PasswordPolicy() {
    }

    static void validate(String rawPassword) {
        if (rawPassword == null || rawPassword.isBlank()) {
            throw new DomainRuleViolationException("Password must not be blank");
        }
        if (rawPassword.length() < MIN_LENGTH || rawPassword.length() > MAX_LENGTH) {
            throw new DomainRuleViolationException(
                    "Password length must be between " + MIN_LENGTH + " and " + MAX_LENGTH);
        }
    }
}
