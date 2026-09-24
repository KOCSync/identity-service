package com.coreflows.identity.core.domain.exception;

public class EmailAlreadyUsedException extends DomainException {

    public EmailAlreadyUsedException(String email) {
        super("Email already registered: " + email);
    }
}
