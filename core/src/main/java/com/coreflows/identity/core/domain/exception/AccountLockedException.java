package com.coreflows.identity.core.domain.exception;

public class AccountLockedException extends DomainException {

    public AccountLockedException() {
        super("Account is locked");
    }
}
