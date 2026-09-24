package com.coreflows.identity.core.domain.exception;

public class OperationNotPermittedException extends DomainException {

    public OperationNotPermittedException(String message) {
        super(message);
    }
}
