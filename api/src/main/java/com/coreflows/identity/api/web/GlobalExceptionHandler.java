package com.coreflows.identity.api.web;

import com.coreflows.identity.core.domain.exception.AccountLockedException;
import com.coreflows.identity.core.domain.exception.DomainException;
import com.coreflows.identity.core.domain.exception.DomainRuleViolationException;
import com.coreflows.identity.core.domain.exception.EmailAlreadyUsedException;
import com.coreflows.identity.core.domain.exception.InvalidCredentialsException;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import com.coreflows.identity.core.domain.exception.UserNotFoundException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;
import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Map<Class<? extends DomainException>, HttpStatus> STATUS_BY_EXCEPTION = Map.of(
            UserNotFoundException.class, HttpStatus.NOT_FOUND,
            EmailAlreadyUsedException.class, HttpStatus.CONFLICT,
            InvalidCredentialsException.class, HttpStatus.UNAUTHORIZED,
            AccountLockedException.class, HttpStatus.FORBIDDEN,
            OperationNotPermittedException.class, HttpStatus.FORBIDDEN,
            DomainRuleViolationException.class, HttpStatus.UNPROCESSABLE_ENTITY);

    @ExceptionHandler(DomainException.class)
    ProblemDetail handleDomain(DomainException e) {
        HttpStatus status = STATUS_BY_EXCEPTION.getOrDefault(e.getClass(), HttpStatus.BAD_REQUEST);
        return ProblemDetail.forStatusAndDetail(status, e.getMessage());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ProblemDetail handleValidation(MethodArgumentNotValidException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Validation failed");
        problem.setProperty("errors", e.getBindingResult().getFieldErrors().stream()
                .collect(Collectors.toMap(f -> f.getField(), f -> String.valueOf(f.getDefaultMessage()), (a, b) -> a)));
        return problem;
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ProblemDetail handleIllegalArgument(IllegalArgumentException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.getMessage());
    }
}
