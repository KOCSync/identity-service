package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.dto.UserDtos.LinkBusinessProfileRequest;
import com.coreflows.identity.api.web.dto.UserDtos.UserIdResponse;
import com.coreflows.identity.api.web.dto.UserDtos.UserStatusResponse;
import com.coreflows.identity.core.application.port.in.GetUserQuery;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

/**
 * Service-to-service: business-service gắn business_profile_id cho user (BR-8.3),
 * các service khác tra trạng thái hiện hành của user (chống BANNED dùng token cũ).
 * Xác thực bằng header X-Internal-Secret, so sánh constant-time chống timing attack.
 */
@RestController
@RequestMapping("/api/v1/internal")
public class InternalController {

    private final ManageUserUseCase manageUserUseCase;
    private final GetUserQuery getUserQuery;
    private final byte[] internalSecret;

    public InternalController(ManageUserUseCase manageUserUseCase, GetUserQuery getUserQuery,
                              @Value("${app.internal.secret}") String secret) {
        this.manageUserUseCase = manageUserUseCase;
        this.getUserQuery = getUserQuery;
        if (secret == null || secret.isEmpty()) {
            throw new IllegalStateException(
                    "app.internal.secret (IDENTITY_INTERNAL_SECRET) is required for internal endpoints");
        }
        this.internalSecret = secret.getBytes(StandardCharsets.UTF_8);
    }

    @PutMapping("/users/{id}/business-profile")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void linkBusinessProfile(@PathVariable UUID id,
                                    @Valid @RequestBody LinkBusinessProfileRequest request,
                                    @RequestHeader(value = "X-Internal-Secret", required = false) String secret) {
        if (!isValidSecret(secret)) {
            throw new OperationNotPermittedException("Invalid internal secret");
        }
        manageUserUseCase.linkBusinessProfile(id, request.businessProfileId());
    }

    /** Trạng thái hiện hành — các service đối chiếu trước khi xử lý request có JWT. */
    @GetMapping("/users/{id}/status")
    public UserStatusResponse userStatus(@PathVariable UUID id,
                                         @RequestHeader(value = "X-Internal-Secret", required = false) String secret) {
        if (!isValidSecret(secret)) {
            throw new OperationNotPermittedException("Invalid internal secret");
        }
        return new UserStatusResponse(getUserQuery.getById(id).getStatus().code());
    }

    @GetMapping("/users/by-business-profile/{profileId}")
    public UserIdResponse userByBusinessProfile(@PathVariable UUID profileId,
                                                 @RequestHeader(value = "X-Internal-Secret", required = false) String secret) {
        if (!isValidSecret(secret)) {
            throw new OperationNotPermittedException("Invalid internal secret");
        }
        return new UserIdResponse(getUserQuery.getByBusinessProfileId(profileId).getId());
    }

    @GetMapping("/users/by-koc-profile/{profileId}")
    public UserIdResponse userByKocProfile(@PathVariable UUID profileId,
                                            @RequestHeader(value = "X-Internal-Secret", required = false) String secret) {
        if (!isValidSecret(secret)) {
            throw new OperationNotPermittedException("Invalid internal secret");
        }
        return new UserIdResponse(getUserQuery.getByKocProfileId(profileId).getId());
    }

    private boolean isValidSecret(String secret) {
        if (secret == null) {
            return false;
        }
        return MessageDigest.isEqual(internalSecret, secret.getBytes(StandardCharsets.UTF_8));
    }
}
