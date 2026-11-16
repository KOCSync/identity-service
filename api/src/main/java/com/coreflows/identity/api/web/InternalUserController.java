package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.dto.UserDtos.LinkBusinessProfileRequest;
import com.coreflows.identity.api.web.dto.UserDtos.LinkKocProfileRequest;
import com.coreflows.identity.api.web.dto.UserDtos.UserResponse;
import com.coreflows.identity.core.application.port.in.GetUserQuery;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.domain.exception.OperationNotPermittedException;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

/**
 * API nội bộ cho service khác gọi (không qua JWT người dùng) — header {@code X-Internal-Secret}
 * = {@code IDENTITY_INTERNAL_SECRET}. Từ internet bị Traefik chặn (route internal-deny của chart).
 *
 * <ul>
 *   <li>business-service: tạo hồ sơ công ty xong → gắn business_profile_id cho người tạo (FC5 Business Setup)</li>
 *   <li>koc-service: tạo hồ sơ KOC xong → gắn koc_profile_id (FC6 Profile)</li>
 *   <li>business-service: đối chiếu trạng thái tài khoản (active/locked/banned) ở mỗi request</li>
 * </ul>
 * Sau khi gắn, user gọi {@code POST /api/v1/auth/refresh} để nhận token có claim mới.
 */
@RestController
@RequestMapping("/api/v1/internal/users")
public class InternalUserController {

    private final ManageUserUseCase manageUserUseCase;
    private final GetUserQuery getUserQuery;
    private final byte[] internalSecret;

    public InternalUserController(ManageUserUseCase manageUserUseCase, GetUserQuery getUserQuery,
                                  @Value("${identity.internal.secret:}") String internalSecret) {
        if (internalSecret == null || internalSecret.length() < 16) {
            // Fail-fast: thiếu secret thì endpoint nội bộ mở toang — không cho khởi động.
            throw new IllegalStateException(
                    "identity.internal.secret (IDENTITY_INTERNAL_SECRET) bắt buộc, tối thiểu 16 ký tự");
        }
        this.manageUserUseCase = manageUserUseCase;
        this.getUserQuery = getUserQuery;
        this.internalSecret = internalSecret.getBytes(StandardCharsets.UTF_8);
    }

    @PutMapping("/{id}/business-profile")
    public UserResponse linkBusinessProfile(@PathVariable UUID id,
                                            @Valid @RequestBody LinkBusinessProfileRequest request,
                                            @RequestHeader(name = "X-Internal-Secret", required = false) String secret) {
        assertSecret(secret);
        return UserResponse.from(manageUserUseCase.linkBusinessProfile(id, request.businessProfileId()));
    }

    @PutMapping("/{id}/koc-profile")
    public UserResponse linkKocProfile(@PathVariable UUID id,
                                       @Valid @RequestBody LinkKocProfileRequest request,
                                       @RequestHeader(name = "X-Internal-Secret", required = false) String secret) {
        assertSecret(secret);
        return UserResponse.from(manageUserUseCase.linkKocProfile(id, request.kocProfileId()));
    }

    /** Trạng thái tài khoản dạng mã thường: active / locked / banned. */
    @GetMapping("/{id}/status")
    public StatusResponse status(@PathVariable UUID id,
                                 @RequestHeader(name = "X-Internal-Secret", required = false) String secret) {
        assertSecret(secret);
        return new StatusResponse(id, getUserQuery.getById(id).getStatus().code());
    }

    public record StatusResponse(UUID userId, String status) {
    }

    private void assertSecret(String secret) {
        if (secret == null || !MessageDigest.isEqual(internalSecret, secret.getBytes(StandardCharsets.UTF_8))) {
            throw new OperationNotPermittedException("Invalid internal secret");
        }
    }
}
