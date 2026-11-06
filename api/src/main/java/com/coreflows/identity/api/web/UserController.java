package com.coreflows.identity.api.web;

import com.coreflows.identity.api.web.dto.UserDtos.ChangePasswordRequest;
import com.coreflows.identity.api.web.dto.UserDtos.ChangeRoleRequest;
import com.coreflows.identity.api.web.dto.UserDtos.ChangeStatusRequest;
import com.coreflows.identity.api.web.dto.UserDtos.CreateUserRequest;
import com.coreflows.identity.api.web.dto.UserDtos.LinkBusinessProfileRequest;
import com.coreflows.identity.api.web.dto.UserDtos.LinkKocProfileRequest;
import com.coreflows.identity.api.web.dto.UserDtos.PageResponse;
import com.coreflows.identity.api.web.dto.UserDtos.UserResponse;
import com.coreflows.identity.core.application.port.in.Actor;
import com.coreflows.identity.core.application.port.in.GetUserQuery;
import com.coreflows.identity.core.application.port.in.GetUserQuery.UserSearchCriteria;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase.CreateUserCommand;
import com.coreflows.identity.core.application.port.in.PageQuery;
import com.coreflows.identity.core.application.port.out.TokenClaims;
import com.coreflows.identity.core.domain.model.UserRole;
import com.coreflows.identity.core.domain.model.UserStatus;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/users")
public class UserController {

    private final ManageUserUseCase manageUserUseCase;
    private final GetUserQuery getUserQuery;

    public UserController(ManageUserUseCase manageUserUseCase, GetUserQuery getUserQuery) {
        this.manageUserUseCase = manageUserUseCase;
        this.getUserQuery = getUserQuery;
    }

    @GetMapping("/me")
    public UserResponse me(@AuthenticationPrincipal Jwt jwt) {
        return UserResponse.from(getUserQuery.getById(UUID.fromString(jwt.getSubject())));
    }

    @PutMapping("/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changeMyPassword(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ChangePasswordRequest request) {
        manageUserUseCase.changePassword(UUID.fromString(jwt.getSubject()),
                request.currentPassword(), request.newPassword());
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'MODERATOR')")
    public PageResponse<UserResponse> search(@RequestParam(required = false) UserRole role,
                                             @RequestParam(required = false) UserStatus status,
                                             @RequestParam(required = false) UUID businessProfileId,
                                             @RequestParam(defaultValue = "0") int page,
                                             @RequestParam(defaultValue = "20") int size) {
        return PageResponse.from(getUserQuery
                .search(new UserSearchCriteria(role, status, businessProfileId), new PageQuery(page, size))
                .map(UserResponse::from));
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN', 'MODERATOR')")
    public UserResponse getById(@PathVariable UUID id) {
        return UserResponse.from(getUserQuery.getById(id));
    }

    /** BR-8.1: chỉ Admin tạo tài khoản admin/moderator (và mọi role khác). */
    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse create(@Valid @RequestBody CreateUserRequest request) {
        return UserResponse.from(manageUserUseCase.createUser(new CreateUserCommand(
                request.email(), request.password(), request.role(), request.businessProfileId())));
    }

    @PatchMapping("/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    public UserResponse changeRole(@PathVariable UUID id, @Valid @RequestBody ChangeRoleRequest request) {
        return UserResponse.from(manageUserUseCase.changeRole(id, request.role()));
    }

    /** BR-8.1 / BR-10.1: Admin khóa mọi tài khoản, Moderator chỉ khóa business/koc (check trong use case). */
    @PatchMapping("/{id}/status")
    @PreAuthorize("hasAnyRole('ADMIN', 'MODERATOR')")
    public UserResponse changeStatus(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
                                     @Valid @RequestBody ChangeStatusRequest request) {
        return UserResponse.from(manageUserUseCase.changeStatus(toActor(jwt), id, request.status()));
    }

    /** Gắn user business với business_profile (tenant boundary — BR-8.3). */
    @PutMapping("/{id}/business-profile")
    @PreAuthorize("hasRole('ADMIN')")
    public UserResponse linkBusinessProfile(@PathVariable UUID id,
                                            @Valid @RequestBody LinkBusinessProfileRequest request) {
        return UserResponse.from(manageUserUseCase.linkBusinessProfile(id, request.businessProfileId()));
    }

    /** Gắn user koc với koc_profile — claim koc_profile_id trong JWT. Sau này koc-service gọi thay Admin. */
    @PutMapping("/{id}/koc-profile")
    @PreAuthorize("hasRole('ADMIN')")
    public UserResponse linkKocProfile(@PathVariable UUID id, @Valid @RequestBody LinkKocProfileRequest request) {
        return UserResponse.from(manageUserUseCase.linkKocProfile(id, request.kocProfileId()));
    }

    private static Actor toActor(Jwt jwt) {
        return new Actor(UUID.fromString(jwt.getSubject()),
                UserRole.fromCode(jwt.getClaimAsString(TokenClaims.ROLE)));
    }
}
