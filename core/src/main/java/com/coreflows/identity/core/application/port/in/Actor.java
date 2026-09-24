package com.coreflows.identity.core.application.port.in;

import com.coreflows.identity.core.domain.model.UserRole;

import java.util.UUID;

/** Người đang thực hiện thao tác — lấy từ JWT ở inbound adapter. */
public record Actor(UUID userId, UserRole role) {
}
