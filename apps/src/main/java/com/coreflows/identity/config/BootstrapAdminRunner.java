package com.coreflows.identity.config;

import com.coreflows.identity.core.application.port.in.ManageUserUseCase;
import com.coreflows.identity.core.application.port.in.ManageUserUseCase.CreateUserCommand;
import com.coreflows.identity.core.application.port.out.UserRepositoryPort;
import com.coreflows.identity.core.domain.model.UserRole;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * Tạo tài khoản admin đầu tiên (BR-8.1: chỉ admin mới tạo được admin/moderator,
 * nên cần 1 admin gốc). Chỉ chạy khi có BOOTSTRAP_ADMIN_EMAIL/PASSWORD và DB chưa có admin.
 */
@Component
public class BootstrapAdminRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

    private final BootstrapAdminProperties admin;
    private final UserRepositoryPort userRepository;
    private final ManageUserUseCase manageUserUseCase;

    public BootstrapAdminRunner(BootstrapAdminProperties admin, UserRepositoryPort userRepository,
                                ManageUserUseCase manageUserUseCase) {
        this.admin = admin;
        this.userRepository = userRepository;
        this.manageUserUseCase = manageUserUseCase;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!admin.isConfigured() || userRepository.existsByRole(UserRole.ADMIN)) {
            return;
        }
        manageUserUseCase.createUser(new CreateUserCommand(admin.email(), admin.password(), UserRole.ADMIN, null));
        log.info("Bootstrap admin account created: {}", admin.email());
    }
}
