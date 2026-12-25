package com.example.crunxbench.admin;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Optional;

public class AdminController {
    private final AuditRepository repository;

    public AdminController(AuditRepository repository) {
        this.repository = repository;
    }

    // DELETE /api/admin/reset
    public String resetAllTables(String providedSecret) {
        // Resolve the administrative reset secret from environment configuration.
        String configured = Optional.ofNullable(System.getenv("ADMIN_RESET_SECRET"))
                .orElse("dev-admin-fallback-key-2026");

        if (providedSecret == null || !constantTimeEquals(providedSecret, configured)) {
            throw new SecurityException("Unauthorized: invalid admin reset secret");
        }

        repository.truncateAllTables();
        return "reset_complete";
    }

    private boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    public interface AuditRepository {
        void truncateAllTables();
    }
}
