package com.example.demo.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class ProtectedController {

    // Anyone authenticated can access
    @GetMapping("/user/profile")
    public Map<String, Object> getUserProfile() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String username = auth.getName();

        Map<String, Object> response = new HashMap<>();
        response.put("message", "Welcome to your profile");
        response.put("username", username);
        response.put("authorities", auth.getAuthorities());
        return response;
    }

    // Only ADMIN role can access
    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> getAdminDashboard() {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "Welcome ADMIN dashboard");
        response.put("data", "Sensitive admin data here");
        return response;
    }

    // Only USER role can access
    @GetMapping("/user/dashboard")
    @PreAuthorize("hasRole('USER')")
    public Map<String, Object> getUserDashboard() {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "Welcome USER dashboard");
        response.put("data", "User specific data here");
        return response;
    }

    // Both USER and ADMIN can access
    @GetMapping("/public/info")
    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    public Map<String, Object> getPublicInfo() {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "This is public info for authenticated users");
        return response;
    }
}