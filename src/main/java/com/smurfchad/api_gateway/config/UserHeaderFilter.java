package com.smurfchad.api_gateway.config;

import org.springframework.cloud.gateway.server.mvc.common.Shortcut;
import org.springframework.cloud.gateway.server.mvc.filter.SimpleFilterSupplier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.servlet.function.HandlerFilterFunction;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

@Configuration
public class UserHeaderFilter {

    @Shortcut
    public static HandlerFilterFunction<ServerResponse, ServerResponse> addUserLoginHeader() {
        return (request, next) -> {
            String login = extractLogin();

            if (login != null) {
                ServerRequest modifiedRequest = ServerRequest.from(request)
                        .header("X-User-Login", login)
                        .build();
                return next.handle(modifiedRequest);
            }

            return next.handle(request);
        };
    }

    @Bean
    public UserHeaderFilterSupplier userHeaderFilterSupplier() {
        return new UserHeaderFilterSupplier();
    }

    private static String extractLogin() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) {
            return null;
        }
        Object principal = auth.getPrincipal();
        if (principal instanceof Jwt jwt) {
            return jwt.getClaimAsString("preferred_username");
        }
        if (principal instanceof OidcUser oidcUser) {
            return oidcUser.getPreferredUsername();
        }
        return null;
    }

    public static class UserHeaderFilterSupplier extends SimpleFilterSupplier {

        public UserHeaderFilterSupplier() {
            super(UserHeaderFilter.class);
        }
    }
}