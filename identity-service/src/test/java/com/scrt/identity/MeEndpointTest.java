package com.scrt.identity;

import com.scrt.identity.domain.AppUser;
import com.scrt.identity.repository.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.List;
import java.util.TimeZone;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
class MeEndpointTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Kyiv"));
        registry.add("spring.docker.compose.enabled", () -> false);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    AppUserRepository users;

    private static final String BODY = """
            {"email":"%s","password":"password123","displayName":"Me Test"}
            """;

    private void register(String email) throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY.formatted(email)))
                .andExpect(status().isCreated());
    }

    @Test
    void newUserGetsUserRoleWithPermissions() throws Exception {
        register("roles@example.com");

        AppUser user = users.findByEmailIgnoreCase("roles@example.com").orElseThrow();

        assertThat(user.getRoles())
                .extracting(role -> role.getApplication().getClientId() + ":" + role.getCode())
                .containsExactly("scrt-bff:USER");
        assertThat(user.getRoles().iterator().next().getPermissions())
                .extracting(p -> p.getCode())
                .containsExactlyInAnyOrder("profile:read", "profile:write");
    }

    @Test
    void meWithoutTokenReturnsUnauthorized() throws Exception {
        mvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void meReturnsProfileForTokenOwner() throws Exception {
        register("me@example.com");
        AppUser user = users.findByEmailIgnoreCase("me@example.com").orElseThrow();

        mvc.perform(get("/api/me")
                        .with(jwt().jwt(j -> j
                                .claim("uid", user.getId().toString())
                                .claim("authorities", List.of("ROLE_USER", "profile:read")))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(user.getId().toString()))
                .andExpect(jsonPath("$.email").value("me@example.com"))
                .andExpect(jsonPath("$.displayName").value("Me Test"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"))
                .andExpect(jsonPath("$.authorities[1]").value("profile:read"));
    }

    @Test
    void meReturnsNotFoundForUnknownUser() throws Exception {
        mvc.perform(get("/api/me")
                        .with(jwt().jwt(j -> j
                                .claim("uid", "00000000-0000-0000-0000-000000000000")
                                .claim("authorities", List.of()))))
                .andExpect(status().isNotFound());
    }
}