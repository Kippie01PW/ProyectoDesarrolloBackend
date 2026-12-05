package com.uc.ms_security;

import com.uc.ms_security.config.DatabaseSeeder;
import com.uc.ms_security.entity.Role;
import com.uc.ms_security.entity.Session;
import com.uc.ms_security.entity.User;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** Pruebas de integración del endpoint interno POST /api/internal/security/permissions-validation. */
class InternalPermissionValidationTest extends AbstractAuthTest {

    private static final String ENDPOINT = "/api/internal/security/permissions-validation";

    @Autowired
    private CommandLineRunner seedDatabase;

    @Test
    void returnsAllowedTrueWhenUserHasMatchingPermissionWithNormalizedIds() throws Exception {
        User admin = localUser("deportivo@liga.test", true, false);
        Role sportsAdmin = role("ADMINISTRADOR DEPORTIVO");
        grant(sportsAdmin, "POST", "/api/jugadores/{id}/habilidades");
        grant(sportsAdmin, "DELETE", "/api/jugadores/{id}/habilidades/{id}");
        grant(sportsAdmin, "GET", "/api/fases-finales/{id}/llaves");
        grant(sportsAdmin, "GET", "/api/torneos/{id}/desarrollo");
        assign(admin, sportsAdmin);

        String token = loginToken("deportivo@liga.test");

        MvcResult r1 = validate(token, "/api/jugadores/7/habilidades", "POST");
        assertThat(r1.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(r1, "$.allowed")).isEqualTo("true");

        MvcResult r2 = validate(token, "/api/jugadores/7/habilidades/2", "DELETE");
        assertThat(r2.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(r2, "$.allowed")).isEqualTo("true");

        MvcResult r3 = validate(token, "/api/fases-finales/8/llaves", "GET");
        assertThat(r3.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(r3, "$.allowed")).isEqualTo("true");

        // Normalización de método en minúsculas y slash final
        MvcResult r4 = validate(token, "/api/torneos/1/desarrollo/", "get");
        assertThat(r4.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(r4, "$.allowed")).isEqualTo("true");
    }

    @Test
    void returnsAllowedFalseWhenUserLacksPermissionOrMethodDiffers() throws Exception {
        User user = localUser("sinpermisos@liga.test", true, false);
        Role limited = role("LIMITADO");
        grant(limited, "GET", "/api/torneos/{id}/fases");
        assign(user, limited);

        String token = loginToken("sinpermisos@liga.test");

        MvcResult wrongMethod = validate(token, "/api/torneos/1/fases", "DELETE");
        assertThat(wrongMethod.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(wrongMethod, "$.allowed")).isEqualTo("false");

        MvcResult missingRoute = validate(token, "/api/torneos/1/desarrollo", "GET");
        assertThat(missingRoute.getResponse().getStatus()).isEqualTo(200);
        assertThat(field(missingRoute, "$.allowed")).isEqualTo("false");
    }

    @Test
    void returnsUnauthorizedWithoutValidActiveSession() throws Exception {
        User user = localUser("revocado@liga.test", true, false);
        Role sportsAdmin = role("ADMINISTRADOR DEPORTIVO");
        grant(sportsAdmin, "GET", "/api/torneos/{id}/fases");
        assign(user, sportsAdmin);

        String token = loginToken("revocado@liga.test");

        // Sin token
        MvcResult noToken = mockMvc.perform(post(ENDPOINT)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"/api/torneos/1/fases\",\"method\":\"GET\"}")).andReturn();
        assertThat(noToken.getResponse().getStatus()).isEqualTo(401);

        // Token mal formado
        MvcResult badToken = validate("no.es.jwt", "/api/torneos/1/fases", "GET");
        assertThat(badToken.getResponse().getStatus()).isEqualTo(401);

        // Tras logout, la sesión revocada devuelve 401
        assertThat(postWith("/api/auth/logout", token).getResponse().getStatus()).isEqualTo(204);
        MvcResult afterLogout = validate(token, "/api/torneos/1/fases", "GET");
        assertThat(afterLogout.getResponse().getStatus()).isEqualTo(401);

        // Usuario desactivado devuelve 401
        String token2 = loginToken("revocado@liga.test");
        user.setActive(false);
        userRepository.save(user);
        MvcResult disabled = validate(token2, "/api/torneos/1/fases", "GET");
        assertThat(disabled.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void returnsBadRequestWhenUrlOrMethodIsBlank() throws Exception {
        localUser("validador@liga.test", true, false);
        String token = loginToken("validador@liga.test");

        MvcResult result = validate(token, " ", "");
        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(field(result, "$.url")).isNotBlank();
        assertThat(field(result, "$.method")).isNotBlank();
    }

    @Test
    void returnsBadRequestWhenBodyIsMalformedJson() throws Exception {
        localUser("json@liga.test", true, false);
        String token = loginToken("json@liga.test");

        MvcResult result = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{malformed"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(field(result, "$.errorCase")).isEqualTo("INVALID_OPERATION");
    }

    @Test
    void returnsUnauthorizedWhenSessionIsExpired() throws Exception {
        User user = localUser("expirado@liga.test", true, false);
        Role sportsAdmin = role("ADMINISTRADOR DEPORTIVO");
        grant(sportsAdmin, "GET", "/api/deportes");
        assign(user, sportsAdmin);

        String token = loginToken("expirado@liga.test");
        for (Session session : sessionRepository.findAll()) {
            session.setExpiration(LocalDateTime.now().minusMinutes(5));
            sessionRepository.save(session);
        }

        MvcResult expired = validate(token, "/api/deportes", "GET");
        assertThat(expired.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void databaseSeederSeedsAllSportsAdminAndInitialUserPermissions() throws Exception {
        Set<String> sportsAdminUniqueKeys = Arrays.stream(DatabaseSeeder.SPORTS_ADMIN_PERMISSIONS)
                .map(seed -> seed.method() + " " + seed.url())
                .collect(Collectors.toSet());
        assertThat(DatabaseSeeder.SPORTS_ADMIN_PERMISSIONS).hasSize(103);
        assertThat(sportsAdminUniqueKeys).hasSize(103);

        Set<String> initialUserUniqueKeys = Arrays.stream(DatabaseSeeder.INITIAL_USER_PERMISSIONS)
                .map(seed -> seed.method() + " " + seed.url())
                .collect(Collectors.toSet());
        assertThat(DatabaseSeeder.INITIAL_USER_PERMISSIONS).hasSize(32);
        assertThat(initialUserUniqueKeys).hasSize(32);

        // Ejecutar dos veces para verificar idempotencia (sin duplicados en role_permissions)
        seedDatabase.run();
        seedDatabase.run();

        Role sportsAdmin = roleRepository.findByNameIgnoreCase("ADMINISTRADOR DEPORTIVO").orElseThrow();
        assertThat(rolePermissionRepository.findAllByRoleId(sportsAdmin.getId())).hasSize(103);

        Role initialUserRole = roleRepository.findByNameIgnoreCase("USUARIO INICIAL").orElseThrow();
        assertThat(rolePermissionRepository.findAllByRoleId(initialUserRole.getId())).hasSize(32);

        MvcResult loginResult = login("admin@uc.edu.co", "Admin123!");
        assertThat(loginResult.getResponse().getStatus()).isEqualTo(200);
        String adminToken = field(loginResult, "$.accessToken");

        // Rutas representativas de Entrega 2 (A, B y C)
        assertThat(field(validate(adminToken, "/api/deportes/1/subdeportes", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/equipos/4/deportes/1", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/escenarios", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/torneos/1/inscripciones/4", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/equipos/4/jugadores/7/retiro", "PATCH"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/partidos/20/resultado", "PUT"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/anotaciones/50", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/grupos/3/equipos/4", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/torneos/1/desarrollo", "GET"), "$.allowed")).isEqualTo("true");

        // Rutas nuevas de Entrega 3 para ADMINISTRADOR DEPORTIVO
        assertThat(field(validate(adminToken, "/api/escenarios", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/torneos/1/escenarios/4", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/escenarios/1/localidades", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/partidos/20/pizarra", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/partidos/20/cuotas", "PUT"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/partidos/20/apuestas/liquidacion", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/equipos/4/aficionados", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(adminToken, "/api/partidos/20/boletos", "GET"), "$.allowed")).isEqualTo("true");

        // Usuario con rol USUARIO INICIAL
        User hincha = localUser("hincha@liga.test", true, false);
        assign(hincha, initialUserRole);
        String hinchaToken = loginToken("hincha@liga.test");

        // Rutas permitidas para USUARIO INICIAL (Entrega 3 + compartidas)
        assertThat(field(validate(hinchaToken, "/api/mis-perfiles", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/mis-perfiles/hincha", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/jugadores/mi-perfil", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/chat/conversaciones", "POST"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/chat/conversaciones/12/mensajes", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/mis-equipos/4", "DELETE"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/equipos", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/partidos/en-juego", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/partidos/20/pizarra", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/mis-metodos-pago/5/estado", "PATCH"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/mis-apuestas/40/cancelacion", "PATCH"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/partidos/20/localidades-disponibles", "GET"), "$.allowed")).isEqualTo("true");
        assertThat(field(validate(hinchaToken, "/api/mis-boletos/77", "GET"), "$.allowed")).isEqualTo("true");

        // Rutas solo de administrador deben ser rechazadas para USUARIO INICIAL
        assertThat(field(validate(hinchaToken, "/api/escenarios", "POST"), "$.allowed")).isEqualTo("false");
        assertThat(field(validate(hinchaToken, "/api/equipos/4/aficionados", "GET"), "$.allowed")).isEqualTo("false");
        assertThat(field(validate(hinchaToken, "/api/partidos/20/apuestas/liquidacion", "POST"), "$.allowed")).isEqualTo("false");
    }

    private MvcResult validate(String token, String url, String method) throws Exception {
        return mockMvc.perform(post(ENDPOINT)
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"%s\",\"method\":\"%s\"}".formatted(url, method)))
                .andReturn();
    }
}
