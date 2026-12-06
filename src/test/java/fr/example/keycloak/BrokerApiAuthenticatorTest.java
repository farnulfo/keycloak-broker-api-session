package fr.example.keycloak;

import java.io.IOException;
import java.net.CookieManager;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.testframework.annotations.InjectHttpServer;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.https.CertificatesConfig;
import org.keycloak.testframework.https.CertificatesConfigBuilder;
import org.keycloak.testframework.https.InjectCertificates;
import org.keycloak.testframework.https.ManagedCertificates;
import org.keycloak.testframework.injection.LifeCycle;
import org.keycloak.testframework.oauth.OAuthIdentityProvider;
import org.keycloak.testframework.oauth.annotations.InjectOAuthIdentityProvider;
import org.keycloak.testframework.realm.ClientBuilder;
import org.keycloak.testframework.realm.ManagedRealm;
import org.keycloak.testframework.realm.RealmBuilder;
import org.keycloak.testframework.realm.RealmConfig;
import org.keycloak.testframework.remote.runonserver.InjectRunOnServer;
import org.keycloak.testframework.remote.runonserver.RunOnServerClient;
import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;
import org.keycloak.util.JsonSerialization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Rejoue le parcours OIDC contre la distribution Keycloak démarrée par le framework.
 * L'IdP et l'API sont simulés localement. Le flux Post Login et la session sont gérés par Keycloak.
 * ServerConfig déploie l'extension compilée et ajoute le certificat de l'API au magasin de confiance du serveur.
 */
@KeycloakIntegrationTest(config = BrokerApiAuthenticatorTest.ServerConfig.class)
class BrokerApiAuthenticatorTest {
    private static final String FLOW = "broker-api-test";
    private static final String IDP = "upstream";
    private static final String IDP_CLIENT = "broker-client";
    private static final String APP_CLIENT = "test-app";
    private static final String CALLBACK = "http://localhost:8500/app/callback";
    private static final String EMAIL = "alice@example.test";
    private static final String ACCESS_TOKEN = "upstream-access-token";
    private static final String RESULT = "{\"organisation\":\"Équipe A\"}";

    // AppRealmConfig crée le client OIDC utilisé pour démarrer la connexion.
    // Le cycle METHOD isole les utilisateurs et les sessions dans un realm par scénario.
    // realm.admin() donne accès à l'API d'administration pour configurer le flux et l'IdP.
    @InjectRealm(config = AppRealmConfig.class, lifecycle = LifeCycle.METHOD)
    ManagedRealm realm;

    // Cette injection sélectionne TlsConfig pour activer HTTPS sur le serveur de test.
    // Les cookies Secure de Keycloak peuvent ainsi accompagner les redirections de connexion.
    @InjectCertificates(config = TlsConfig.class)
    ManagedCertificates certificates;

    // Le framework fournit le serveur HTTP local de l'IdP simulé et gère son cycle de vie.
    // Le test y ajoute ses routes /authorize et /token.
    @InjectHttpServer
    HttpServer upstream;

    // L'IdP du framework partage ce serveur HTTP. Il signe l'ID token et publie
    // sa clé de vérification sur /idp/jwks pour que Keycloak puisse valider la signature.
    @InjectOAuthIdentityProvider
    OAuthIdentityProvider oidc;

    // Ce client exécute la lecture de UserSessionNotes dans le serveur Keycloak.
    // permittedPackages autorise le chargement du code de test de ce package.
    // Le cycle METHOD rattache cette lecture au realm créé pour le scénario en cours.
    @InjectRunOnServer(permittedPackages = "fr.example.keycloak", lifecycle = LifeCycle.METHOD)
    RunOnServerClient runOnServer;

    private final List<String> requests = new CopyOnWriteArrayList<>();
    private HttpContext authorizationEndpoint;
    private HttpContext tokenEndpoint;
    private HttpsServer api;
    private volatile int apiStatus = 200;
    private volatile String apiBody = RESULT;

    @BeforeEach
    void configureBroker() throws Exception {
        // Le port libre est attribué au démarrage. On relève la requête reçue pour vérifier
        // que l'extension transmet bien le jeton d'accès de l'IdP, sous forme de Bearer.
        api = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        api.setHttpsConfigurator(new HttpsConfigurator(TestTls.CONTEXT));
        api.createContext("/me", exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestHeaders().getFirst("Authorization"));
            respond(exchange, apiStatus, apiBody);
        });
        api.start();

        // L'IdP de test authentifie toujours la même personne. Il renvoie le state intact
        // et véhicule le nonce dans le code pour pouvoir le restituer dans l'ID token.
        authorizationEndpoint = upstream.createContext("/authorize", exchange -> {
            var parameters = form(exchange.getRequestURI().getRawQuery());
            String redirect = parameters.get("redirect_uri") + "?code=" + encode(parameters.get("nonce"))
                    + "&state=" + encode(parameters.get("state"));
            try (exchange) {
                exchange.getResponseHeaders().set("Location", redirect);
                exchange.sendResponseHeaders(302, -1);
            }
        });
        // Le framework signe l'ID token et publie la clé via JWKS. Le jeton d'accès
        // reste une valeur fixe pour pouvoir le comparer exactement à l'en-tête reçu.
        tokenEndpoint = upstream.createContext("/token", exchange -> {
            var parameters = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            long now = Instant.now().getEpochSecond();
            var token = new JsonWebToken().issuer(upstreamUrl()).subject("alice-upstream").audience(IDP_CLIENT)
                    .iat(now).exp(now + 60);
            token.setOtherClaims("nonce", parameters.get("code"));
            token.setOtherClaims("preferred_username", "alice");
            token.setOtherClaims("given_name", "Alice");
            token.setOtherClaims("family_name", "Test");
            token.setOtherClaims("email", EMAIL);
            token.setOtherClaims("email_verified", true);
            respond(exchange, 200, JsonSerialization.writeValueAsString(Map.of(
                    "access_token", ACCESS_TOKEN, "token_type", "Bearer", "expires_in", 60,
                    "id_token", oidc.encodeToken(token))));
        });

        String apiUrl = "https://localhost:" + api.getAddress().getPort() + "/me";
        configurePostLoginFlow(realm.admin().flows(), apiUrl);

        var idp = new IdentityProviderRepresentation();
        idp.setAlias(IDP);
        idp.setProviderId("oidc");
        idp.setEnabled(true);
        idp.setTrustEmail(true);
        // On vérifie que le jeton est utilisable pendant Post Login avec Store Tokens désactivé.
        idp.setStoreToken(false);
        idp.setPostBrokerLoginFlowAlias(FLOW);
        idp.setConfig(Map.of(
                "clientId", IDP_CLIENT,
                "clientSecret", "test-broker-secret",
                "issuer", upstreamUrl(),
                "authorizationUrl", upstreamUrl() + "/authorize",
                "tokenUrl", upstreamUrl() + "/token",
                "jwksUrl", upstreamUrl() + "/idp/jwks",
                "useJwksUrl", "true",
                "validateSignature", "true"));
        try (var response = realm.admin().identityProviders().create(idp)) {
            assertEquals(201, response.getStatus(), () -> response.readEntity(String.class));
        }
    }

    @AfterEach
    void stopApi() {
        if (authorizationEndpoint != null) {
            upstream.removeContext(authorizationEndpoint);
        }
        if (tokenEndpoint != null) {
            upstream.removeContext(tokenEndpoint);
        }
        if (api != null) {
            api.stop(0);
        }
    }

    @Test
    void storesTheApiResultOnFirstAndSubsequentBrokerLogins() throws Exception {
        assertSuccessfulLogin(login());
        assertEquals(RESULT, sessionNote());
        assertEquals(List.of("GET Bearer " + ACCESS_TOKEN), requests);

        // La déconnexion ferme la première session. Le compte reste lié à l'IdP.
        // On change la réponse de l'API pour vérifier que le second login charge un nouveau résultat.
        realm.admin().users().searchByEmail(EMAIL, true).forEach(user -> realm.admin().users().get(user.getId()).logout());
        apiBody = "{\"organisation\":\"Équipe B\"}";
        assertSuccessfulLogin(login());
        assertEquals(apiBody, sessionNote());
        assertEquals(List.of("GET Bearer " + ACCESS_TOKEN, "GET Bearer " + ACCESS_TOKEN), requests);
    }

    @ParameterizedTest
    @ValueSource(ints = {401, 200})
    void rejectsHttpErrorsAndInvalidJson(int status) throws Exception {
        // Pour le 401, le corps est un JSON valide. Pour le 200, seul le corps rend la réponse invalide.
        apiStatus = status;
        apiBody = status == 200 ? "invalid JSON" : RESULT;

        var response = login();

        assertTrue(response.statusCode() >= 400, () -> "Unexpected HTTP status " + response.statusCode());
        assertEquals(List.of("GET Bearer " + ACCESS_TOKEN), requests);
        // La première connexion via l'IdP peut déjà avoir créé le compte local.
        // Le Post Login en échec doit empêcher la création de la session utilisateur.
        var users = realm.admin().users().searchByEmail(EMAIL, true);
        assertEquals(1, users.size());
        assertTrue(realm.admin().users().get(users.getFirst().getId()).getUserSessions().isEmpty());
    }

    private static void assertSuccessfulLogin(HttpResponse<String> response) {
        assertEquals(302, response.statusCode(), "Expected an authorization code redirect");
        var callback = URI.create(response.headers().firstValue("location").orElseThrow());
        assertTrue(callback.toString().startsWith(CALLBACK + "?"));
        var parameters = form(callback.getRawQuery());
        assertEquals("login-state", parameters.get("state"));
        assertTrue(parameters.containsKey("code"));
    }

    private String sessionNote() {
        return runOnServer.fetchString(UserSessionNotes.readFor(EMAIL));
    }

    private HttpResponse<String> login() throws IOException, InterruptedException {
        // Le client conserve les cookies pendant les redirections. On s'arrête au retour
        // vers l'application, où la présence du code indique que Keycloak a accepté la connexion.
        var client = HttpClient.newBuilder().cookieHandler(new CookieManager()).sslContext(TestTls.CONTEXT)
                .connectTimeout(Duration.ofSeconds(5)).build();
        var uri = URI.create(realm.getBaseUrl() + "/protocol/openid-connect/auth?client_id=" + APP_CLIENT
                + "&response_type=code&scope=openid&state=login-state&kc_idp_hint=" + IDP
                + "&redirect_uri=" + encode(CALLBACK));
        for (int redirects = 0; redirects < 15; redirects++) {
            var response = client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            var location = response.headers().firstValue("location");
            if (response.statusCode() / 100 != 3 || location.isEmpty()) {
                return response;
            }
            uri = uri.resolve(location.orElseThrow());
            if (uri.toString().startsWith(CALLBACK + "?")) {
                return response;
            }
        }
        throw new AssertionError("Too many redirects during broker login");
    }

    private static void configurePostLoginFlow(AuthenticationManagementResource flows, String apiUrl) {
        var flow = new AuthenticationFlowRepresentation();
        flow.setAlias(FLOW);
        flow.setProviderId("basic-flow");
        flow.setTopLevel(true);
        try (var response = flows.createFlow(flow)) {
            assertEquals(201, response.getStatus());
        }
        flows.addExecution(FLOW, Map.of("provider", "broker-api-session"));
        var execution = flows.getExecutions(FLOW).getFirst();
        execution.setRequirement("REQUIRED");
        flows.updateExecutions(FLOW, execution);

        var config = new AuthenticatorConfigRepresentation();
        config.setAlias("external-api");
        config.setConfig(Map.of(BrokerApiAuthenticatorFactory.API_URL, apiUrl));
        try (var response = flows.newExecutionConfig(execution.getId(), config)) {
            assertEquals(201, response.getStatus());
        }
    }

    private String upstreamUrl() {
        return "http://127.0.0.1:" + upstream.getAddress().getPort();
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        try (exchange) {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }

    private static Map<String, String> form(String encoded) {
        return Stream.of(encoded.split("&"))
                .map(pair -> pair.split("=", 2))
                .collect(Collectors.toMap(pair -> URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                        pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public static class AppRealmConfig implements RealmConfig {
        @Override
        public RealmBuilder configure(RealmBuilder builder) {
            return builder.clients(ClientBuilder.create(APP_CLIENT).publicClient().redirectUris(CALLBACK));
        }
    }

    public static class ServerConfig implements KeycloakServerConfig {
        @Override
        public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
            return config.dependencyCurrentProject().option("truststore-paths", TestTls.certificatePath());
        }
    }

    public static class TlsConfig implements CertificatesConfig {
        @Override
        public CertificatesConfigBuilder configure(CertificatesConfigBuilder config) {
            return config.tlsEnabled(true);
        }
    }

    private static class TestTls {
        static final Path CERTIFICATE = Path.of("target", "broker-api-test-ca.pem").toAbsolutePath();
        static final SSLContext CONTEXT = configureTls();
        static String certificatePath() {
            return CERTIFICATE.toString();
        }

        private static SSLContext configureTls() {
            try {
                var certificates = new ManagedCertificates(new TlsConfig().configure(new CertificatesConfigBuilder()));
                char[] password = certificates.getServerKeyStorePassword().toCharArray();
                var store = KeyStore.getInstance(Path.of(certificates.getServerKeyStorePath()).toFile(), password);
                var factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                factory.init(store, password);
                var certificate = store.getCertificate("server-key");
                assertNotNull(certificate);
                // Le client de test reconnaît le certificat HTTPS local de Keycloak.
                var truststore = KeyStore.getInstance(KeyStore.getDefaultType());
                truststore.load(null);
                truststore.setCertificateEntry("test-server", certificate);
                var trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                trustManagers.init(truststore);
                var context = SSLContext.getInstance("TLS");
                context.init(factory.getKeyManagers(), trustManagers.getTrustManagers(), null);

                // Keycloak charge ce certificat pour reconnaître à son tour l'API HTTPS de test.
                var pem = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(certificate.getEncoded());
                Files.writeString(CERTIFICATE, "-----BEGIN CERTIFICATE-----\n" + pem + "\n-----END CERTIFICATE-----\n");
                return context;
            } catch (Exception ex) {
                throw new IllegalStateException("Could not configure HTTPS for the test API", ex);
            }
        }
    }
}
