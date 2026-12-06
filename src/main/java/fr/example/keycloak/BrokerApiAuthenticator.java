package fr.example.keycloak;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.apache.http.HttpEntity;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JsonSerialization;

public final class BrokerApiAuthenticator implements Authenticator {
    public static final String RESULT_NOTE = "broker-api.response";
    private static final Logger LOG = Logger.getLogger(BrokerApiAuthenticator.class);
    private static final int MAX_RESPONSE_BYTES = 16 * 1024;
    private static final RequestConfig REQUEST_CONFIG = RequestConfig.custom()
            .setRedirectsEnabled(false)
            .setConnectionRequestTimeout(3000)
            .setConnectTimeout(3000)
            .setSocketTimeout(5000)
            .build();

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        String apiUrl = config == null ? null : config.getConfig().get(BrokerApiAuthenticatorFactory.API_URL);
        URI endpoint;
        try {
            endpoint = URI.create(apiUrl == null ? "" : apiUrl.strip());
        } catch (IllegalArgumentException ex) {
            fail(context, "URL de l’API invalide.");
            return;
        }
        if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getUserInfo() != null || endpoint.getFragment() != null) {
            fail(context, "L’URL de l’API doit être une URL HTTPS valide.");
            return;
        }

        SerializedBrokeredIdentityContext serialized = SerializedBrokeredIdentityContext
                .readFromAuthenticationSession(authSession, PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT);
        if (serialized == null) {
            fail(context, "Contexte Post Login de l’IdP absent.");
            return;
        }

        Object tokenResponse = serialized.deserialize(context.getSession(), authSession)
                .getContextData().get(OIDCIdentityProvider.FEDERATED_ACCESS_TOKEN_RESPONSE);
        if (!(tokenResponse instanceof AccessTokenResponse tokens)
                || tokens.getToken() == null || tokens.getToken().isBlank()) {
            fail(context, "Jeton d’accès de l’IdP OIDC absent.");
            return;
        }

        try {
            String result = fetchResult(context.getSession(), endpoint, tokens.getToken());
            authSession.setUserSessionNote(RESULT_NOTE, result);
            context.success();
        } catch (IOException ex) {
            fail(context, "Impossible de charger un résultat JSON valide depuis l’API externe.");
        }
    }

    private String fetchResult(KeycloakSession session, URI endpoint, String accessToken) throws IOException {
        HttpGet request = new HttpGet(endpoint);
        request.setConfig(REQUEST_CONFIG);
        request.setHeader("Authorization", "Bearer " + accessToken);
        request.setHeader("Accept", "application/json");

        HttpClientProvider client = session.getProvider(HttpClientProvider.class);
        try (CloseableHttpResponse response = client.getHttpClient().execute(request)) {
            int status = response.getStatusLine().getStatusCode();
            HttpEntity entity = response.getEntity();
            if (status < 200 || status >= 300 || entity == null) {
                LOG.debugf("Réponse HTTP inutilisable de l’API externe (statut %d).", status);
                throw new IOException("Réponse HTTP inutilisable.");
            }

            // La fermeture de la réponse libère la connexion même si le corps est trop grand.
            byte[] body = entity.getContent().readNBytes(MAX_RESPONSE_BYTES + 1);
            if (body.length == 0 || body.length > MAX_RESPONSE_BYTES) {
                throw new IOException("Taille de réponse invalide.");
            }
            String json = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString();
            try (var parser = JsonSerialization.mapper.createParser(json)) {
                if (parser.nextToken() == null) {
                    throw new IOException("Document JSON vide.");
                }
                JsonSerialization.mapper.readTree(parser);
                if (parser.nextToken() != null) {
                    throw new IOException("Un seul document JSON est attendu.");
                }
            }
            return json;
        }
    }

    private void fail(AuthenticationFlowContext context, String diagnostic) {
        LOG.warn(diagnostic);
        context.failure(AuthenticationFlowError.INTERNAL_ERROR);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.failure(AuthenticationFlowError.INTERNAL_ERROR);
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
