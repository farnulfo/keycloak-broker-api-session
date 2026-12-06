package fr.example.keycloak;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public final class BrokerApiAuthenticatorFactory implements AuthenticatorFactory {
    static final String API_URL = "apiUrl";

    private final Authenticator authenticator = new BrokerApiAuthenticator();

    @Override
    public String getId() {
        return "broker-api-session";
    }

    @Override
    public String getDisplayType() {
        return "Charger le résultat de l’API externe en session";
    }

    @Override
    public String getHelpText() {
        return "Appelle une API HTTPS avec le jeton de l’IdP OIDC dans le flux Post Login.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(new ProviderConfigProperty(API_URL, "URL de l’API",
                "URL HTTPS appelée en GET avec le jeton Bearer de l’IdP.", ProviderConfigProperty.STRING_TYPE, null));
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return new Requirement[] { Requirement.REQUIRED, Requirement.DISABLED };
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return authenticator;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
