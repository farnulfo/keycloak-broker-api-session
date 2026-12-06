package fr.example.keycloak;

import org.keycloak.testframework.remote.providers.runonserver.FetchOnServer;

/**
 * Le framework exécute cette lecture dans le serveur Keycloak. Le test peut ainsi
 * vérifier la note directement sur la session utilisateur.
 */
final class UserSessionNotes {
    private UserSessionNotes() {
    }

    static FetchOnServer readFor(String email) {
        return session -> {
            var realm = session.getContext().getRealm();
            var user = session.users().getUserByEmail(realm, email);
            try (var sessions = session.sessions().getUserSessionsStream(realm, user)) {
                return sessions.findFirst().orElseThrow().getNote(BrokerApiAuthenticator.RESULT_NOTE);
            }
        };
    }
}
