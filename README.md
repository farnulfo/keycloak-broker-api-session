# Enrichir une session Keycloak après une connexion OIDC

Cette extension exécute un appel REST après une authentification auprès d’un fournisseur d’identité OIDC externe. Elle lit le jeton d’accès dans la réponse OIDC disponible dans le flux **Post Login**, effectue un `GET` HTTPS avec l’en-tête `Authorization: Bearer …`, puis enregistre le corps JSON dans la note de session utilisateur `broker-api.response`.

Le projet cible Keycloak **26.8.1** et Java **21**. Le flux est prévu pour les connexions qui passent par l’IdP, y compris la première après la création ou la liaison du compte. L’option **Store Tokens** de l’IdP peut rester désactivée.

## Compiler et installer

```bash
mvn clean verify
cp target/keycloak-broker-api-session-1.0.0.jar /opt/keycloak/providers/
/opt/keycloak/bin/kc.sh build
```

Adaptez `/opt/keycloak` au répertoire d’installation. Redémarrez ensuite Keycloak. Pour un déploiement en conteneur, copiez le JAR dans `/opt/keycloak/providers/` avant d’exécuter `kc.sh build` dans l’image. Pour une autre version du serveur, alignez la propriété `keycloak.version` du POM et validez l’intégration avant le déploiement. L’extension dépend de classes internes du courtier OIDC.

## Exécuter les tests d’intégration

```bash
mvn test
```

Le framework de test officiel démarre une distribution Keycloak 26.8.1 sur la machine locale, déploie les classes compilées de l’extension et provisionne un realm de test par scénario. Les ports locaux 8080, 8443, 9001 et 8500 doivent être disponibles. L’API HTTPS de test écoute sur un port attribué automatiquement.

Les tests vérifient le jeton Bearer envoyé à l’API, la note dans la session utilisateur lors de la première connexion et d’une connexion ultérieure, ainsi que l’absence de session après une réponse HTTP 401 ou un corps JSON invalide. `mvn clean verify` exécute aussi ces tests.

## Configurer le flux

1. Dans **Authentication → Flows**, créez un flux de type **Basic flow**.
2. Ajoutez l’exécution **Charger le résultat de l’API externe en session** et réglez-la sur **Required**.
3. Dans les paramètres de l’exécution, renseignez **URL de l’API**, par exemple `https://api.example.org/me`.
4. Dans **Identity providers**, ouvrez l’IdP OIDC concerné et sélectionnez ce flux dans **Post Login Flow**.
5. Configurez les scopes et l’audience chez l’IdP pour que le jeton d’accès émis soit accepté par l’API. Le certificat HTTPS de l’API doit être reconnu par Keycloak.

L’API doit renvoyer un statut HTTP 2xx et un corps JSON UTF-8 d’au plus 16 Kio. L’extension désactive les redirections HTTP. En cas d’erreur de configuration, de jeton absent ou d’échec de l’appel, elle interrompt la connexion. Les messages émis par l’extension omettent le jeton et le corps de la réponse.

## Lire le résultat

Dans une extension Keycloak qui reçoit le `UserSessionModel` après la connexion, lisez la note ainsi.

```java
String json = userSession.getNote("broker-api.response");
```

La note est renseignée à chaque exécution réussie du flux. Elle est stockée côté serveur avec la session utilisateur, y compris dans le stockage des sessions si celui-ci est persistant. Le projet n’ajoute aucun mapper pour exposer le résultat dans les jetons émis par Keycloak.

Pour vérifier l’intégration, ouvrez une nouvelle session via l’IdP, contrôlez que l’API a reçu l’en-tête Bearer et comparez la note de session au JSON renvoyé. Refaites le parcours avec un compte déjà lié et avec une API qui renvoie un statut 401 pour vérifier l’interruption de la connexion.
