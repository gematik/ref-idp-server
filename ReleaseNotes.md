# Release 31.0.0

- remove Biometrics
- update dependencies

# Release 30.1.2

- update dependencies

# Release 30.1.1

- ready for Java 25
- update dependencies

# Release 30.1.0

- extend IIdpClient
- update dependencies

# Release 30.0.11

- update dependencies
- docker health check without curl

# Release 30.0.9

- update dependencies

# Release 30.0.5

- fix CWE-601 Open Redirect Vulnerability, thanks to Machine Spirits UG
- update dependencies

# Release 30.0.3

- adapt docker configuration to spring 4.x.x
- refactor logging configuration
- update dependencies

# Release 30.0.2

- migrate to spring boot 4.0.0
- migrate to jackson 3.x
- remove generation of TokenFlow HTML files (TokenloggerTest)
- idp-client: remove unused login with alternative authentication
- remove unused BiometrieClient
- update dependencies

# Release 29.3.3

- add custom encryption header claims to JWE
- fix KVNRs in testsuite
- update dependencies

# Release 29.3.2

- renew signer for discovery document
- update dependencies

# Release 29.3.1

- update file headers

# Release 29.3.0

- remove spring dependencies from idp-crypto and idp-commons
- update certificates
- refactor some tests with respect to ecc-migration

# Release 29.2.7

- adjust POMs to meet Maven Central standards
- update dependencies

# Release 29.2.5

- add a test case for eRezept auth servers entity statement
- update dependencies

# Release 29.2.4

- refactoring to remove commons-validator due to vulnerability CVE-2025-48734 and others
- update dependencies

# Release 29.2.2

- update almost expired certificates
- update dependencies

# Release 29.2.1

- bugfix ANFIM-64:retrieveDiscoveryDocument failed on missing endpoints and given fixedIdpUrl
- update dependencies

# Release 29.2.0

- refactor setting/printing log level - see [idp-server logging](README.md#idp-server-logging)
- fix unirest instance in unit tests
- fix content of tokenflow files on gitHub pages
- update almost expired certificates
- update dependencies

# Release 29.1.9

- fix tokenflow files on gitHub pages
- update dependencies

# Release 29.1.8

- fix tokenflow files containing error "HTTP/1.1 request does not contain Host header"
- update dependencies

# Release 29.1.7

- fix https://github.com/gematik/ref-idp-server/issues/43
- skip docker build as default
- add ability to customize IdpClient Unirest instance
- remove deprecated version-string in docker-compose file

# Release 29.1.5

- update TSL
- add testcase for auth with substantial and SSO
- update test certificate
- remove module idp-operations
- update dependencies and refactor deprecated code

# Release 29.1.0

- remove fasttrack functionality
- update dependencies

# Release 29.0.4

- add method isExpired() to IdpJoseObject

# Release 29.0.3

- fix missing claim ORGANIZATION_IK in configuration

# Release 29.0.2

- add organizationIk claim to token
- fix in acr/amr to work with erp-fd without any change on their end
- update dependencies

# Release 29.0.1

- Java 21
- switch to docker base image eclipse-temurin:21-jre
- replace hard coded values for ACR/AMR in access and id token with dynamic values by reading them
  from authentication
  token

# Release 28.0.2

- update dependencies (unirest-java -> unirest-java-core)

# Release 28.0.1

- remove parent pom from testsuite to avoid dependency conflicts
- update dependencies
- updating some test certificates
- remove Aforeporter from testsuite

# Release 27.0.3

- switch to docker base image eclipse-temurin:17-jre
- rename docker image
- update dependencies

# Release 27.0.2

- adapt idp-client login for ePA (wip)

# Release 27.0.1

- add missing scope for gitHub

# Release 27.0.0

- idp-client login for ePA (wip)
- read server URL at server startup, remove code for extracting server URL from request
- update test certificates
- update dependencies

# Release 26.0.1

- add claim for family name
- update dependencies

# Release 26.0.0

- Refactoring Key handling
- update dependencies

# Release 25.1.1

- IdpJwtProcessor can be instantiated without X509Certificate

# Release 25.1.0

- update unit test data
- update dependencies
- extend API to read PublicKey and plain PrivateKey from pem file

# Release 25.0.5

- replace test certificates that are about to expire
- update dependencies

# Release 25.0.4

- fix copyright header

# Release 25.0.3

- add alg in JWK for P-256-Keys

# Release 25.0.2

- fix open redirect vulnerability
- fixes in testsuite and idp-server for cr31
- update test certificates
- update dependencies

# Release 25.0.1

- TokenClaimExtraction extended

# Release 25.0.0

- deprecated method JsonWebToken#encrypt(Key) removed
- Bump mysql to 8.0.29 to provide full development compatibility on arm64
- builder for access and id token can now handle display name
- fix bug that claims with value null don't appear in id_token
- update dependencies

# Release 24.1.0

- method JsonWebToken#encrypt(Key) is deprecated
- refactor creating an IdpJwe in JsonWebToken.class

# Release 24.0.4

- add security policy and disclaimer
- set log level for some packages as JVM property
- set "gematik reference authorization server" in federated IDP list
- update dependencies

# Release 24.0.0

- api breaking change: remove unused property from AuthenticationTokenBuilder
- api breaking change: implement new endpoint and add to discovery document (fed_idp_list_uri)
- update dependencies

# Release 23.0.4

- fix MySQLDialect in docker compose file (required for update of spring-boot-starter-parent to
  3.1.0)
- update dependencies
- update copyright

# Release 23.0.2

- add ParResponse, used in sektoral IDPs and Authorization servers
- application.yaml of idp-client deleted
- update dependencies

# Release 23.0.1

- remove federation from repository (keep fedmaster)
- idp-sektoral with fasttrack functionality only (not published on gitHub)
- external pull request for docker-compose integrated

# Release 22.0.4

- change code_verifier length to 32 bytes
- extend API for generation of code_verifier
- max length of nonce increased

# Release 22.0.3

- JwtBuilder supports NIST curves
- refresh certificates

# Release 22.0.1

- change userTypesSupported in OpenidProvider to String[]

# Release 21.0.33

- add invalid_scope to OAuth2ErrorClass

# Release 21.0.30

- change entity statement of federation

# Release 21.0.25

- refactor KeyConfiguration, PkiIdentity
- update dependencies

# Release 21.0.23

- update tsl
- fix entity statement of idp-sektoral
- update dependencies

# Release 21.0.22

- update dependencies
- spring boot 3.0.2
- log4j2 (without FILE logger) instead of logback
- minor fixes

# Release 21.0.20

- replace a certificate in the testsuite that is going to expire soon
- configuration of scopes for idp-server via application.yml

# Release 21.0.16

- fix invalid certificates
- fix location in 302 error message
- refactoring nonce generation
- update dependencies

# Release 21.0.14

- reformat code: spotless-maven-plugin, style: GOOGLE

# Release 21.0.12

- update dependencies

# Release 21.0.8

- fix: add source plugin and javadoc to bring Idp-Client to maven central repository

# Release 21.0.7

- publish Idp-client on maven central repository

# Release 21.0.3

- publish docker image at https://hub.docker.com/r/gematik1/idp-server

# Release 21.0.1

- update gemLibPki
- add docker compose file

# Release 21.0.0

- Java version 17 mandatory

# Release 20.1.0

- IDP Federation Proof of Concept improvements

# Release 20.0.9

- use SecureRandom
- publish docker compose file for Idp-Server
- use Tiger test framework
- add IDP Federation Proof of Concept
- update dependencies
- clean code smells

# Release 19.3.0

- hot fix: exclude non existent dependency

# Release 19.2.0

- Dependencies aktualisiert
- Federation Master, Fachdienst und Sektoralen IDP mit ersten Endpunkten für PoC bereitgestellt
- Testsuite akzeptiert jetzt zusätzliche Scopes im Discovery Document und zusätzliche Schlüssel im
  JWKS
- IDP Client unterstützt jetzt den Claim "e-rezept-dev"
- tiger-test-lib version korrigiert

# Release 19.1.0

- Bereitstellung eines MVP für einen sektoralen IDP
- Unterstützung des Fast Track Flows im IDP Server
- Erweiterung der Testsuite um Testfälle für den Fast Track (gekennzeichnet über @FastTrack
  Annotation)
- Die vom sektoralen IDP bereitgestellten Token sind momentan noch statisch
- Der sektorale IDP bietet keine Authentisierungsmethode an, sondern liefert direkt den
  AUTHORIZATION_CODE aus
- Noch keine Tokenverschlüsslung auf der Strecke zwischen zentralem und sektoralem IDP
- Erweiterung eines Testfalls um weitere HBA-Ausprägungen
- Für SMC-Bs wird jetzt der commonName statt des organizationNames verwendet

# Release 18.1.0

- Fehlermeldungen in Testsuite überarbeitet
- Server wertet AMR aus
- Testsuite ergänzt um Test zum AMR, zum userAgent, zu abgelaufenen SSO-Token

# Release 18.0.0

- IDP-Client für ExternalizedSignature bei RSA erweitert
- AMR erweitert (Fix für Biometrie)
- Token-Flow Korrektur: Issuer wird korrekt befüllt

# Release 17.0.0

- Anpassungen bei Fehlermeldungen

# Release 16.0.0

- JWK-Koordinaten sind nun BigEndian kodiert
- Datentypen in Fehlermeldungen korrigiert

# Release 15.0.0

* Login mit AltAuth benötigt exp-Header in encrypted_signed_challenge
* Fehlercodes für altAuth-Endpunkte harmonisiert

# Release 14.0.0

* Korrigierte Fehlermeldungen
* MockClient kann AUD dynamisch befüllen
* DD hat Pairing als supported Scope
* Null-Json-Value-Handling in der Testsuite verbessert
* Option für Hex-Encoded symmetric-Keys in Test-Config
* RBeL-Flow Kommentare angepasst

# Release 13.0.1

* github pages link korrigiert

# Release 13.0.0

* aud in Access-Tokens wird nun korrekt gesetzt
* Verbessertes Flow-Rendering (HTML-Seiten durch RBeL-Logger)
* Testsuite speichert nun den Flow für jeden Testfall
* Erweiterte Konfigurierbarkeit der Testsuite
* Adaptierung SignedChallenge/Token encryption

# Release 12.0.0

* Korrekte Umsetzung des signed challenge flows
* Anpassung alternative Authentisierung CR/Datenformate Version 1.1.7
* Diverse Bugfixes im Basis- sowie Altauthflow
* IDP-Client erweitert zur Nutzung externer Schlüssel
* Zusätzliche Testfälle in der Testsuite für
    * Validierung von RSA-Zertifikaten als eGK
    * Validierung ungültiger Inhalte auf eGK
* Einbindung RBelLogger in Testsuite https://github.com/gematik/app-RbelLogger
* Konfigurierbare Variablen in der Testsuite
* Überarbeitung der IDP Fehlermeldungen (nicht final)
* Aktualisierung der Requirements auf Baseline für Testsuite

# Release 11.1.0

* GemLibPki-Version auf Version 0.4.1 aktualisiert

# Release 11.0.0

* Accept header werden vom IDP-Client benutzt sowie vom Server validiert
* Erstes Set von Testszenarien mit Anforderungen verlinkt
* NBF entfernt
* Endpunkt pairing in pairings umbenannt
* Korrekte Werte für not_after in Pairing-Data in der Testsuite
* Discoverydocument an neue Spezifikation angepasst
* IDP PUK_ENC ohne X5C in JWKS_URI Response
* Testsuite um Testfall für Primärsystem ohne SSO_TOKEN erweitert

# Release 10.0.0

* Fehlermeldungen spezifikationskonform im Basisflow
* CLAIMS ACR/NBF/AT_HASH/EXP/CTY spezifikationskonform
* Discovery Document überarbeitet
* AFO Reporter in Testsuite integriert

# Release 9.0.0

- Korrigierte redirect_uri
- Renaming ssotoken => sso_token
- kid in Header-Token enthalten
- kid-Werte im JWKS-Endpunkt und in einzelnen Schlüssel-Endpunkten vereinheitlicht
- Testfälle zur alternativen Authentisierung enthalten
- ACR-Wert angepasst
- jti im ID-Token ergänzt
- Versionranges für GemLibPki korrigiert

# Release 8.1.0

- User consent angepasst
- Validierung von device und pairing Daten implementiert
- Testsuite um Token Verschlüsselung für den Pairing Endpunkt erweitert
- gemlibPKI Version update -- fix https://github.com/gematik/ref-idp-server/issues/2

# Release 8.0.0

- Versionsnummer in den Response-Headern ersichtlich
- Aktuelles Bespiel für den TokenFlow unter /tokenFlow.html abrufbar
- Fix für lokales Discovery Document
- Biometrie Kommunikation verschlüsselt
- Draft Set Testfälle für Biometrie Registrierungsendpunkt
- Umstellung Schlüssel AUTH/TOKEN auf SIGN/ENC
- Einbindung der gemLibPKI
- ID-Token enthält nonce
- Fix für lokales Disc Doc in der Testsuite

# Release 7.0.0

RELEASE 7.0.0 IDP

- Es gibt einen TokenLoggerTest der die Tokens des Workflows in ein Dokument speichert (siehe
  idp-server/target)
- Prüfungen Tokengültigkeit
- diverse Tokenclaims angepasst
- Tokenverschlüsselung umgesetzt Testsuite
- Tokenverschlüsslung wird in der Testsuite geprüft (konfigurierbar)
- Beide Flows weitestgehend positiv und negativ getestet
- erste Testfälle zur Biometrie enthalten (Registrierung)
- Korrekturen zum Flow
- Abweichungen in der API konsolidiert

# Release 6.0.0

RELEASE 6.0.0

# Release 5.1.0

RELEASE 5.1.0 Zulassungstest Version 1.1.0

# Release 5.0.0

RELEASE 5.0.0 Zulassungstest Stufe 1

# Release 4.0.0

RELEASE 4.0.0

