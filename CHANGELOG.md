# Release Notes for Portero SSO

## 2.0.0-beta.3 - 2026-12-28

This is a security release. Please update.

### Security
- Portero now limits the size of a SAML message and of every key and certificate in it, before the SAML library reads it. Without this, a stranger could send a sign-in or logout message with a huge key to keep the server busy (GHSA-c6f7-963g-57x7, high, in the library xmlseclibs). It didn't let anyone sign in.
- Requires xmlseclibs 5.0.3, which fixes the problem in the library itself.
- On servers where PHP's `register_argc_argv` setting is on, a failed sign-in could leave the reply's address, with its one-time code, in Craft's own logs. Portero now keeps it out.

### Fixed
- New installs work again. Composer was refusing them because of that advisory.
- Portero installs on the Craft 6 betas. Craft 6 changed how plugins create their tables.

### Changed
- Requires Craft 6.0.0-beta.6 or later. That's the version it's tested on.
- The php-saml library is now a copy inside Portero, because no php-saml release accepts the fixed xmlseclibs yet. It will be a normal dependency again when one does.

## 2.0.0-beta.2 - 2026-11-06

### Fixed
- SAML sign-in works with php-saml 4.4.1. Portero now passes the port as text, so the address checked against the provider's reply no longer gains a stray `:443` and valid sign-ins are no longer refused as sent to the wrong address.

### Security
- Requires php-saml 4.4.1 or later, which moves to xmlseclibs 4 and closes the xmlseclibs advisories published in August 2026.

## 2.0.0-beta.1 - 2026-11-03

### Added
- Craft 6 support. Portero now runs on Craft's new plugin base class, with PHP 8.5.

### Changed
- Sign-in, sign-out and the password rules use Craft 6's own events. The control panel login page shows Portero's buttons through Craft 6's sign-in button list.
- A refused password shows Portero's plain reason on Craft 6's login page.
- Tested on Craft 6.0.0-alpha.20 with real SAML and OpenID Connect sign-ins through Keycloak. Okta, Entra ID and Google Workspace use the same code, checked with saved provider replies.

## 1.0.1 - 2026-11-02

### Fixed
- Composer now allows the Craft and Yii installer plugins, so a fresh `composer install` of the plugin works.

## 1.0.0 - 2026-11-02

### Added
- Initial release.
- Unlimited connections, stored in project config, with presets for Okta, Microsoft Entra ID, Google Workspace and Keycloak, and for any other SAML 2.0 or OpenID Connect provider.
- SAML 2.0 sign-in with required signed assertions, optional signed requests and encrypted assertions, metadata by URL, pasted XML or typed fields, and single logout started from Craft or by the provider.
- OpenID Connect sign-in with the Authorization Code flow and PKCE, discovery, RS256 and ES256 tokens, and key caching.
- Sign-in buttons on the control panel login page, and `craft.portero.loginUrl()` for front-end templates.
- Account matching by provider ID, optional matching by email with allowed domains, and optional account creation.
- Attribute mapping, custom user field mapping, group rules, default groups and an optional admin rule.
- Sign-in rules, break-glass accounts, an option to send everyone straight to the provider, and the `portero/rules/off` recovery command.
- Test sign-in, which shows what the provider sent and changes nothing.
- Login history with plain explanations, masked emails and no IP addresses.
- Option to trust the provider's two-step sign-in, a longest-session limit and sign-out of the provider.
- A "Confirm with {provider}" button on Craft's confirm-your-identity box.
- `portero/import/saml-sp`, with `--dry-run`, to move from SAML SSO Service Provider.
- Daily metadata refresh, certificate expiry alerts, `portero/metadata/refresh`, `portero/doctor` and `portero/keys/generate`.
- A one-page security summary for each connection.
- Multi-site: choose which sites a connection works on, and which site's address your provider gets.
- Logout started by the provider: signed SAML requests and OpenID Connect back-channel logout, off by default.
- Linked sign-ins on each person's page in the control panel, with a way to remove them.
- Option to match provider groups to Craft group handles, and to let the provider manage all of a person's groups.
- Events for developers, and `craft.portero.connections()` and `craft.portero.identities()`.
- A setting to leave a connection off the control panel login page.
- Complete Spanish translation of the control panel screens.
- Documentation for each provider, switching, troubleshooting, security and a written risk assessment.
