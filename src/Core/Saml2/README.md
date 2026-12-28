# php-saml, inside Portero

This is [SAML-Toolkits/php-saml](https://github.com/SAML-Toolkits/php-saml) 4.6.0 (MIT, see `LICENSE`), in Portero's own namespace.

It's here because every php-saml release so far needs xmlseclibs 4, and only xmlseclibs 5.0.3 fixes GHSA-c6f7-963g-57x7. It goes back to being a normal dependency once php-saml ships a release that takes xmlseclibs 5.

Changes from 4.6.0, all following php-saml pull request 687:

- The namespace, `OneLogin\Saml2` to `facilo\portero\Core\Saml2`.
- `Utils::createDecryptionContext()` lists the older encryption algorithms xmlseclibs 5 no longer allows by default, under the same settings as before. It works with xmlseclibs 4 and 5.
- `Utils::isSupportedSigningAlgorithm()` no longer lists RSA 1.5, which encrypts and doesn't sign.
- `Utils::validateBinarySign()` skips a certificate it can't use when there are several.

One part of that pull request is left out on purpose: SHA-1 signatures aren't switched back on, because Portero refuses them anyway.
