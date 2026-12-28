<?php

namespace facilo\portero\Core;

use facilo\portero\Core\Saml2\Utils;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Size limits for a SAML message, checked before php-saml sees it. It reads the keys a message carries before it checks any signature,
 * so without these a stranger could keep the server busy with one huge key (GHSA-c6f7-963g-57x7).
 */
final class SamlGuard
{
    /** Real responses are a few KB, and the largest, with hundreds of groups, stay well under this. */
    public const MESSAGE_BYTES = 1_048_576;
    /** The same in base64, with room for line breaks. */
    public const ENCODED_BYTES = 1_572_864;
    public const CERTIFICATE_BYTES = 8192;
    /** The same limit as xmlseclibs 5.0.3: RSA keys up to 16,384 bits. */
    public const KEY_BITS = 16384;
    public const CERTIFICATES = 20;

    /**
     * @param string|null $spKey opens an encrypted assertion, because what's inside carries keys too, and anyone can encrypt to our public certificate
     * @throws Refused
     */
    public static function response(string $samlResponse, ?string $spKey): void
    {
        $document = self::load(self::decode($samlResponse, 'bad_signature'), 'bad_signature');
        self::document($document);
        $encrypted = Utils::query($document, '/samlp:Response/saml:EncryptedAssertion/xenc:EncryptedData')->item(0);
        if ($encrypted === null || $spKey === null || $spKey === '') {
            return;
        }
        try {
            $key = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, ['type' => 'private']);
            $key->loadKey($spKey);
            $assertion = Utils::decryptElement($encrypted, $key);
        } catch (\Throwable $e) {
            throw new Refused('bad_signature', mb_substr($e->getMessage(), 0, 160));
        }
        self::document($assertion->ownerDocument);
    }

    /** A logout request from the query, inflated the way php-saml does it but never past the limit. */
    public static function logoutRequest(string $samlRequest): void
    {
        $raw = self::decode($samlRequest, 'logout_invalid');
        $inflated = @gzinflate($raw, self::MESSAGE_BYTES);
        self::document(self::load($inflated ?: $raw, 'logout_invalid'), 'logout_invalid');
    }

    /** @throws Refused */
    public static function size(string $encoded, string $reason = 'bad_signature'): void
    {
        if (strlen($encoded) > self::ENCODED_BYTES) {
            throw new Refused($reason, 'message too large');
        }
    }

    /** @throws Refused */
    public static function document(\DOMDocument $document, string $reason = 'bad_signature'): void
    {
        $xpath = new \DOMXPath($document);
        // By local name, because xmlseclibs looks at that and not at the namespace.
        foreach ($xpath->query('//*[local-name()="RSAKeyValue"]//*[local-name()="Modulus" or local-name()="Exponent"]') as $number) {
            if (strlen(self::bytes($number)) * 8 > self::KEY_BITS + 8) {
                throw new Refused($reason, 'key too large in KeyInfo');
            }
        }
        $certificates = $xpath->query('//*[local-name()="X509Certificate"]');
        if ($certificates->length > self::CERTIFICATES) {
            throw new Refused($reason, 'too many certificates in KeyInfo');
        }
        foreach ($certificates as $certificate) {
            $der = self::bytes($certificate);
            if (strlen($der) > self::CERTIFICATE_BYTES) {
                throw new Refused($reason, 'certificate too large in KeyInfo');
            }
            $key = openssl_pkey_get_public("-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n");
            if ($key === false) {
                throw new Refused($reason, 'unreadable certificate in KeyInfo');
            }
            if ((openssl_pkey_get_details($key)['bits'] ?? PHP_INT_MAX) > self::KEY_BITS) {
                throw new Refused($reason, 'key too large in KeyInfo');
            }
        }
    }

    private static function decode(string $encoded, string $reason): string
    {
        self::size($encoded, $reason);
        $raw = (string) base64_decode($encoded);
        if (strlen($raw) > self::MESSAGE_BYTES) {
            throw new Refused($reason, 'message too large');
        }
        return $raw;
    }

    private static function load(string $xml, string $reason): \DOMDocument
    {
        try {
            $document = $xml === '' ? false : Utils::loadXML(new \DOMDocument(), $xml);
        } catch (\Exception) {
            $document = false;
        }
        return $document ?: throw new Refused($reason, 'unsafe or invalid XML');
    }

    private static function bytes(\DOMNode $node): string
    {
        return (string) base64_decode($node->textContent);
    }
}
