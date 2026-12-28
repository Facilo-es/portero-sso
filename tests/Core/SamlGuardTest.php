<?php

namespace facilo\portero\tests\Core;

use facilo\portero\Core\Connection;
use facilo\portero\Core\Refused;
use facilo\portero\Core\SamlBroker;
use facilo\portero\Core\SamlGuard;
use facilo\portero\Core\Urls;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** GHSA-c6f7-963g-57x7. KeyInfo isn't covered by the signature, so every message here is a good login with only its KeyInfo changed. */
final class SamlGuardTest extends TestCase
{
    private static SamlFixture $idp;
    private static SamlFixture $sp;
    private int $now;
    private SamlBroker $broker;
    private Urls $urls;

    public static function setUpBeforeClass(): void
    {
        self::$idp = new SamlFixture();
        self::$sp = new SamlFixture();
    }

    protected function setUp(): void
    {
        $this->now = time();
        $this->broker = new SamlBroker(new FixedClock($this->now));
        $this->urls = new Urls('https://site.test', 'okta');
    }

    protected function tearDown(): void
    {
        $_GET = [];
        unset($_SERVER['QUERY_STRING']);
    }

    private static function x509(string $certificate, int $times = 1): string
    {
        return str_repeat("<ds:X509Data><ds:X509Certificate>$certificate</ds:X509Certificate></ds:X509Data>", $times);
    }

    private static function rsa(int $modulus, int $exponent = 3): string
    {
        return '<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>' . base64_encode("\x7f" . random_bytes($modulus - 1)) . '</ds:Modulus><ds:Exponent>' . base64_encode("\x01" . random_bytes($exponent - 1)) . '</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>';
    }

    /** A signed assertion whose KeyInfo holds this instead. */
    private function assertion(string $keyInfo): string
    {
        $xml = self::$idp->sign(self::$idp->assertion($this->now));
        return preg_replace('~(<ds:KeyInfo[^>]*>).*(</ds:KeyInfo>)~s', '${1}' . $keyInfo . '${2}', $xml, 1);
    }

    /** @return string|null what the refusal said, or null for a sign-in */
    private function plain(string $assertion): ?string
    {
        return $this->consume(self::$idp->response($this->now, $assertion), []);
    }

    private function encrypted(string $assertion): ?string
    {
        return $this->consume(self::$idp->response($this->now, self::$idp->encrypt($assertion, self::$sp->cert)), ['encryptAssertions' => true]);
    }

    private function consume(string $response, array $saml): ?string
    {
        try {
            $out = $this->broker->consume(Support::connection(['saml' => self::$idp->saml($saml)]), $this->urls, $response, '_req1', ['key' => self::$sp->key, 'cert' => self::$sp->cert]);
            $this->assertSame('elena@acme.com', $out['identity']->email);
            return null;
        } catch (Refused $refused) {
            $this->assertSame('bad_signature', $refused->reason);
            return $refused->detail;
        }
    }

    /** @return iterable<string, array{string}> */
    public static function usual(): iterable
    {
        $idp = new SamlFixture();
        yield 'one certificate' => [self::x509($idp->certBody())];
        yield 'wrapped lines' => [self::x509(chunk_split($idp->certBody(), 64, "\n"))];
        yield 'a chain of four' => [self::x509($idp->certBody(), 4)];
        yield 'with a normal RSAKeyValue next to the certificate' => ['<ds:KeyName>k1</ds:KeyName>' . self::x509($idp->certBody()) . self::rsa(256)];
        yield 'an RSA key of 16,384 bits' => [self::x509($idp->certWithModulus(2048))];
    }

    #[DataProvider('usual')]
    public function testUsualKeysStillSignIn(string $keyInfo): void
    {
        $this->assertNull($this->plain($this->assertion($keyInfo)));
        $this->assertNull($this->encrypted($this->assertion($keyInfo)));
    }

    /** @return iterable<string, array{string, string}> */
    public static function oversized(): iterable
    {
        $idp = new SamlFixture();
        yield 'modulus in RSAKeyValue' => [self::rsa(65536), 'key too large in KeyInfo'];
        yield 'modulus just over' => [self::rsa(2050), 'key too large in KeyInfo'];
        yield 'exponent in RSAKeyValue' => [self::rsa(256, 65536), 'key too large in KeyInfo'];
        yield 'RSAKeyValue in another namespace' => [str_replace('ds:', 'x:', str_replace('<ds:KeyValue>', '<ds:KeyValue xmlns:x="urn:x">', self::rsa(4096))), 'key too large in KeyInfo'];
        yield 'certificate' => [self::x509($idp->certWithModulus(65536)), 'certificate too large in KeyInfo'];
        yield 'small certificate, large modulus' => [self::x509($idp->certWithModulus(4096)), 'key too large in KeyInfo'];
        yield 'second certificate' => [self::x509($idp->certBody()) . self::x509($idp->certWithModulus(4096)), 'key too large in KeyInfo'];
        yield 'a crowd of certificates' => [self::x509($idp->certBody(), 21), 'too many certificates in KeyInfo'];
        yield 'not a certificate' => [self::x509(base64_encode(random_bytes(600))), 'unreadable certificate in KeyInfo'];
    }

    #[DataProvider('oversized')]
    public function testOversizedKeysAreRefused(string $keyInfo, string $detail): void
    {
        $this->assertSame($detail, $this->plain($this->assertion($keyInfo)));
        $this->assertSame($detail, $this->encrypted($this->assertion($keyInfo)), 'inside an encrypted assertion');
    }

    public function testOversizedKeyNextToTheEncryptedKey(): void
    {
        $xml = self::$idp->encrypt(self::$idp->sign(self::$idp->assertion($this->now)), self::$sp->cert);
        $xml = preg_replace('~<(\w+:)?KeyInfo[^>]*>~', '$0' . str_replace('<ds:KeyValue>', '<ds:KeyValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#">', self::rsa(4096)), $xml, 1, $count);
        $this->assertSame(1, $count);
        $this->assertSame('key too large in KeyInfo', $this->consume(self::$idp->response($this->now, $xml), ['encryptAssertions' => true]));
    }

    public function testMessageSize(): void
    {
        $padding = static fn(int $bytes) => '<!--' . str_repeat('x', $bytes) . '-->';
        $good = $this->assertion(self::x509(self::$idp->certBody()));
        $this->assertNull($this->consume(self::$idp->response($this->now, $good . $padding(900_000)), []));
        $big = self::$idp->response($this->now, $good . $padding(SamlGuard::MESSAGE_BYTES));
        $this->assertSame('message too large', $this->consume($big, []));
        $huge = $big . str_repeat('A', SamlGuard::MESSAGE_BYTES);
        $this->assertNull($this->broker->issuer($huge));
        $this->expectException(Refused::class);
        $this->broker->inResponseTo($huge);
    }

    private function logout(string $inside): ?string
    {
        self::$idp->logoutRequest($this->now, ['inside' => $inside]);
        $connection = Support::connection(['acceptProviderLogout' => true, 'saml' => self::$idp->saml(['sloUrl' => 'https://idp.test/slo'])]);
        try {
            $this->broker->providerLogout($connection, $this->urls, [], static function (): void {
            });
            return null;
        } catch (Refused $refused) {
            $this->assertSame('logout_invalid', $refused->reason);
            return $refused->detail;
        }
    }

    public function testLogoutRequests(): void
    {
        $signature = static fn(string $keyInfo) => '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue><ds:KeyInfo>' . $keyInfo . '</ds:KeyInfo></ds:Signature>';
        $this->assertNull($this->logout(''));
        $this->assertNull($this->logout($signature(self::x509(self::$idp->certBody()))));
        $this->assertSame('key too large in KeyInfo', $this->logout($signature(self::rsa(4096))));
        $this->assertSame('certificate too large in KeyInfo', $this->logout($signature(self::x509(self::$idp->certWithModulus(65536)))));
        // A few KB in the address that would unpack to 20 MB.
        $this->assertSame('unsafe or invalid XML', $this->logout('<!--' . str_repeat('x', 20_000_000) . '-->'));
    }
}
