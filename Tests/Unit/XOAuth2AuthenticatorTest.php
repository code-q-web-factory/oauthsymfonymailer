<?php

declare(strict_types=1);

namespace CodeQ\OAuthSymfonyMailer\Tests\Unit;

use CodeQ\OAuthSymfonyMailer\Office365OAuthTokenProvider;
use CodeQ\OAuthSymfonyMailer\XOAuth2Authenticator;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mailer\Exception\UnexpectedResponseException;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;

class XOAuth2AuthenticatorTest extends TestCase
{
    /** @var Office365OAuthTokenProvider&MockObject */
    private Office365OAuthTokenProvider $tokenProvider;
    /** @var EsmtpTransport&MockObject */
    private EsmtpTransport $client;
    private XOAuth2Authenticator $authenticator;

    protected function setUp(): void
    {
        $this->tokenProvider = $this->createMock(Office365OAuthTokenProvider::class);
        $this->client = $this->createMock(EsmtpTransport::class);
        $this->client->method('getUsername')->willReturn('user@example.com');

        $this->authenticator = new XOAuth2Authenticator();
        $this->authenticator->injectTokenProvider($this->tokenProvider);
    }

    private static function authCommand(string $token): string
    {
        $auth = base64_encode("user=user@example.com\x01auth=Bearer {$token}\x01\x01");
        return "AUTH XOAUTH2 $auth\r\n";
    }

    public function testAuthenticatesWithCachedTokenOnFirstTry(): void
    {
        $this->tokenProvider->expects($this->once())->method('getToken')->willReturn('cached');
        $this->tokenProvider->expects($this->never())->method('getFreshToken');

        $this->client->expects($this->once())
            ->method('executeCommand')
            ->with(self::authCommand('cached'), [235])
            ->willReturn('235 OK');

        $this->authenticator->authenticate($this->client);
    }

    public function testRetriesOnceWithFreshTokenOn535(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('stale');
        $this->tokenProvider->expects($this->once())->method('getFreshToken')->willReturn('fresh');

        $rejection = new UnexpectedResponseException('Expected response code "235" but got code "535"', 535);
        $this->client->expects($this->exactly(3))
            ->method('executeCommand')
            ->willReturnCallback(function (string $command, array $codes) use ($rejection): string {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    $this->assertSame(self::authCommand('stale'), $command);
                    $this->assertSame([235], $codes);
                    throw $rejection;
                }
                if ($call === 2) {
                    $this->assertSame("RSET\r\n", $command);
                    $this->assertSame([250], $codes);
                    return '250 OK';
                }
                $this->assertSame(self::authCommand('fresh'), $command);
                $this->assertSame([235], $codes);
                return '235 OK';
            });

        $this->authenticator->authenticate($this->client);
    }

    public function testPropagatesTokenFetchFailureDuringRetry(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('stale');
        $fetchFailure = new \RuntimeException('OAuth endpoint unreachable');
        $this->tokenProvider->method('getFreshToken')->willThrowException($fetchFailure);
        $this->tokenProvider->expects($this->never())->method('invalidateToken');

        $this->client->expects($this->exactly(2))
            ->method('executeCommand')
            ->willReturnCallback(function (string $command): string {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    throw new UnexpectedResponseException('got code "535"', 535);
                }
                $this->assertSame("RSET\r\n", $command);
                return '250 OK';
            });

        $this->expectExceptionObject($fetchFailure);
        $this->authenticator->authenticate($this->client);
    }

    public function testDoesNotInvalidateFreshTokenOnNon535RetryFailure(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('stale');
        $this->tokenProvider->method('getFreshToken')->willReturn('fresh');
        $this->tokenProvider->expects($this->never())->method('invalidateToken');

        $temporaryFailure = new UnexpectedResponseException('got code "454"', 454);
        $this->client->method('executeCommand')
            ->willReturnCallback(function (string $command) use ($temporaryFailure): string {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    throw new UnexpectedResponseException('got code "535"', 535);
                }
                if ($call === 2) {
                    return '250 OK'; // RSET
                }
                throw $temporaryFailure;
            });

        $this->expectExceptionObject($temporaryFailure);
        $this->authenticator->authenticate($this->client);
    }

    public function testInvalidatesTokenAndRethrowsWhenRetryAlsoFails(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('stale');
        $this->tokenProvider->method('getFreshToken')->willReturn('fresh');
        $this->tokenProvider->expects($this->once())->method('invalidateToken');

        $firstRejection = new UnexpectedResponseException('got code "535"', 535);
        $secondRejection = new UnexpectedResponseException('still code "535"', 535);
        $this->client->method('executeCommand')
            ->willReturnCallback(function (string $command) use ($firstRejection, $secondRejection): string {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    throw $firstRejection;
                }
                if ($call === 2) {
                    return '250 OK'; // RSET
                }
                throw $secondRejection;
            });

        $this->expectExceptionObject($secondRejection);
        $this->authenticator->authenticate($this->client);
    }

    public function testDoesNotRetryOnNon535Response(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('token');
        $this->tokenProvider->expects($this->never())->method('getFreshToken');

        $rejection = new UnexpectedResponseException('got code "454"', 454);
        $this->client->expects($this->once())
            ->method('executeCommand')
            ->willThrowException($rejection);

        $this->expectExceptionObject($rejection);
        $this->authenticator->authenticate($this->client);
    }

    public function testRetriesEvenWhenRsetFails(): void
    {
        $this->tokenProvider->method('getToken')->willReturn('stale');
        $this->tokenProvider->expects($this->once())->method('getFreshToken')->willReturn('fresh');

        $this->client->expects($this->exactly(3))
            ->method('executeCommand')
            ->willReturnCallback(function (string $command): string {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    throw new UnexpectedResponseException('got code "535"', 535);
                }
                if ($call === 2) {
                    throw new TransportException('connection gone during RSET');
                }
                $this->assertSame(self::authCommand('fresh'), $command);
                return '235 OK';
            });

        $this->authenticator->authenticate($this->client);
    }
}
