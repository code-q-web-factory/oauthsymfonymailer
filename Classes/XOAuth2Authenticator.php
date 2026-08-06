<?php

declare(strict_types=1);

namespace CodeQ\OAuthSymfonyMailer;

use Symfony\Component\Mailer\Exception\TransportExceptionInterface;
use Symfony\Component\Mailer\Exception\UnexpectedResponseException;
use Symfony\Component\Mailer\Transport\Smtp\Auth\AuthenticatorInterface;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;

/**
 * XOAUTH2 authenticator that uses a token provided by Office365OAuthTokenProvider.
 */
class XOAuth2Authenticator implements AuthenticatorInterface
{
    private const SMTP_AUTH_FAILED = 535;

    protected Office365OAuthTokenProvider $tokenProvider;

    /**
     * Method injection by Flow for the token provider.
     */
    public function injectTokenProvider(Office365OAuthTokenProvider $provider): void
    {
        $this->tokenProvider = $provider;
    }

    public function getAuthKeyword(): string
    {
        return 'XOAUTH2';
    }

    public function authenticate(EsmtpTransport $client): void
    {
        try {
            $this->authenticateWithToken($client, $this->tokenProvider->getToken());
        } catch (UnexpectedResponseException $exception) {
            if ($exception->getCode() !== self::SMTP_AUTH_FAILED) {
                throw $exception;
            }

            // A cached token can turn invalid before its expiry (secret rotation,
            // revocation, AAD hiccup) — retry exactly once with a fresh token.
            $this->resetSmtpSession($client);
            try {
                $this->authenticateWithToken($client, $this->tokenProvider->getFreshToken());
            } catch (UnexpectedResponseException $retryException) {
                if ($retryException->getCode() === self::SMTP_AUTH_FAILED) {
                    $this->tokenProvider->invalidateToken();
                }
                throw $retryException;
            }
        }
    }

    protected function authenticateWithToken(EsmtpTransport $client, string $token): void
    {
        $username = (string)$client->getUsername();

        $auth = base64_encode(sprintf("user=%s\x01auth=Bearer %s\x01\x01", $username, $token));

        // 235 is authentication successful response code for SMTP
        $client->executeCommand("AUTH XOAUTH2 $auth\r\n", [235]);
    }

    protected function resetSmtpSession(EsmtpTransport $client): void
    {
        try {
            $client->executeCommand("RSET\r\n", [250]);
        } catch (TransportExceptionInterface $exception) {
            // ignored, like Symfony's own handleAuth() — a failing RSET usually
            // means the server error was final and the retry will surface it
        }
    }
}
