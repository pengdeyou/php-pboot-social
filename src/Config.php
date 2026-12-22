<?php

declare(strict_types=1);

namespace PbootSocial;

/**
 * **授权配置** ✓（J01/J05/J06 ✓）。
 */
final class Config
{
    /** @var string */
    public string $provider = '';
    /** @var string */
    public string $clientId = '';
    /** @var string */
    public string $clientSecret = '';
    /** @var string */
    public string $redirectUri = '';
    /** @var string */
    public string $responseType = '';
    /** @var string */
    public string $authorizeEndpoint = '';
    /** @var array<int, string> */
    public array $allowedRedirectUris = [];
    /** @var array<int, string> */
    public array $allowedScopes = [];

    /** 取**授权端点** ✓（J01 ✓ —— 配置优先 ✓）。 */
    public function endpoint(): string
    {
        if ($this->authorizeEndpoint !== '') {
            return $this->authorizeEndpoint;
        }

        return Constants::AUTHORIZE_ENDPOINTS[strtolower(trim($this->provider))] ?? '';
    }
}
