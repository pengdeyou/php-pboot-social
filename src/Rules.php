<?php

declare(strict_types=1);

namespace PbootSocial;

/**
 * **纯规则函数** ✓ —— 五语言必须逐字一致 ✓。
 */
final class Rules
{
    private function __construct()
    {
    }

    /** 判 **键是否敏感** ✓（J16 ✓）。 */
    public static function isSensitiveKey(string $key): bool
    {
        return in_array(strtolower(trim($key)), Constants::SENSITIVE_KEYS, true);
    }

    /**
     * 渲染 **键值对** ✓（J16 ✓ —— 按**名字典序** ✓）。
     *
     * @param array<string, string> $params 键值对 ✓
     */
    public static function renderParams(array $params): string
    {
        $sorted = $params;
        ksort($sorted, SORT_STRING);
        $parts = [];
        foreach ($sorted as $key => $value) {
            if (self::isSensitiveKey((string) $key)) {
                $value = '***';
            }
            $parts[] = $key . '=' . $value;
        }

        return implode(', ', $parts);
    }

    /** **percent-encoding** ✓（J01 ✓ —— 空格 → `+` ✓）。 */
    public static function encodeComponent(string $raw): string
    {
        $out = '';
        $length = strlen($raw);
        for ($index = 0; $index < $length; $index++) {
            $char = $raw[$index];
            $ord = ord($char);
            $unreserved = ($ord >= 0x41 && $ord <= 0x5A) || ($ord >= 0x61 && $ord <= 0x7A)
                || ($ord >= 0x30 && $ord <= 0x39) || $ord === 0x2D || $ord === 0x5F
                || $ord === 0x2E || $ord === 0x7E;
            if ($unreserved) {
                $out .= $char;
            } elseif ($ord === 0x20) {
                $out .= '+';
            } else {
                $out .= '%' . strtoupper(str_pad(dechex($ord), 2, '0', STR_PAD_LEFT));
            }
        }

        return $out;
    }

    /** 生成 **state** ✓（J02 ✓ —— 32 位小写十六进制 ✓）。 */
    public static function newState(): string
    {
        return bin2hex(random_bytes(intdiv(Constants::STATE_LENGTH, 2)));
    }

    /**
     * 构造 **授权 URL** ✓（J01/J05/J06/J20 ✓）。
     *
     * @return array{0: string, 1: string} URL 与结果码 ✓
     */
    public static function authorizeUrl(Config $config, string $scope, string $state): array
    {
        if ($config->responseType !== '' && strtolower(trim($config->responseType)) !== 'code') {
            return ['', Code::UNSUPPORTED_RESPONSE_TYPE];
        }
        if (trim($config->clientId) === '') {
            return ['', Code::INVALID_CLIENT_ID];
        }
        if (trim($config->redirectUri) === '') {
            return ['', Code::INVALID_REDIRECT_URI];
        }
        if (count($config->allowedRedirectUris) > 0 && !in_array($config->redirectUri, $config->allowedRedirectUris, true)) {
            return ['', Code::REDIRECT_URI_NOT_ALLOWED];
        }
        if (count($config->allowedScopes) > 0) {
            foreach (preg_split('/\s+/', trim($scope)) ?: [] as $item) {
                if ($item !== '' && !in_array($item, $config->allowedScopes, true)) {
                    return ['', Code::SCOPE_NOT_ALLOWED];
                }
            }
        }
        $endpoint = $config->endpoint();
        if ($endpoint === '') {
            return ['', Code::INVALID_CLIENT_ID];
        }
        $parts = [
            'client_id=' . self::encodeComponent($config->clientId),
            'redirect_uri=' . self::encodeComponent($config->redirectUri),
            'response_type=code',
            'scope=' . self::encodeComponent($scope),
            'state=' . self::encodeComponent($state),
        ];

        return [$endpoint . '?' . implode('&', $parts), Code::OK];
    }

    /**
     * 构造 **code 换 token 表单** ✓（J07 ✓）。
     *
     * @return array{0: array<int, string>|null, 1: string} 表单项与结果码 ✓
     */
    public static function tokenRequestForm(Config $config, string $code): array
    {
        if (trim($code) === '') {
            return [null, Code::INVALID_CODE];
        }

        return [[
            'grant_type=authorization_code',
            'code=' . self::encodeComponent($code),
            'redirect_uri=' . self::encodeComponent($config->redirectUri),
            'client_id=' . self::encodeComponent($config->clientId),
            'client_secret=' . self::encodeComponent($config->clientSecret),
        ], Code::OK];
    }

    /**
     * 构造 **刷新 token 表单** ✓（J11 ✓）。
     *
     * @return array{0: array<int, string>|null, 1: string} 表单项与结果码 ✓
     */
    public static function refreshRequestForm(Config $config, string $refreshToken): array
    {
        if (trim($refreshToken) === '') {
            return [null, Code::INVALID_TOKEN_RESPONSE];
        }

        return [[
            'grant_type=refresh_token',
            'refresh_token=' . self::encodeComponent($refreshToken),
            'client_id=' . self::encodeComponent($config->clientId),
            'client_secret=' . self::encodeComponent($config->clientSecret),
        ], Code::OK];
    }

    /**
     * 构造 **注销 token 表单** ✓（J12 ✓）。
     *
     * @return array{0: array<int, string>|null, 1: string} 表单项与结果码 ✓
     */
    public static function revokeRequestForm(Config $config, string $token): array
    {
        if (trim($token) === '') {
            return [null, Code::INVALID_TOKEN_RESPONSE];
        }

        return [[
            'token=' . self::encodeComponent($token),
            'client_id=' . self::encodeComponent($config->clientId),
            'client_secret=' . self::encodeComponent($config->clientSecret),
        ], Code::OK];
    }

    /**
     * 解析 **token 响应** ✓（J08 ✓）。
     *
     * @param array<string, mixed> $raw 响应字段 ✓
     * @return array{0: array<string, mixed>|null, 1: string} 令牌与结果码 ✓
     */
    public static function parseTokenResponse(array $raw): array
    {
        $access = isset($raw['access_token']) ? (string) $raw['access_token'] : '';
        if (trim($access) === '') {
            return [null, Code::INVALID_TOKEN_RESPONSE];
        }
        $type = isset($raw['token_type']) ? (string) $raw['token_type'] : '';
        if (trim($type) === '') {
            $type = 'bearer';
        }
        $expires = 0;
        if (isset($raw['expires_in'])) {
            $expires = (int) $raw['expires_in'];
        }

        return [[
            'access_token' => $access,
            'token_type' => $type,
            'expires_in' => $expires,
            'refresh_token' => isset($raw['refresh_token']) ? (string) $raw['refresh_token'] : '',
        ], Code::OK];
    }

    /** 映射 **OAuth 错误** ✓（J09 ✓）。 */
    public static function mapOAuthError(string $errorCode): string
    {
        switch (strtolower(trim($errorCode))) {
            case 'invalid_grant':
                return Code::INVALID_GRANT;
            case 'invalid_client':
                return Code::INVALID_CLIENT;
            case 'unauthorized_client':
                return Code::UNAUTHORIZED_CLIENT;
            case 'unsupported_grant_type':
                return Code::UNSUPPORTED_GRANT_TYPE;
            default:
                return Code::OAUTH_ERROR;
        }
    }

    /** 判 **token 是否过期** ✓（J10 ✓）。 */
    public static function isTokenExpired(int $expiresIn, int $elapsed): bool
    {
        return $elapsed >= $expiresIn;
    }

    /**
     * 计算 **PKCE challenge** ✓（J13 ✓ —— base64url(sha256(verifier)) ✓ 无填充 ✓）。
     *
     * @return array{0: string, 1: string} challenge 与结果码 ✓
     */
    public static function pkceChallenge(string $verifier): array
    {
        if (strlen($verifier) < Constants::PKCE_VERIFIER_MIN_LENGTH
            || strlen($verifier) > Constants::PKCE_VERIFIER_MAX_LENGTH) {
            return ['', Code::INVALID_CODE_VERIFIER];
        }
        $encoded = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        return [$encoded, Code::OK];
    }

    /**
     * 映射 **用户信息** ✓（J14/J15 ✓）。
     *
     * @param array<string, mixed> $raw 用户信息 ✓
     * @return array{0: array<string, string>|null, 1: string} 资料与结果码 ✓
     */
    public static function mapProfile(string $provider, array $raw): array
    {
        $userId = '';
        if (isset($raw['id'])) {
            if (is_float($raw['id']) || is_int($raw['id'])) {
                $value = (float) $raw['id'];
                $userId = $value == floor($value) ? (string) (int) $value : (string) $value;
            } else {
                $userId = trim((string) $raw['id']);
            }
        }
        if ($userId === '') {
            return [null, Code::INVALID_USER_RESPONSE];
        }
        $nickname = isset($raw['name']) ? trim((string) $raw['name']) : '';
        if ($nickname === '') {
            $nickname = isset($raw['login']) ? trim((string) $raw['login']) : '';
        }
        if ($nickname === '') {
            $nickname = $userId;
        }

        return [[
            'provider' => $provider,
            'user_id' => $userId,
            'nickname' => $nickname,
            'email' => isset($raw['email']) ? trim((string) $raw['email']) : '',
            'avatar' => isset($raw['avatar_url']) ? trim((string) $raw['avatar_url']) : '',
        ], Code::OK];
    }
}
