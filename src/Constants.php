<?php

declare(strict_types=1);

namespace PbootSocial;

/**
 * **常量与端点表** ✓（J01/J02/J04/J13/J16 ✓）。
 */
final class Constants
{
    /** state 长度 ✓。 */
    public const STATE_LENGTH = 32;
    /** state 默认存活秒数 ✓。 */
    public const STATE_TTL_SECONDS = 600;
    /** PKCE 校验器最小长度 ✓。 */
    public const PKCE_VERIFIER_MIN_LENGTH = 43;
    /** PKCE 校验器最大长度 ✓。 */
    public const PKCE_VERIFIER_MAX_LENGTH = 128;

    /** 敏感键集合 ✓（J16 ✓）。 */
    public const SENSITIVE_KEYS = [
        'client_secret',
        'access_token',
        'refresh_token',
        'code',
        'id_token',
    ];

    /** 各 provider 的授权端点 ✓（J01 ✓）。 */
    public const AUTHORIZE_ENDPOINTS = [
        'github' => 'https://github.com/login/oauth/authorize',
        'google' => 'https://accounts.google.com/o/oauth2/v2/auth',
        'wechat' => 'https://open.weixin.qq.com/connect/qrconnect',
        'qq' => 'https://graph.qq.com/oauth2.0/authorize',
    ];

    private function __construct()
    {
    }
}
