<?php

declare(strict_types=1);

namespace PbootSocial;

/**
 * **统一结果码** ✓（J19 ✓ —— 字符串值跨语言完全一致 ✓）。
 */
final class Code
{
    /** 成功 ✓。 */
    public const OK = 'OK';
    /** client_id 非法 ✓。 */
    public const INVALID_CLIENT_ID = 'INVALID_CLIENT_ID';
    /** redirect_uri 为空 ✓。 */
    public const INVALID_REDIRECT_URI = 'INVALID_REDIRECT_URI';
    /** redirect_uri 不在白名单 ✓。 */
    public const REDIRECT_URI_NOT_ALLOWED = 'REDIRECT_URI_NOT_ALLOWED';
    /** scope 不在允许集合 ✓。 */
    public const SCOPE_NOT_ALLOWED = 'SCOPE_NOT_ALLOWED';
    /** 授权类型不支持 ✓。 */
    public const UNSUPPORTED_RESPONSE_TYPE = 'UNSUPPORTED_RESPONSE_TYPE';
    /** state 非法 ✓。 */
    public const INVALID_STATE = 'INVALID_STATE';
    /** state 过期 ✓。 */
    public const STATE_EXPIRED = 'STATE_EXPIRED';
    /** code 非法 ✓。 */
    public const INVALID_CODE = 'INVALID_CODE';
    /** token 响应非法 ✓。 */
    public const INVALID_TOKEN_RESPONSE = 'INVALID_TOKEN_RESPONSE';
    /** 授权码无效 ✓。 */
    public const INVALID_GRANT = 'INVALID_GRANT';
    /** 客户端无效 ✓。 */
    public const INVALID_CLIENT = 'INVALID_CLIENT';
    /** 客户端未授权 ✓。 */
    public const UNAUTHORIZED_CLIENT = 'UNAUTHORIZED_CLIENT';
    /** 授权类型不支持 ✓。 */
    public const UNSUPPORTED_GRANT_TYPE = 'UNSUPPORTED_GRANT_TYPE';
    /** 其它 OAuth 错误 ✓。 */
    public const OAUTH_ERROR = 'OAUTH_ERROR';
    /** PKCE 校验器非法 ✓。 */
    public const INVALID_CODE_VERIFIER = 'INVALID_CODE_VERIFIER';
    /** 用户信息响应非法 ✓。 */
    public const INVALID_USER_RESPONSE = 'INVALID_USER_RESPONSE';
    /** 内部错误 ✓。 */
    public const INTERNAL = 'INTERNAL';

    private function __construct()
    {
    }
}
