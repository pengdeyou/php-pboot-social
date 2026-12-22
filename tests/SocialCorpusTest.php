<?php

declare(strict_types=1);

namespace PbootSocial\Tests;

use PHPUnit\Framework\TestCase;
use PbootSocial\Code;
use PbootSocial\Config;
use PbootSocial\Constants;
use PbootSocial\Rules;
use PbootSocial\StateStore;

/**
 * **SOCIAL 语料对照** ✓（J01~J20 ✓）。
 */
final class SocialCorpusTest extends TestCase
{
    /** 读语料 ✓。 */
    private function corpus(): array
    {
        $raw = file_get_contents(__DIR__ . '/../testdata/social_corpus.json');
        self::assertIsString($raw, '读不到语料');
        $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        return $data;
    }

    /** 取段落 ✓。 */
    private function items(string $section): array
    {
        return $this->corpus()[$section] ?? [];
    }

    /** 按语料造**授权配置** ✓。 */
    private function config(array $item): Config
    {
        $config = new Config();
        $config->provider = (string) ($item['provider'] ?? '');
        $config->clientId = (string) ($item['client_id'] ?? '');
        $config->clientSecret = (string) ($item['client_secret'] ?? '');
        $config->redirectUri = (string) ($item['redirect_uri'] ?? '');
        $config->responseType = (string) ($item['response_type'] ?? '');
        $config->allowedRedirectUris = $item['allowed_redirect_uris'] ?? [];
        $config->allowedScopes = $item['allowed_scopes'] ?? [];

        return $config;
    }

    /** 核对**授权 URL** ✓（J01/J02/J05/J06/J20 ✓）。 */
    public function testAuthorize(): void
    {
        foreach ($this->items('authorize_cases') as $item) {
            $id = (string) $item['id'];
            $state = !empty($item['generate_state']) ? Rules::newState() : (string) ($item['state'] ?? '');
            [$url, $code] = Rules::authorizeUrl($this->config($item), (string) ($item['scope'] ?? ''), $state);
            self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
            if ($code !== Code::OK) {
                continue;
            }
            if (isset($item['expect_url'])) {
                self::assertSame((string) $item['expect_url'], $url, $id . ' URL');
            }
            if (isset($item['expect_state_length'])) {
                self::assertSame((int) $item['expect_state_length'], strlen($state), $id . ' state 长度');
                self::assertMatchesRegularExpression('/^[0-9a-f]+$/', $state, $id . ' state 必须小写十六进制');
            }
        }
    }

    /** 核对 **state 校验** ✓（J03/J04/J18 ✓）。 */
    public function testState(): void
    {
        foreach ($this->items('state_cases') as $item) {
            $id = (string) $item['id'];
            $store = new StateStore(600);
            switch ((string) $item['action']) {
                case 'verify_missing':
                    self::assertSame((string) $item['expect_code'], $store->verify('nope'), $id . ' 码');
                    break;
                case 'verify_ok':
                    $store->put('st');
                    self::assertSame((string) $item['expect_code'], $store->verify('st'), $id . ' 码');
                    break;
                case 'verify_twice':
                    $store->put('st');
                    $store->verify('st');
                    self::assertSame((string) $item['expect_code'], $store->verify('st'), $id . ' 码');
                    break;
                case 'verify_expired':
                    $expired = new StateStore(-1);
                    $expired->put('st');
                    self::assertSame((string) $item['expect_code'], $expired->verify('st'), $id . ' 码');
                    break;
                case 'consume_once':
                    $store->put('st');
                    self::assertSame((string) $item['expect_code'], $store->verify('st'), $id . ' 码');
                    self::assertSame((string) $item['expect_second_code'], $store->verify('st'), $id . ' 二次码');
                    break;
            }
        }
    }

    /** 核对 **token 表单 / 解析 / 映射** ✓（J07~J15 ✓）。 */
    public function testToken(): void
    {
        foreach ($this->items('token_cases') as $item) {
            $id = (string) $item['id'];
            $action = (string) ($item['action'] ?? '');
            $config = $this->config($item);
            if ($action === 'parse_token') {
                [$token, $code] = Rules::parseTokenResponse($item['token_json'] ?? []);
                if (isset($item['expect_code'])) {
                    self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                    continue;
                }
                self::assertIsArray($token, $id . ' 令牌');
                self::assertSame((string) $item['expect_access_token'], $token['access_token'], $id . ' access_token');
                self::assertSame((string) $item['expect_token_type'], $token['token_type'], $id . ' token_type');
                self::assertSame((int) $item['expect_expires_in'], $token['expires_in'], $id . ' expires_in');
                self::assertSame((string) $item['expect_refresh_token'], $token['refresh_token'], $id . ' refresh_token');
                continue;
            }
            if ($action === 'map_error') {
                self::assertSame((string) $item['expect_code'], Rules::mapOAuthError((string) $item['error']), $id . ' 码');
                continue;
            }
            if ($action === 'is_expired') {
                self::assertSame(
                    (bool) $item['expect_expired'],
                    Rules::isTokenExpired((int) $item['expires_in'], (int) $item['elapsed']),
                    $id . ' 过期'
                );
                continue;
            }
            if ($action === 'pkce_challenge') {
                [$challenge, $code] = Rules::pkceChallenge((string) $item['code_verifier']);
                self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                if (isset($item['expect_challenge_length'])) {
                    self::assertSame((int) $item['expect_challenge_length'], strlen($challenge), $id . ' challenge 长度');
                }
                continue;
            }
            if (isset($item['refresh_token'])) {
                [$form, $code] = Rules::refreshRequestForm($config, (string) $item['refresh_token']);
                self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                if ($code === Code::OK) {
                    $this->assertForm($id, $form, $item);
                }
                continue;
            }
            if (isset($item['token'])) {
                [$form, $code] = Rules::revokeRequestForm($config, (string) $item['token']);
                self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                if ($code === Code::OK) {
                    $this->assertForm($id, $form, $item);
                }
                continue;
            }
            if (isset($item['code_verifier'])) {
                [, $code] = Rules::pkceChallenge((string) $item['code_verifier']);
                self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                continue;
            }
            if (isset($item['code'])) {
                [$form, $code] = Rules::tokenRequestForm($config, (string) $item['code']);
                self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                if ($code === Code::OK) {
                    $this->assertForm($id, $form, $item);
                }
            }
        }
    }

    /** 核对**表单项** ✓（J07/J11/J12 ✓ —— 顺序固定 ✓）。 */
    private function assertForm(string $id, array $form, array $item): void
    {
        $expected = $item['expect_form'] ?? [];
        if ($expected === []) {
            return;
        }
        self::assertCount(count($expected), $form, $id . ' 表单项数');
        foreach ($expected as $index => $value) {
            self::assertSame((string) $value, $form[$index], $id . ' 第 ' . $index . ' 项');
        }
    }

    /** 核对**用户信息映射与脱敏** ✓（J14~J16 ✓）。 */
    public function testProfile(): void
    {
        foreach ($this->items('profile_cases') as $item) {
            $id = (string) $item['id'];
            if (isset($item['user_json'])) {
                [$profile, $code] = Rules::mapProfile((string) $item['provider'], $item['user_json']);
                if (isset($item['expect_code'])) {
                    self::assertSame((string) $item['expect_code'], $code, $id . ' 码');
                    continue;
                }
                self::assertIsArray($profile, $id . ' 资料');
                self::assertSame((string) $item['expect_provider'], $profile['provider'], $id . ' provider');
                self::assertSame((string) $item['expect_user_id'], $profile['user_id'], $id . ' user_id');
                self::assertSame((string) $item['expect_nickname'], $profile['nickname'], $id . ' nickname');
                self::assertSame((string) $item['expect_email'], $profile['email'], $id . ' email');
                self::assertSame((string) $item['expect_avatar'], $profile['avatar'], $id . ' avatar');
                continue;
            }
            $params = [];
            foreach ($item['params'] ?? [] as $key => $value) {
                $params[(string) $key] = (string) $value;
            }
            self::assertSame((string) $item['expect_render'], Rules::renderParams($params), $id . ' 渲染');
        }
    }

    /** 核对**默认值与常量** ✓（J01/J02/J04/J06/J13/J16/J19 ✓）。 */
    public function testDefaults(): void
    {
        $node = $this->corpus()['defaults_case'];
        self::assertSame((int) $node['state_length'], Constants::STATE_LENGTH, 'state 长度');
        self::assertSame((int) $node['state_ttl_seconds'], Constants::STATE_TTL_SECONDS, 'state TTL');
        self::assertSame((int) $node['pkce_verifier_min_length'], Constants::PKCE_VERIFIER_MIN_LENGTH, 'PKCE 下限');
        self::assertSame((int) $node['pkce_verifier_max_length'], Constants::PKCE_VERIFIER_MAX_LENGTH, 'PKCE 上限');
        foreach ($node['sensitive_keys'] as $key) {
            self::assertTrue(Rules::isSensitiveKey((string) $key), '应判为敏感');
        }
        $codes = [
            Code::OK,
            Code::INVALID_CLIENT_ID,
            Code::INVALID_REDIRECT_URI,
            Code::REDIRECT_URI_NOT_ALLOWED,
            Code::SCOPE_NOT_ALLOWED,
            Code::UNSUPPORTED_RESPONSE_TYPE,
            Code::INVALID_STATE,
            Code::STATE_EXPIRED,
            Code::INVALID_CODE,
            Code::INVALID_TOKEN_RESPONSE,
            Code::INVALID_GRANT,
            Code::INVALID_CLIENT,
            Code::UNAUTHORIZED_CLIENT,
            Code::UNSUPPORTED_GRANT_TYPE,
            Code::OAUTH_ERROR,
            Code::INVALID_CODE_VERIFIER,
            Code::INVALID_USER_RESPONSE,
            Code::INTERNAL,
        ];
        foreach ($node['expect_codes'] as $code) {
            self::assertContains((string) $code, $codes, '缺错误码');
        }
    }
}
