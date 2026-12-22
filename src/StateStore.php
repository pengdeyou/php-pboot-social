<?php

declare(strict_types=1);

namespace PbootSocial;

/**
 * **state 存储** ✓（J03/J04/J18 ✓ —— 一次性 ✓ —— 带过期 ✓）。
 */
final class StateStore
{
    /** @var array<string, int> */
    private array $entries = [];
    /** @var int */
    private int $ttlSeconds;

    /** 造存储 ✓。 */
    public function __construct(int $ttlSeconds = 0)
    {
        $this->ttlSeconds = $ttlSeconds === 0 ? Constants::STATE_TTL_SECONDS : $ttlSeconds;
    }

    /** 写入 **state** ✓。 */
    public function put(string $state): void
    {
        $this->entries[$state] = time() + $this->ttlSeconds;
    }

    /** 校验 **state** ✓（J03/J04/J18 ✓ —— **一次性** ✓）。 */
    public function verify(string $state): string
    {
        if (!isset($this->entries[$state])) {
            return Code::INVALID_STATE;
        }
        $deadline = $this->entries[$state];
        unset($this->entries[$state]);
        if (time() > $deadline) {
            return Code::STATE_EXPIRED;
        }

        return Code::OK;
    }
}
