<?php

/*
 * Copyright (C) 2026 Convergent Cloud Computing
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Kashef;

/**
 * The way back of the rule changes (0.12.0): a copy of the configuration taken before each round, and an automatic
 * rollback armed after it. Unless the administrator confirms within WAIT seconds (the page still answers, the traffic
 * still flows), rules_rollback.php restores the copy and reloads the filter — even if the browser lost the firewall.
 *
 * Confirming and rolling back race for one file: confirm() deletes it, claim() renames it; only one of them wins.
 */
class RuleRollback
{
    public const DIR = '/conf/kashef';
    public const WAIT = 120;
    public const KEEP = 10;
    private const PENDING = 'rules.pending';
    private const COPY = '/^avant-[0-9]{10}-[0-9a-f]{8}\.xml$/';

    /** Copy of the configuration before a round -> its path, readable by root only; the oldest copies go */
    public static function backup($dir, $config = '/conf/config.xml', $now = null)
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            throw new \RuntimeException('cannot create ' . $dir);
        }
        $path = $dir . '/avant-' . sprintf('%010d', $now ?? time()) . '-' . bin2hex(random_bytes(4)) . '.xml';
        $data = @file_get_contents($config);
        if ($data === false || $data === '' || @simplexml_load_string($data) === false) {
            throw new \RuntimeException('the configuration could not be read: nothing changed');
        }
        $old = umask(0077);
        $ok = file_put_contents($path, $data, LOCK_EX) === strlen($data);
        umask($old);
        if (!$ok) {
            @unlink($path);
            throw new \RuntimeException('the copy of the configuration could not be written: nothing changed');
        }
        chmod($path, 0600);
        $copies = array_values(array_filter(scandir($dir) ?: [], function ($f) {
            return preg_match(self::COPY, $f);
        }));
        sort($copies);
        foreach (array_slice($copies, 0, max(0, count($copies) - self::KEEP)) as $f) {
            @unlink($dir . '/' . $f);
        }
        return $path;
    }

    /** Arms the rollback of a round -> its token (the timer is started by the caller with this token) */
    public static function arm($dir, $backup, $now = null, $wait = self::WAIT)
    {
        $token = bin2hex(random_bytes(16));
        $data = json_encode(['token' => $token, 'backup' => $backup, 'deadline' => ($now ?? time()) + $wait]);
        $tmp = $dir . '/' . self::PENDING . '.tmp';
        $old = umask(0077);
        file_put_contents($tmp, $data, LOCK_EX);
        umask($old);
        rename($tmp, $dir . '/' . self::PENDING);
        return $token;
    }

    /** The round waiting for confirmation -> ['token', 'backup', 'deadline'] or null */
    public static function pending($dir)
    {
        $p = json_decode((string)@file_get_contents($dir . '/' . self::PENDING), true);
        if (!is_array($p) || !preg_match('/^[0-9a-f]{32}$/', (string)($p['token'] ?? '')) || !self::valid($dir, $p)) {
            return null;
        }
        return $p;
    }

    private static function valid($dir, $p)
    {
        $b = (string)($p['backup'] ?? '');
        return dirname($b) === $dir && preg_match(self::COPY, basename($b)) && is_int($p['deadline'] ?? null);
    }

    /** The administrator keeps the changes -> false when too late (rolled back already) */
    public static function confirm($dir)
    {
        return @unlink($dir . '/' . self::PENDING);
    }

    /** Takes the rollback of round $token for oneself -> the copy to restore, or null (confirmed, or another round) */
    public static function claim($dir, $token)
    {
        $p = self::pending($dir);
        if ($p === null || !hash_equals($p['token'], (string)$token)) {
            return null;
        }
        $mine = $dir . '/' . self::PENDING . '.' . $p['token'];
        if (!@rename($dir . '/' . self::PENDING, $mine)) {
            return null;                                            // confirmed meanwhile
        }
        $got = json_decode((string)@file_get_contents($mine), true);
        @unlink($mine);
        if (!is_array($got) || ($got['token'] ?? '') !== $p['token'] || !self::valid($dir, $got)) {
            return null;
        }
        return is_file($got['backup']) ? $got['backup'] : null;
    }
}
