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
 * What this firewall does not log yet, for an administrator who sends the logs to Raqib.
 *
 * A fixed list of OPNsense's own logging switches, read from and written to the configuration given. Nothing here comes
 * from a server: the Kashef server and Raqib can neither choose an item nor start a change. What was changed is
 * remembered, so that it can be undone item by item value, without touching what the administrator changed since.
 *
 *   inspect($cfg)        what is off, what each item costs
 *   apply($cfg, $ids)    turns items on -> ['changed' => [...], 'undo' => [...], 'run' => configd commands]
 *   undo($cfg, $undo)    turns off again what apply() turned on, if it is still on
 */
class Visibility
{
    /** id => [personal data, configd commands that make the change effective] */
    public const ITEMS = [
        'target' => [false, ['template reload OPNsense/Syslog', 'syslog restart']],
        'ids' => [false, ['template reload OPNsense/IDS', 'ids restart']],
        'crowdsec' => [false, ['filter reload']],
        'defaultblock' => [false, ['filter reload']],
        'rules' => [false, ['filter reload']],
        'unbound' => [true, ['unbound restart']],
        'dnsmasq' => [true, ['dnsmasq restart']],
    ];
    private const LEVELS = ['info', 'notice', 'warn', 'err', 'crit', 'alert', 'emerg'];
    private const UUID = '/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/';

    private static function on($node)
    {
        return $node !== null && (string)$node === '1';
    }

    /** First element of a path below the root, or null: never creates an element, unlike $cfg->a->b */
    private static function at($cfg, $path)
    {
        $found = $cfg->xpath($path);
        return $found ? $found[0] : null;
    }

    /**
     * The enabled TLS destination whose client certificate Raqib issued: this firewall is a client of Raqib.
     */
    private static function target($cfg)
    {
        foreach ($cfg->xpath('OPNsense/Syslog/destinations/destination') ?: [] as $d) {
            if (!self::on($d->enabled) || !in_array((string)$d->transport, ['tls4', 'tls6'], true)) {
                continue;
            }
            $ref = (string)$d->certificate;
            foreach ($ref === '' ? [] : $cfg->xpath('cert') as $c) {
                if ((string)$c->refid !== $ref) {
                    continue;
                }
                $x = @openssl_x509_parse((string)base64_decode((string)$c->crt));
                $cn = is_array($x) ? ($x['subject']['CN'] ?? '') : '';
                if (
                    is_array($x) && ($x['subject']['O'] ?? '') === 'Raqib' && is_string($cn) &&
                    preg_match('/^[^@\s]+@[^@\s]+$/', $cn)
                ) {
                    return $d;
                }
            }
        }
        return null;
    }

    private static function narrow($d)
    {
        $levels = array_filter(explode(',', (string)$d->level));
        return (string)$d->program !== '' || (string)$d->facility !== '' ||
            ($levels && array_diff(self::LEVELS, $levels));
    }

    /** Enabled filter rules that write no log line, and that can be named again later (uuid) */
    private static function silent($cfg)
    {
        $out = [];
        foreach ($cfg->xpath('OPNsense/Firewall/Filter/rules/rule') ?: [] as $r) {
            if (self::on($r->enabled) && !self::on($r->log) && preg_match(self::UUID, (string)$r['uuid'])) {
                $out[(string)$r['uuid']] = $r;
            }
        }
        foreach ($cfg->xpath('filter/rule') ?: [] as $r) {
            if (!isset($r->disabled) && !isset($r->log) && preg_match(self::UUID, (string)$r['uuid'])) {
                $out[(string)$r['uuid']] = $r;
            }
        }
        return $out;
    }

    /**
     * -> ['raqib' => bool, 'items' => [['id', 'state' => on|off, 'personal', 'count']]]; a service that is not
     * installed or not enabled is not listed: there is nothing to log.
     */
    public static function inspect($cfg)
    {
        $items = [];
        $add = function ($id, $on, $count = null) use (&$items) {
            $items[] = ['id' => $id, 'state' => $on ? 'on' : 'off', 'personal' => self::ITEMS[$id][0],
                'count' => $count];
        };
        $d = self::target($cfg);
        if ($d === null) {
            return ['raqib' => false, 'items' => []];
        }
        $add('target', !self::narrow($d));
        if (self::on(self::at($cfg, 'OPNsense/IDS/general/enabled'))) {
            $files = 0;
            foreach ($cfg->xpath('OPNsense/IDS/files/file') ?: [] as $f) {
                $files += self::on($f->enabled) ? 1 : 0;
            }
            $add('ids', self::on(self::at($cfg, 'OPNsense/IDS/general/syslog_eve')), $files);
        }
        $cs = self::at($cfg, 'OPNsense/crowdsec/general');
        if ($cs !== null && self::on($cs->firewall_bouncer_enabled) && (string)$cs->rules_enabled !== '0') {
            $add('crowdsec', self::on($cs->rules_log));
        }
        $add('defaultblock', self::at($cfg, 'syslog/nologdefaultblock') === null);
        $n = count(self::silent($cfg));
        $add('rules', $n === 0, $n);
        $u = self::at($cfg, 'OPNsense/unboundplus/general/enabled');
        if (self::on($u)) {
            $add('unbound', self::on(self::at($cfg, 'OPNsense/unboundplus/advanced/logqueries')) &&
                self::on(self::at($cfg, 'OPNsense/unboundplus/advanced/logreplies')));
        }
        if (self::on(self::at($cfg, 'dnsmasq/enable'))) {
            $add('dnsmasq', self::on(self::at($cfg, 'dnsmasq/log_queries')));
        }
        return ['raqib' => true, 'items' => $items];
    }

    /**
     * Turns on the items asked for that are off now. An unknown id, an item already on or a firewall that does not
     * send its logs to Raqib changes nothing.
     */
    public static function apply($cfg, $ids)
    {
        $off = [];
        foreach (self::inspect($cfg)['items'] as $i) {
            if ($i['state'] === 'off') {
                $off[] = $i['id'];
            }
        }
        $todo = array_values(array_intersect(array_keys(self::ITEMS), $ids, $off));
        $undo = [];
        foreach ($todo as $id) {
            switch ($id) {
                case 'target':
                    $d = self::target($cfg);
                    $undo[$id] = ['uuid' => (string)$d['uuid'], 'program' => (string)$d->program,
                        'level' => (string)$d->level, 'facility' => (string)$d->facility];
                    $d->program = '';
                    $d->facility = '';
                    $d->level = implode(',', self::LEVELS);
                    break;
                case 'ids':
                    self::at($cfg, 'OPNsense/IDS/general')->syslog_eve = '1';
                    $undo[$id] = true;
                    break;
                case 'crowdsec':
                    self::at($cfg, 'OPNsense/crowdsec/general')->rules_log = '1';
                    $undo[$id] = true;
                    break;
                case 'defaultblock':
                    unset(self::at($cfg, 'syslog')->nologdefaultblock);
                    $undo[$id] = true;
                    break;
                case 'rules':
                    $undo[$id] = [];
                    foreach (self::silent($cfg) as $uuid => $r) {
                        $r->log = '1';
                        $undo[$id][] = $uuid;
                    }
                    break;
                case 'unbound':
                    $undo[$id] = [];
                    $up = self::at($cfg, 'OPNsense/unboundplus');
                    foreach (['logqueries', 'logreplies'] as $k) {
                        if (!self::on(self::at($cfg, 'OPNsense/unboundplus/advanced/' . $k))) {
                            $up->advanced->$k = '1';
                            $undo[$id][] = $k;
                        }
                    }
                    break;
                case 'dnsmasq':
                    self::at($cfg, 'dnsmasq')->log_queries = '1';
                    $undo[$id] = true;
                    break;
            }
        }
        return ['changed' => $todo, 'undo' => $undo, 'run' => self::commands($todo)];
    }

    /**
     * Only known items, and only values apply() can have written: the saved list is data, not orders.
     */
    public static function undo($cfg, $undo)
    {
        $done = [];
        foreach (array_keys(self::ITEMS) as $id) {
            $u = is_array($undo) ? ($undo[$id] ?? null) : null;
            if (!$u) {
                continue;
            }
            $hit = false;
            if ($id === 'target' && is_array($u)) {
                foreach ($cfg->xpath('OPNsense/Syslog/destinations/destination') ?: [] as $d) {
                    if ((string)$d['uuid'] === ($u['uuid'] ?? '') && !self::narrow($d)) {
                        foreach (['program', 'level', 'facility'] as $k) {
                            $v = is_string($u[$k] ?? null) ? $u[$k] : '';
                            $d->$k = preg_match('/^[A-Za-z0-9_.,-]*$/', $v) ? $v : '';
                        }
                        $hit = true;
                    }
                }
            } elseif ($id === 'rules' && is_array($u)) {
                foreach (['OPNsense/Firewall/Filter/rules/rule', 'filter/rule'] as $path) {
                    foreach ($cfg->xpath($path) ?: [] as $r) {
                        if (in_array((string)$r['uuid'], $u, true) && self::on($r->log)) {
                            if ($path === 'filter/rule') {
                                unset($r->log);                  // a presence flag in the older rules
                            } else {
                                $r->log = '0';
                            }
                            $hit = true;
                        }
                    }
                }
            } elseif ($id === 'unbound' && is_array($u)) {
                foreach (array_intersect(['logqueries', 'logreplies'], $u) as $k) {
                    $adv = self::at($cfg, 'OPNsense/unboundplus/advanced');
                    if ($adv !== null && self::on($adv->$k)) {
                        $adv->$k = '0';
                        $hit = true;
                    }
                }
            } elseif ($id === 'defaultblock') {
                if (self::at($cfg, 'syslog/nologdefaultblock') === null) {
                    $s = self::at($cfg, 'syslog') ?? $cfg->addChild('syslog');
                    $s->nologdefaultblock = '1';
                    $hit = true;
                }
            } else {
                $where = ['ids' => ['OPNsense/IDS/general', 'syslog_eve'], 'dnsmasq' => ['dnsmasq', 'log_queries'],
                    'crowdsec' => ['OPNsense/crowdsec/general', 'rules_log']][$id] ?? null;
                $node = $where ? self::at($cfg, $where[0]) : null;
                if ($node !== null && self::on($node->{$where[1]})) {
                    $node->{$where[1]} = '0';
                    $hit = true;
                }
            }
            if ($hit) {
                $done[] = $id;
            }
        }
        return ['changed' => $done, 'run' => self::commands($done)];
    }

    private static function commands($ids)
    {
        $out = [];
        foreach ($ids as $id) {
            $out = array_merge($out, self::ITEMS[$id][1]);
        }
        return array_values(array_unique($out));
    }
}
