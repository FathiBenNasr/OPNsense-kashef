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
 * Rule changes proposed by the Kashef server (change-plan), checked again and applied on this firewall (0.12.0).
 *
 * The server only proposes; nothing here runs without the administrator's choice in the GUI. What the server sends
 * is treated as untrusted: only two operations exist (disable a rule, delete a rule), only on MVC filter rules named
 * by a real UUID, and every change is checked against this configuration first, failing closed:
 *   - the rule must still exist, with the action and interface the server saw;
 *   - an active rule that blocks or rejects is never touched: removing it could open traffic, and only the server's
 *     analysis says it never decides — that proof cannot be redone here, so it is left to a human;
 *   - nor an active rule that routes (gateway, divert-to, reply-to), limits (max-*) or tags: without it, a later rule
 *     could send the same traffic another way (outside a VPN) or without the limit;
 *   - nor any pass rule while another active pass rule on the same interface (or floating, or on every interface)
 *     routes, limits or tags (0.14.0): the traffic the removed rule let through could fall to that rule and leave by
 *     another gateway, outside a VPN. Which traffic overlaps cannot be proven here: fail closed, left to a human.
 *
 *   check($cfg, $items)       each change with its state: ok | done | gone | changed | refused
 *   apply($cfg, $changes)     applies the changes whose state is ok -> ['applied' => [...], 'undo' => [...]]
 *   undo($cfg, $undo)         puts back what apply() changed, if still as apply() left it
 */
class RuleChanges
{
    public const OPS = ['disable', 'delete'];
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
    private const RULES = 'OPNsense/Firewall/Filter/rules';
    private const LEGACY = 'filter/rule';
    /** fields that make a pass rule do more than let traffic through */
    private const SPECIAL = ['gateway', 'divert-to', 'replyto', 'tag', 'max', 'max-src-nodes', 'max-src-states',
        'max-src-conn', 'max-src-conn-rate', 'max-src-conn-rates', 'max-pkt-rate-number', 'overload', 'shaper1',
        'shaper2', 'reply-to'];

    private static function rule($cfg, $uuid)
    {
        foreach ($cfg->xpath(self::RULES . '/rule') ?: [] as $r) {
            if ((string)$r['uuid'] === $uuid) {
                return $r;
            }
        }
        return null;
    }

    private static function enabled($r)
    {
        return (string)$r->enabled !== '0';
    }

    /** One proposed change as sent by the server, kept only if well formed -> array or null */
    public static function clean($c)
    {
        if (!is_array($c)) {
            return null;
        }
        $uuid = strtolower((string)($c['uuid'] ?? ''));
        $op = (string)($c['op'] ?? '');
        if (!preg_match(self::UUID, $uuid) || !in_array($op, self::OPS, true)) {
            return null;
        }
        return ['uuid' => $uuid, 'op' => $op, 'action' => substr((string)($c['action'] ?? ''), 0, 16),
            'interface' => substr((string)($c['interface'] ?? ''), 0, 200),
            'description' => substr((string)($c['description'] ?? ''), 0, 200),
            'why' => substr((string)($c['why'] ?? ''), 0, 16)];
    }

    /** -> the changes of the plan's items, each with 'state' and 'finding', in plan order, each UUID once */
    public static function check($cfg, $items)
    {
        $out = [];
        $seen = [];
        foreach (is_array($items) ? $items : [] as $item) {
            foreach ((array)($item['changes'] ?? []) as $raw) {
                $c = self::clean($raw);
                if ($c === null || isset($seen[$c['uuid']])) {
                    continue;
                }
                $seen[$c['uuid']] = true;
                $c['finding'] = substr((string)($item['finding'] ?? ''), 0, 80);
                $c['state'] = self::state($cfg, $c);
                $out[] = $c;
            }
        }
        return $out;
    }

    /** -> the interfaces of a rule (lowercase); empty = every interface. $floating: a legacy floating rule */
    private static function interfaces($r)
    {
        $list = array_filter(array_map('trim', explode(',', strtolower((string)$r->interface))), 'strlen');
        return [$list, strtolower(trim((string)$r->floating)) === 'yes'];
    }

    private static function special($r)
    {
        foreach (self::SPECIAL as $f) {
            if (trim((string)$r->{$f}) !== '') {
                return true;
            }
        }
        return false;
    }

    /**
     * Another active pass rule that routes, limits or tags and could see the same traffic as $r (shared interface,
     * floating, or on every interface), MVC or legacy -> its description or uuid, or null.
     * Order is not trusted: non-quick rules match last, floating rules first.
     */
    private static function routedElsewhere($cfg, $r)
    {
        [$mine, $myFloat] = self::interfaces($r);
        $others = [];
        foreach ($cfg->xpath(self::RULES . '/rule') ?: [] as $o) {
            if (self::enabled($o) && strtolower((string)$o->action) === 'pass') {
                $others[] = $o;
            }
        }
        foreach ($cfg->xpath(self::LEGACY) ?: [] as $o) {
            $type = strtolower(trim((string)$o->type)) ?: 'pass';
            if (!isset($o->disabled) && $type === 'pass') {
                $others[] = $o;
            }
        }
        foreach ($others as $o) {
            if ((string)$o['uuid'] !== '' && (string)$o['uuid'] === (string)$r['uuid']) {
                continue;
            }
            if (!self::special($o)) {
                continue;
            }
            [$theirs, $float] = self::interfaces($o);
            if ($float || $myFloat || !$theirs || !$mine || array_intersect($mine, $theirs)) {
                $name = (string)$o->description !== '' ? (string)$o->description : (string)$o->descr;
                return substr($name !== '' ? $name : (string)$o['uuid'], 0, 80);
            }
        }
        return null;
    }

    private static function state($cfg, $c)
    {
        $r = self::rule($cfg, $c['uuid']);
        if ($r === null) {
            return $c['op'] === 'delete' ? 'done' : 'gone';
        }
        if (strtolower((string)$r->action) !== strtolower($c['action']) || (string)$r->interface !== $c['interface']) {
            return 'changed';
        }
        if ($c['op'] === 'disable' && !self::enabled($r)) {
            return 'done';
        }
        if (self::enabled($r) && strtolower((string)$r->action) !== 'pass') {
            return 'refused';
        }
        if (self::enabled($r)) {
            if (self::special($r)) {
                return 'special';
            }
            if (self::routedElsewhere($cfg, $r) !== null) {
                return 'behind';
            }
        }
        return 'ok';
    }

    /** Applies the changes chosen (UUIDs) whose state is ok, in this configuration (not saved here) */
    public static function apply($cfg, $items, $chosen)
    {
        $chosen = array_flip(array_map('strtolower', (array)$chosen));
        $applied = [];
        $undo = [];
        foreach (self::check($cfg, $items) as $c) {
            if ($c['state'] !== 'ok' || !isset($chosen[$c['uuid']])) {
                continue;
            }
            $r = self::rule($cfg, $c['uuid']);
            if ($c['op'] === 'disable') {
                $r->enabled = '0';
                $undo[] = ['op' => 'disable', 'uuid' => $c['uuid']];
            } else {
                $undo[] = ['op' => 'delete', 'uuid' => $c['uuid'], 'xml' => $r->asXML()];
                $node = dom_import_simplexml($r);
                $node->parentNode->removeChild($node);
            }
            $applied[] = $c;
        }
        return ['applied' => $applied, 'undo' => $undo];
    }

    /** Puts back what apply() changed: a disabled rule enabled again, a deleted rule added back. -> uuids restored */
    public static function undo($cfg, $undo)
    {
        $done = [];
        foreach (array_reverse(is_array($undo) ? $undo : []) as $u) {
            $uuid = strtolower((string)($u['uuid'] ?? ''));
            if (!preg_match(self::UUID, $uuid)) {
                continue;
            }
            $r = self::rule($cfg, $uuid);
            if (($u['op'] ?? '') === 'disable' && $r !== null && !self::enabled($r)) {
                $r->enabled = '1';
                $done[] = $uuid;
            } elseif (($u['op'] ?? '') === 'delete' && $r === null) {
                $back = @simplexml_load_string((string)($u['xml'] ?? ''));
                $rules = $cfg->xpath(self::RULES);
                if ($back === false || $back->getName() !== 'rule' || (string)$back['uuid'] !== $uuid || !$rules) {
                    continue;
                }
                $dom = dom_import_simplexml($rules[0]);
                $dom->appendChild($dom->ownerDocument->importNode(dom_import_simplexml($back), true));
                $done[] = $uuid;
            }
        }
        return $done;
    }
}
