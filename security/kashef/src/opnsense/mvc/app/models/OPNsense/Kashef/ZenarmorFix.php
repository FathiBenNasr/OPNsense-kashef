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
 * Two Zenarmor settings Kashef recommends, turned on from the plugin's page and undone from it.
 *
 *   cti   Settings > Cloud Threat Intelligence (enrich/cloudWebcatEnrich, and cti/enabled if it was off)
 *   quic  Policies > (policy) > App Controls: "Quic UDP Connection" blocked in every enabled local policy
 *
 * A fixed list, as in Visibility: the Kashef server can neither choose an item nor start a change. The changes go
 * through Zenarmor's own classes, as its pages do (ConfigModel::saveEnrich / saveCTI / apply, PolicyModel::
 * updatePolicyApps / updateCloud), never by writing its database: Zenarmor keeps its engine, its rule files and
 * Zenconsole in step. A policy managed from Zenconsole (is_centralized) is left alone: Zenconsole would overwrite it.
 *
 *   inspect($cfg, $db)         what is off
 *   apply($cfg, $db, $ids, $e) turns items on -> ['changed', 'undo', 'failed']
 *   undo($cfg, $db, $undo, $e) turns off again what apply() turned on, if it is still on
 */
class ZenarmorFix
{
    public const ITEMS = ['cti', 'quic'];
    public const QUIC = 'Quic UDP Connection';
    public const DB = '/usr/local/zenarmor/userdefined/config/settings.db';

    private static function yes($node)
    {
        return $node !== null && in_array(strtolower(trim((string)$node)), ['1', 'true', 'yes'], true);
    }

    private static function zen($cfg)
    {
        $z = $cfg->xpath('OPNsense/Zenarmor') ?: $cfg->xpath('//Zenarmor');
        return $z ? $z[0] : null;
    }

    /** ['enrich' => bool, 'cti' => bool] or null when Zenarmor has no settings in config.xml */
    public static function cti($cfg)
    {
        $z = self::zen($cfg);
        if ($z === null) {
            return null;
        }
        $enrich = $z->xpath('enrich/cloudWebcatEnrich');
        $cti = $z->xpath('cti/enabled');
        return ['enrich' => $enrich ? self::yes($enrich[0]) : true, 'cti' => $cti ? self::yes($cti[0]) : true];
    }

    /**
     * ['app' => id or null, 'open' => [policy id => name] letting QUIC through, 'blocked' => [policy ids] blocking it,
     * 'managed' => count left to Zenconsole]: enabled local policies only. Read only; a database that cannot be read
     * gives app null, so nothing is offered.
     */
    public static function quic($db)
    {
        $out = ['app' => null, 'open' => [], 'blocked' => [], 'managed' => 0];
        if (!is_string($db) || !is_file($db) || !class_exists('SQLite3')) {
            return $out;
        }
        try {
            $c = new \SQLite3($db, SQLITE3_OPEN_READONLY);
            $c->enableExceptions(true);
            $c->busyTimeout(5000);
            $q = $c->prepare('SELECT id FROM applications WHERE name = :n LIMIT 1');
            $q->bindValue(':n', self::QUIC, SQLITE3_TEXT);
            $row = $q->execute()->fetchArray(SQLITE3_ASSOC);
            if (!$row) {
                $c->close();
                return $out;
            }
            $out['app'] = (int)$row['id'];
            $q = $c->prepare('SELECT p.id, p.name, p.is_centralized, (SELECT a.action FROM policy_app_categories a ' .
                'WHERE a.policy_id = p.id AND a.application_id = :a LIMIT 1) AS action FROM policies p ' .
                'WHERE p.delete_status = 0 AND p.status = 1 ORDER BY p.sort_number, p.id');
            $q->bindValue(':a', $out['app'], SQLITE3_INTEGER);
            $r = $q->execute();
            while ($p = $r->fetchArray(SQLITE3_ASSOC)) {
                if ((int)$p['is_centralized']) {
                    $out['managed'] += $p['action'] === 'reject' ? 0 : 1;
                } elseif ($p['action'] === 'reject') {
                    $out['blocked'][] = (string)$p['id'];
                } else {
                    $out['open'][(string)$p['id']] = (string)$p['name'];
                }
            }
            $c->close();
        } catch (\Exception $e) {
            return ['app' => null, 'open' => [], 'blocked' => [], 'managed' => 0];
        }
        return $out;
    }

    /** -> ['zenarmor' => bool, 'items' => [['id', 'state' => on|off, 'count', 'managed']]] */
    public static function inspect($cfg, $db)
    {
        $cti = self::cti($cfg);
        if ($cti === null || !is_file((string)$db)) {
            return ['zenarmor' => false, 'items' => []];
        }
        $items = [['id' => 'cti', 'state' => $cti['enrich'] && $cti['cti'] ? 'on' : 'off', 'count' => null,
            'managed' => 0]];
        $q = self::quic($db);
        if ($q['app'] !== null) {
            $items[] = ['id' => 'quic', 'state' => $q['open'] ? 'off' : 'on', 'count' => count($q['open']),
                'managed' => $q['managed']];
        }
        return ['zenarmor' => true, 'items' => $items];
    }

    /**
     * Turns on the items asked for that are off now; $engine does the work through Zenarmor (ZenarmorEngine).
     * An unknown id or an item already on changes nothing.
     */
    public static function apply($cfg, $db, $ids, $engine)
    {
        $off = [];
        foreach (self::inspect($cfg, $db)['items'] as $i) {
            if ($i['state'] === 'off') {
                $off[] = $i['id'];
            }
        }
        $todo = array_values(array_intersect(self::ITEMS, is_array($ids) ? $ids : [], $off));
        $undo = [];
        $failed = [];
        foreach ($todo as $id) {
            try {
                if ($id === 'cti') {
                    $was = self::cti($cfg);
                    $engine->cti(true, !$was['cti']);
                    $undo['cti'] = ['enrich' => !$was['enrich'], 'cti' => !$was['cti']];
                } else {
                    $q = self::quic($db);
                    $ids = array_map('strval', array_keys($q['open']));
                    $engine->quic($q['app'], $ids, true);
                    $undo['quic'] = ['app' => $q['app'], 'policies' => $ids];
                }
            } catch (\Exception $e) {
                $failed[] = $id;
            }
        }
        return ['changed' => array_values(array_diff($todo, $failed)), 'undo' => $undo, 'failed' => $failed];
    }

    /** Only what apply() can have written, and only while it is still in place: the saved list is data, not orders. */
    public static function undo($cfg, $db, $undo, $engine)
    {
        $done = [];
        $failed = [];
        $u = is_array($undo) ? $undo : [];
        $cti = self::cti($cfg);
        if (isset($u['cti']) && is_array($u['cti']) && $cti !== null) {
            $enrich = !empty($u['cti']['enrich']) && $cti['enrich'];
            $flag = !empty($u['cti']['cti']) && $cti['cti'];
            if ($enrich || $flag) {
                try {
                    $engine->cti(false, $flag, !$enrich);
                    $done[] = 'cti';
                } catch (\Exception $e) {
                    $failed[] = 'cti';
                }
            }
        }
        if (isset($u['quic']['app'], $u['quic']['policies']) && is_array($u['quic']['policies'])) {
            $q = self::quic($db);
            $saved = array_filter($u['quic']['policies'], 'is_string');
            $back = array_values(array_intersect($q['blocked'], $saved));     // still there, local, still blocking
            if ($back && $q['app'] === (int)$u['quic']['app']) {
                try {
                    $engine->quic($q['app'], $back, false);
                    $done[] = 'quic';
                } catch (\Exception $e) {
                    $failed[] = 'quic';
                }
            }
        }
        return ['changed' => $done, 'failed' => $failed];
    }
}
