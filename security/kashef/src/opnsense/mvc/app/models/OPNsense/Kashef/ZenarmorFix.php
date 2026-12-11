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
 * Zenarmor settings Kashef recommends, turned on from the plugin's page and undone from it.
 *
 *   cti       Settings > Cloud Threat Intelligence (enrich/cloudWebcatEnrich, and cti/enabled if it was off)    free
 *   quic      App Controls: "Quic UDP Connection" blocked                                                          free
 *   security  Essential Security: malicious categories let through (Malware/Virus, Phishing) blocked             free
 *   doh       Essential Security: "DNS over HTTPS" blocked, so that DNS filtering and DNS logs see every lookup   free
 *   advanced  Advanced Security: malicious categories let through (botnets, outbreaks, spyware...) blocked     licence
 *   stream    Settings > Reporting & Data > Stream Reporting Data to 127.0.0.1:5140 (UDP), relayed by syslog-ng
 *             into the local log and from there to Raqib with the rest                     licence + Raqib client
 *
 * Policy items apply to every enabled local policy; a policy managed from Zenconsole (is_centralized) is left alone:
 * Zenconsole would overwrite it. An item Zenarmor's licence does not allow is shown, never applied: Zenarmor's own
 * check (LicenseUtils::checkLimits) decides, through the engine; without an engine nothing licensed is offered.
 *
 * A fixed list, as in Visibility: the Kashef server can neither choose an item nor start a change. The changes go
 * through Zenarmor's own classes, as its pages do (ZenarmorEngine), never by writing its database.
 *
 *   inspect($cfg, $db, $engine, $raqib)          what is off, and what may be turned on
 *   apply($cfg, $db, $ids, $engine, $raqib)      turns items on -> ['changed', 'undo', 'failed']
 *   undo($cfg, $db, $undo, $engine)              turns off again what apply() turned on, if it is still on
 */
class ZenarmorFix
{
    public const ITEMS = ['cti', 'quic', 'security', 'doh', 'advanced', 'stream'];
    public const PERSONAL = ['stream'];                  // sessions, sites and DNS names of each person
    public const LICENSED = ['advanced', 'stream'];
    public const QUIC = 'Quic UDP Connection';
    public const DB = '/usr/local/zenarmor/userdefined/config/settings.db';
    /** malicious by nature: letting them pass is a gap (Kashef's zenarmor.CRITICAL), split as Zenarmor sells them */
    public const ESSENTIAL = ['Malware/Virus', 'Phishing'];
    public const ADVANCED = ['Botnet C&C', 'Botnet DGA Domains', 'Spyware and Adware', 'Keyloggers and Monitoring',
        'Compromised Website', 'Recent Malware/Phishing/Virus Outbreaks', 'DNS Tunneling', 'Malformed DNS Packet'];
    public const DOH = ['DNS over HTTPS', 'DNS over HTTPSS'];   // 2.7.4 spells it with two S
    public const RELAY_HOST = '127.0.0.1';
    public const RELAY_PORT = 5140;
    public const RELAY_DIR = '/usr/local/etc/syslog-ng.conf.d';
    public const RELAY_FILE = 'kashef-zenarmor.conf';
    public const STREAM_INDEXES = ['conn', 'http', 'dns', 'tls', 'alert'];

    private static function yes($node)
    {
        return $node !== null && in_array(strtolower(trim((string)$node)), ['1', 'true', 'yes'], true);
    }

    private static function zen($cfg)
    {
        $z = $cfg->xpath('OPNsense/Zenarmor') ?: $cfg->xpath('//Zenarmor');
        return $z ? $z[0] : null;
    }

    private static function val($z, $path)
    {
        $n = $z->xpath($path);
        return $n ? trim((string)$n[0]) : null;
    }

    /** ['enrich' => bool, 'cti' => bool] or null when Zenarmor has no settings in config.xml */
    public static function cti($cfg)
    {
        $z = self::zen($cfg);
        if ($z === null) {
            return null;
        }
        $e = self::val($z, 'enrich/cloudWebcatEnrich');
        $c = self::val($z, 'cti/enabled');
        return ['enrich' => $e === null || self::yes($e), 'cti' => $c === null || self::yes($c)];
    }

    /** Stream Reporting Data as configured: ['enabled', 'server', 'port', 'protocol', 'indexes'] or null */
    public static function stream($cfg)
    {
        $z = self::zen($cfg);
        if ($z === null) {
            return null;
        }
        $idx = (string)self::val($z, 'streamReportConfig/indexes');
        return ['enabled' => self::yes(self::val($z, 'streamReportConfig/enabled')),
            'server' => (string)self::val($z, 'streamReportConfig/server'),
            'port' => (int)self::val($z, 'streamReportConfig/port'),
            'protocol' => (string)self::val($z, 'streamReportConfig/protocol'),
            'indexes' => array_values(array_filter(explode(',', $idx), 'strlen'))];
    }

    /** A syslog-ng snippet already listens on the relay port (ours, or one written by hand as at Acoustica) */
    public static function relayPresent($dir = self::RELAY_DIR)
    {
        foreach (glob($dir . '/*.conf') ?: [] as $f) {
            if (preg_match('/port\(\s*"?' . self::RELAY_PORT . '"?\s*\)/', (string)@file_get_contents($f))) {
                return true;
            }
        }
        return false;
    }

    public static function relayText()
    {
        return "# Written by os-kashef: Zenarmor \"Stream Reporting Data\" -> local log as program \"zenarmor\",\n" .
            "# level info.\n" .
            "# Zenarmor sends to " . self::RELAY_HOST . ':' . self::RELAY_PORT . " (UDP, loopback only); the message " .
            "re-enters the local log\n# and leaves with the rest through the TLS log destination to Raqib.\n" .
            "source s_kashef_zenarmor {\n    network(ip(\"" . self::RELAY_HOST . "\") port(" . self::RELAY_PORT .
            ") transport(\"udp\") log-msg-size(65536));\n};\n" .
            "destination d_kashef_zenarmor {\n    unix-dgram(\"/var/run/log\" template(\"<30>1 \${ISODATE} \${HOST} " .
            "zenarmor - - - \${MSG}\\n\"));\n};\n" .
            "log {\n    source(s_kashef_zenarmor);\n    destination(d_kashef_zenarmor);\n};\n";
    }

    private static function streamOn($s)
    {
        return $s !== null && $s['enabled'];
    }

    private static function db($db)
    {
        if (!is_string($db) || !is_file($db) || !class_exists('SQLite3')) {
            return null;
        }
        $c = new \SQLite3($db, SQLITE3_OPEN_READONLY);
        $c->enableExceptions(true);
        $c->busyTimeout(5000);
        return $c;
    }

    /** Enabled, not deleted policies: [id => ['name', 'central']], in Zenarmor's order */
    private static function policies($c)
    {
        $out = [];
        $r = $c->query('SELECT id, name, is_centralized FROM policies WHERE delete_status = 0 AND status = 1 ' .
            'ORDER BY sort_number, id');
        while ($p = $r->fetchArray(SQLITE3_ASSOC)) {
            $out[(string)$p['id']] = ['name' => (string)$p['name'], 'central' => (int)$p['is_centralized'] === 1];
        }
        return $out;
    }

    /**
     * ['app' => id or null, 'open' => [policy id => name] letting QUIC through, 'blocked' => [policy ids] blocking it,
     * 'managed' => count left to Zenconsole]: enabled local policies only. Read only; a database that cannot be read
     * gives app null, so nothing is offered.
     */
    public static function quic($db)
    {
        $out = ['app' => null, 'open' => [], 'blocked' => [], 'managed' => 0];
        try {
            $c = self::db($db);
            if ($c === null) {
                return $out;
            }
            $q = $c->prepare('SELECT id FROM applications WHERE name = :n LIMIT 1');
            $q->bindValue(':n', self::QUIC, SQLITE3_TEXT);
            $row = $q->execute()->fetchArray(SQLITE3_ASSOC);
            if ($row) {
                $out['app'] = (int)$row['id'];
                $q = $c->prepare('SELECT policy_id, action FROM policy_app_categories WHERE application_id = :a');
                $q->bindValue(':a', $out['app'], SQLITE3_INTEGER);
                $r = $q->execute();
                $action = [];
                while ($a = $r->fetchArray(SQLITE3_ASSOC)) {
                    $action[(string)$a['policy_id']] = (string)$a['action'];
                }
                foreach (self::policies($c) as $id => $p) {
                    $reject = ($action[$id] ?? '') === 'reject';
                    if ($p['central']) {
                        $out['managed'] += $reject ? 0 : 1;
                    } elseif ($reject) {
                        $out['blocked'][] = (string)$id;
                    } else {
                        $out['open'][$id] = $p['name'];
                    }
                }
            }
            $c->close();
        } catch (\Exception $e) {
            return ['app' => null, 'open' => [], 'blocked' => [], 'managed' => 0];
        }
        return $out;
    }

    /**
     * Security categories named in $names: ['ids' => [category ids], 'open' => [policy id => [category ids let
     * through]], 'blocked' => [policy id => [category ids blocked]], 'managed' => count]. A category without a row in
     * a policy is not counted: Zenarmor fills it from the profile, Kashef's report does the same.
     */
    public static function categories($db, $names)
    {
        $out = ['ids' => [], 'open' => [], 'blocked' => [], 'managed' => 0];
        try {
            $c = self::db($db);
            if ($c === null) {
                return $out;
            }
            $r = $c->query('SELECT id, name FROM web_categories WHERE is_security_category = 1');
            while ($w = $r->fetchArray(SQLITE3_ASSOC)) {
                if (in_array((string)$w['name'], $names, true)) {
                    $out['ids'][] = (int)$w['id'];
                }
            }
            if ($out['ids']) {
                $rows = [];
                $r = $c->query('SELECT policy_id, web_categories_id, action FROM policy_web_categories ' .
                    'WHERE web_categories_id IN (' . implode(',', $out['ids']) . ')');      // integers read above
                while ($a = $r->fetchArray(SQLITE3_ASSOC)) {
                    $rows[(string)$a['policy_id']][(int)$a['web_categories_id']] = (string)$a['action'];
                }
                foreach (self::policies($c) as $id => $p) {
                    $open = array_keys(array_filter($rows[$id] ?? [], function ($a) {
                        return $a === 'accept';
                    }));
                    $shut = array_keys(array_filter($rows[$id] ?? [], function ($a) {
                        return $a === 'reject';
                    }));
                    if ($p['central']) {
                        $out['managed'] += $open ? 1 : 0;
                        continue;
                    }
                    if ($open) {
                        $out['open'][$id] = $open;
                    }
                    if ($shut) {
                        $out['blocked'][$id] = $shut;
                    }
                }
            }
            $c->close();
        } catch (\Exception $e) {
            return ['ids' => [], 'open' => [], 'blocked' => [], 'managed' => 0];
        }
        return $out;
    }

    private static function names($id)
    {
        return ['security' => self::ESSENTIAL, 'advanced' => self::ADVANCED, 'doh' => self::DOH][$id];
    }

    /** Whether Zenarmor's licence lets $id be turned on; null engine = cannot tell = no (fail closed) */
    private static function licensed($id, $engine, $ids = [])
    {
        if (!in_array($id, self::LICENSED, true)) {
            return true;
        }
        try {
            return $engine !== null && $engine->allowed($id, $ids) === true;
        } catch (\Exception $e) {
            return false;
        }
    }

    /**
     * -> ['zenarmor' => bool, 'items' => [['id', 'state' => on|off, 'count', 'managed', 'personal',
     * 'blocked' => null | 'licence' | 'raqib']]]. A blocked item is shown greyed: it cannot be ticked.
     */
    public static function inspect($cfg, $db, $engine = null, $raqib = false)
    {
        $cti = self::cti($cfg);
        if ($cti === null || !is_file((string)$db)) {
            return ['zenarmor' => false, 'items' => []];
        }
        $items = [];
        $add = function ($id, $on, $count = null, $managed = 0, $blocked = null) use (&$items) {
            $items[] = ['id' => $id, 'state' => $on ? 'on' : 'off', 'count' => $count, 'managed' => $managed,
                'personal' => in_array($id, self::PERSONAL, true), 'blocked' => $on ? null : $blocked];
        };
        $add('cti', $cti['enrich'] && $cti['cti']);
        $q = self::quic($db);
        if ($q['app'] !== null) {
            $add('quic', !$q['open'], count($q['open']), $q['managed']);
        }
        foreach (['security', 'doh', 'advanced'] as $id) {
            $c = self::categories($db, self::names($id));
            if ($c['ids']) {
                $why = self::licensed($id, $engine, $c['ids']) ? null : 'licence';
                $add($id, !$c['open'], count($c['open']), $c['managed'], $why);
            }
        }
        $s = self::stream($cfg);
        $why = !self::licensed('stream', $engine) ? 'licence' : ($raqib ? null : 'raqib');
        $add('stream', self::streamOn($s), null, 0, $why);
        return ['zenarmor' => true, 'items' => $items];
    }

    /**
     * Turns on the items asked for that are off now and not blocked; $engine does the work through Zenarmor
     * (ZenarmorEngine). An unknown id, an item already on or a blocked item changes nothing.
     */
    public static function apply($cfg, $db, $ids, $engine, $raqib = false)
    {
        $off = [];
        foreach (self::inspect($cfg, $db, $engine, $raqib)['items'] as $i) {
            if ($i['state'] === 'off' && $i['blocked'] === null) {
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
                } elseif ($id === 'quic') {
                    $q = self::quic($db);
                    $pids = array_map('strval', array_keys($q['open']));
                    $engine->quic($q['app'], $pids, true);
                    $undo['quic'] = ['app' => $q['app'], 'policies' => $pids];
                } elseif ($id === 'stream') {
                    $was = self::stream($cfg);
                    $wrote = !self::relayPresent();
                    $engine->stream(['enabled' => true, 'server' => self::RELAY_HOST, 'port' => self::RELAY_PORT,
                        'protocol' => 'UDP', 'indexes' => self::STREAM_INDEXES], $wrote ? self::relayText() : null);
                    $undo['stream'] = ['was' => $was, 'relay' => $wrote];
                } else {
                    $c = self::categories($db, self::names($id));
                    $engine->security($c['open'], true);
                    $undo[$id] = array_map(function ($v) {
                        return array_map('intval', $v);
                    }, array_combine(array_map('strval', array_keys($c['open'])), array_values($c['open'])));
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
        $run = function ($id, $fn) use (&$done, &$failed) {
            try {
                $fn();
                $done[] = $id;
            } catch (\Exception $e) {
                $failed[] = $id;
            }
        };
        $cti = self::cti($cfg);
        if (isset($u['cti']) && is_array($u['cti']) && $cti !== null) {
            $enrich = !empty($u['cti']['enrich']) && $cti['enrich'];
            $flag = !empty($u['cti']['cti']) && $cti['cti'];
            if ($enrich || $flag) {
                $run('cti', function () use ($engine, $flag, $enrich) {
                    $engine->cti(false, $flag, !$enrich);
                });
            }
        }
        if (isset($u['quic']['app'], $u['quic']['policies']) && is_array($u['quic']['policies'])) {
            $q = self::quic($db);
            $back = array_values(array_intersect($q['blocked'], array_filter($u['quic']['policies'], 'is_string')));
            if ($back && $q['app'] === (int)$u['quic']['app']) {
                $run('quic', function () use ($engine, $q, $back) {
                    $engine->quic($q['app'], $back, false);
                });
            }
        }
        foreach (['security', 'doh', 'advanced'] as $id) {
            if (!isset($u[$id]) || !is_array($u[$id])) {
                continue;
            }
            $c = self::categories($db, self::names($id));
            $back = [];
            foreach ($u[$id] as $pid => $cats) {             // still a local policy, the category still blocked
                $pid = (string)$pid;
                if (isset($c['blocked'][$pid]) && is_array($cats)) {
                    $cats = array_values(array_intersect($c['blocked'][$pid], array_map('intval', $cats)));
                    if ($cats) {
                        $back[$pid] = $cats;
                    }
                }
            }
            if ($back) {
                $run($id, function () use ($engine, $back) {
                    $engine->security($back, false);
                });
            }
        }
        $s = self::stream($cfg);
        $ours = self::streamOn($s) && $s['server'] === self::RELAY_HOST && $s['port'] === self::RELAY_PORT;
        if (isset($u['stream']) && is_array($u['stream']) && $ours) {
            $was = is_array($u['stream']['was'] ?? null) ? $u['stream']['was'] : [];
            $port = (int)($was['port'] ?? 514);
            $proto = in_array($was['protocol'] ?? '', ['UDP', 'TCP'], true) ? $was['protocol'] : 'UDP';
            $server = (string)($was['server'] ?? '');
            $idx = array_values(array_filter((array)($was['indexes'] ?? []), function ($x) {
                return is_string($x) && preg_match('/^[a-z_]{1,32}$/', $x);
            }));
            $old = ['enabled' => false, 'port' => $port > 0 && $port < 65536 ? $port : 514, 'protocol' => $proto,
                'server' => filter_var($server, FILTER_VALIDATE_IP) || preg_match('/^[A-Za-z0-9.-]{0,253}$/', $server) ?
                    $server : '', 'indexes' => $idx];
            $run('stream', function () use ($engine, $old, $u) {
                $engine->stream($old, null, !empty($u['stream']['relay']));
            });
        }
        return ['changed' => $done, 'failed' => $failed];
    }
}
