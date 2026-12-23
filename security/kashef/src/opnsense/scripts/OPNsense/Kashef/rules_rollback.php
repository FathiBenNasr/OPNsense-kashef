#!/usr/local/bin/php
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

/*
 * Started by configd (daemon -f) right after a round of rule changes: waits until the deadline, then, unless the
 * administrator confirmed, restores the copy taken before the round and reloads the filter.
 */

require_once('script/load_phalcon.php');
require_once('/usr/local/opnsense/mvc/app/models/OPNsense/Kashef/RuleRollback.php');

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Kashef\RuleRollback;

$token = $argv[1] ?? '';
if (!preg_match('/^[0-9a-f]{32}$/', $token)) {
    exit(1);
}
$p = RuleRollback::pending(RuleRollback::DIR);
if ($p === null || !hash_equals($p['token'], $token)) {
    exit(0);
}
sleep(max(0, min($p['deadline'] - time(), 600)));
$backup = RuleRollback::claim(RuleRollback::DIR, $token);
if ($backup === null) {
    exit(0);                                                        // confirmed in time
}
$cnf = Config::getInstance();
$cnf->lock();
if (!$cnf->restoreBackup($backup)) {
    $cnf->unlock();
    syslog(LOG_ERR, 'kashef: the rule changes could not be rolled back from ' . $backup);
    exit(1);
}
$cnf->save();
(new Backend())->configdRun('filter reload');
@file_put_contents(RuleRollback::DIR . '/rules.rolledback', json_encode(['token' => $token, 'at' => time()]));
syslog(LOG_WARNING, 'kashef: rule changes not confirmed in time, configuration restored from ' . $backup);
