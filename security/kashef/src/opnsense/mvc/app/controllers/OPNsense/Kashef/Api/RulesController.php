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

namespace OPNsense\Kashef\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Kashef\RuleChanges;
use OPNsense\Kashef\RuleRollback;

/**
 * Rule changes proposed by Kashef (0.12.0), applied only when this firewall's administrator chooses them.
 * Its own privilege ("Firewall: Kashef rule changes"): reading audits or turning on logging does not give it.
 *
 * Each round: rules checked again, copy of the configuration, changes, filter reload, automatic rollback armed.
 * Unless confirmed within RuleRollback::WAIT seconds, the copy comes back by itself. Confirmed changes can still be
 * undone one round after another (the rules put back as they were).
 */
class RulesController extends ApiControllerBase
{
    private const PLAN = '/var/db/kashef/plan.json';
    private const UNDO = RuleRollback::DIR . '/rules.undo.json';
    private const ROLLEDBACK = RuleRollback::DIR . '/rules.rolledback';

    private static function plan()
    {
        $p = json_decode((string)@file_get_contents(self::PLAN), true);
        return is_array($p) ? $p : ['items' => []];
    }

    /** Rounds confirmed, so still to undo: the one the timer rolled back is not */
    private static function undoList()
    {
        $u = json_decode((string)@file_get_contents(self::UNDO), true);
        $rb = self::rolledBack();
        return array_values(array_filter(is_array($u) ? $u : [], function ($r) use ($rb) {
            return is_array($r) && ($r['token'] ?? '') !== ($rb['token'] ?? null);
        }));
    }

    private static function rolledBack()
    {
        $rb = json_decode((string)@file_get_contents(self::ROLLEDBACK), true);
        return is_array($rb) && is_string($rb['token'] ?? null) && is_int($rb['at'] ?? null) ? $rb : null;
    }

    private static function saveUndo($list)
    {
        if (!$list) {
            @unlink(self::UNDO);
            return;
        }
        $old = umask(0077);
        file_put_contents(self::UNDO . '.tmp', json_encode(array_values($list)), LOCK_EX);
        umask($old);
        rename(self::UNDO . '.tmp', self::UNDO);
    }

    private function posted()
    {
        return $this->request->isPost() && $this->request->getPost('confirm') === '1';
    }

    public function getAction()
    {
        $plan = self::plan();
        $titles = [];
        foreach ((array)($plan['items'] ?? []) as $it) {
            $titles[(string)($it['finding'] ?? '')] = (string)($it['title'] ?? '');
        }
        $changes = RuleChanges::check(Config::getInstance()->object(), $plan['items'] ?? []);
        foreach ($changes as &$c) {
            $c['title'] = $titles[$c['finding']] ?? '';
        }
        $p = RuleRollback::pending(RuleRollback::DIR);
        $rb = self::rolledBack();
        return ['fetched' => (int)($plan['fetched'] ?? 0), 'analysed_at' => (string)($plan['analysed_at'] ?? ''),
            'changes' => $changes, 'undo' => count(self::undoList()), 'wait' => RuleRollback::WAIT,
            'pending' => $p ? ['left' => max(0, $p['deadline'] - time())] : null,
            'rolledback' => $rb && $rb['at'] > time() - 3600 ? $rb['at'] : 0];
    }

    public function fetchAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        $data = json_decode(trim((new Backend())->configdRun('kashef plan')), true);
        return is_array($data) ? $data : ['error' => 'no answer from the backend'];
    }

    public function applyAction()
    {
        if (!$this->posted()) {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        $uuids = array_values(array_filter(explode(',', strtolower((string)$this->request->getPost('items')))));
        $bad = preg_grep('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', $uuids, PREG_GREP_INVERT);
        if (!$uuids || count($uuids) > 500 || $bad) {
            return ['error' => 'no valid rule chosen'];
        }
        if (RuleRollback::pending(RuleRollback::DIR) !== null) {
            return ['error' => 'the previous changes are waiting for confirmation'];
        }
        $cnf = Config::getInstance();
        $cnf->lock();                                       // reloads the configuration: checked as it is now
        try {
            $backup = RuleRollback::backup(RuleRollback::DIR);
        } catch (\RuntimeException $e) {
            $cnf->unlock();
            return ['error' => $e->getMessage()];
        }
        $res = RuleChanges::apply($cnf->object(), self::plan()['items'] ?? [], $uuids);
        if (!$res['applied']) {
            $cnf->unlock();
            return ['status' => 'unchanged', 'applied' => []];
        }
        $cnf->save();
        $token = RuleRollback::arm(RuleRollback::DIR, $backup);
        $undo = self::undoList();
        @unlink(self::ROLLEDBACK);
        $undo[] = ['token' => $token, 'at' => time(), 'undo' => $res['undo']];
        self::saveUndo($undo);
        $backend = new Backend();
        $backend->configdRun('filter reload');
        $backend->configdpRun('kashef rulestimer', [$token]);
        return ['status' => 'applied', 'applied' => array_column($res['applied'], 'uuid'),
            'left' => RuleRollback::WAIT];
    }

    public function confirmAction()
    {
        if (!$this->posted()) {
            return ['error' => 'POST and confirmation required'];
        }
        return RuleRollback::confirm(RuleRollback::DIR) ? ['status' => 'confirmed']
            : ['error' => 'too late: the changes were rolled back'];
    }

    public function rollbackAction()
    {
        if (!$this->posted()) {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        $p = RuleRollback::pending(RuleRollback::DIR);
        $backup = $p ? RuleRollback::claim(RuleRollback::DIR, $p['token']) : null;
        if ($backup === null) {
            return ['error' => 'nothing is waiting for confirmation'];
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        if (!$cnf->restoreBackup($backup)) {
            $cnf->unlock();
            return ['error' => 'the copy could not be restored: restore it from System > Configuration > Backups'];
        }
        $cnf->save();
        self::saveUndo(array_filter(self::undoList(), function ($r) use ($p) {
            return ($r['token'] ?? '') !== $p['token'];
        }));
        (new Backend())->configdRun('filter reload');
        return ['status' => 'rolledback'];
    }

    /** Puts back the rules of every confirmed round, the latest first; a copy of the configuration is taken first */
    public function undoAction()
    {
        if (!$this->posted()) {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        if (RuleRollback::pending(RuleRollback::DIR) !== null) {
            return ['error' => 'the last changes are waiting for confirmation: confirm or roll them back first'];
        }
        $rounds = self::undoList();
        if (!$rounds) {
            return ['status' => 'unchanged', 'restored' => []];
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            RuleRollback::backup(RuleRollback::DIR);
        } catch (\RuntimeException $e) {
            $cnf->unlock();
            return ['error' => $e->getMessage()];
        }
        $all = [];
        foreach ($rounds as $r) {
            $all = array_merge($all, (array)($r['undo'] ?? []));
        }
        $done = RuleChanges::undo($cnf->object(), $all);
        if ($done) {
            $cnf->save();
            (new Backend())->configdRun('filter reload');
        } else {
            $cnf->unlock();
        }
        self::saveUndo([]);
        return ['status' => $done ? 'ok' : 'unchanged', 'restored' => $done];
    }
}
