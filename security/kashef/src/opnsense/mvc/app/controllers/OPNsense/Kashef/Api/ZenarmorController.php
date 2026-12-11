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
use OPNsense\Core\Config;
use OPNsense\Kashef\Kashef;
use OPNsense\Kashef\Visibility;
use OPNsense\Kashef\ZenarmorEngine;
use OPNsense\Kashef\ZenarmorFix;

/**
 * Zenarmor settings Kashef recommends: shows which are off, turns on what the administrator ticked, undoes it.
 * Same privilege as the logging for Raqib, shown with it in one section ("Reporting: Kashef recommended settings"):
 * reading audits does not give the right to change settings.
 */
class ZenarmorController extends ApiControllerBase
{
    public function getAction()
    {
        if (!ZenarmorEngine::available()) {
            return ['zenarmor' => false, 'items' => [], 'undo' => []];
        }
        $cfg = Config::getInstance()->object();
        $out = ZenarmorFix::inspect($cfg, ZenarmorFix::DB, new ZenarmorEngine(), $this->raqib($cfg));
        $out['undo'] = array_keys($this->saved(new Kashef()));
        return $out;
    }

    public function applyAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        if (!ZenarmorEngine::available()) {
            return ['error' => 'Zenarmor is not installed, or its version is not supported'];
        }
        $ids = array_filter(explode(',', (string)$this->request->getPost('items')));
        if (array_diff($ids, ZenarmorFix::ITEMS)) {
            return ['error' => 'unknown item'];
        }
        if (array_intersect($ids, ZenarmorFix::PERSONAL) && $this->request->getPost('personal') !== '1') {
            return ['error' => 'Zenarmor sessions are personal data: a separate confirmation is required'];
        }
        $cfg = Config::getInstance()->object();
        $res = ZenarmorFix::apply($cfg, ZenarmorFix::DB, $ids, new ZenarmorEngine(), $this->raqib($cfg));
        $this->store(function ($old) use ($res) {
            return self::merge($old, $res['undo']);
        });
        return ['status' => $res['failed'] ? 'partial' : ($res['changed'] ? 'ok' : 'unchanged'),
            'changed' => $res['changed'], 'failed' => $res['failed']];
    }

    /** Undo data of a new round added to what earlier rounds recorded (turned on in several rounds: keep both) */
    private static function merge($old, $undo)
    {
        foreach ($undo as $id => $u) {
            if ($id === 'quic' && isset($old['quic']['policies'])) {
                $u['policies'] = array_values(array_unique(array_merge($old['quic']['policies'], $u['policies'])));
            } elseif (in_array($id, ['security', 'doh', 'advanced'], true) && is_array($old[$id] ?? null)) {
                foreach ($old[$id] as $pid => $cats) {
                    $u[$pid] = array_values(array_unique(array_merge((array)$cats, $u[$pid] ?? [])));
                }
            } elseif ($id === 'stream' && isset($old['stream'])) {
                $u = $old['stream'];                                 // the state before the first round
            }
            $old[$id] = $u;
        }
        return $old;
    }

    public function undoAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        $mdl = new Kashef();
        $saved = $this->saved($mdl);
        if (!$saved || !ZenarmorEngine::available()) {
            return ['status' => 'unchanged', 'changed' => [], 'failed' => []];
        }
        $res = ZenarmorFix::undo(Config::getInstance()->object(), ZenarmorFix::DB, $saved, new ZenarmorEngine());
        // what failed stays recorded, and so does what was recorded since
        $this->store(function ($now) use ($saved, $res) {
            return array_merge(array_diff_key($now, $saved), array_intersect_key($saved, array_flip($res['failed'])));
        });
        return ['status' => $res['failed'] ? 'partial' : 'ok', 'changed' => $res['changed'],
            'failed' => $res['failed']];
    }

    /** The firewall sends its logs to Raqib: the relayed Zenarmor sessions would reach it */
    private function raqib($cfg)
    {
        return Visibility::inspect($cfg)['raqib'] === true;
    }

    private function saved($mdl)
    {
        $u = json_decode((string)base64_decode((string)$mdl->zenarmor_undo), true);
        return is_array($u) ? array_intersect_key($u, array_flip(ZenarmorFix::ITEMS)) : [];
    }

    /**
     * Zenarmor saved its own changes already; this records what to undo (a revision of its own). Read, changed and
     * written under the configuration lock (lock() reloads it): two administrators applying at the same time do not
     * lose each other's undo data.
     */
    private function store($change)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        $mdl = new Kashef();
        $before = $this->saved($mdl);
        $undo = $change($before);
        if ($undo === $before) {                                    // nothing to record: no new revision
            $cnf->unlock();
            return;
        }
        $mdl->zenarmor_undo = $undo ? base64_encode(json_encode($undo)) : '';
        $mdl->serializeToConfig();
        $cnf->save();
    }
}
