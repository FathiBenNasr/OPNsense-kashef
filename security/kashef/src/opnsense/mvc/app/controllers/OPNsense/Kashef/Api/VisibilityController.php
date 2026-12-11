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
use OPNsense\Kashef\Kashef;
use OPNsense\Kashef\Visibility;

/**
 * Logging for Raqib: shows what this firewall does not log, turns on what the administrator ticked, undoes it.
 * Its own privilege ("Reporting: Kashef recommended settings", shared with ZenarmorController): reading audits does
 * not give the right to change settings.
 */
class VisibilityController extends ApiControllerBase
{
    public function getAction()
    {
        $out = Visibility::inspect(Config::getInstance()->object());
        $dir = '/usr/local/etc/suricata/rules';
        if (is_readable($dir)) {                         // a ruleset can be ticked and never downloaded
            $out['norules'] = !array_diff(array_map('basename', glob($dir . '/*.rules') ?: []), ['OPNsense.rules']);
        }
        $out['undo'] = array_keys($this->saved(new Kashef()));
        return $out;
    }

    public function applyAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        $ids = array_filter(explode(',', (string)$this->request->getPost('items')));
        foreach ($ids as $id) {
            if (!isset(Visibility::ITEMS[$id])) {
                return ['error' => 'unknown item'];
            }
            if (Visibility::ITEMS[$id][0] && $this->request->getPost('personal') !== '1') {
                return ['error' => 'DNS queries are personal data: a separate confirmation is required'];
            }
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        $res = Visibility::apply($cnf->object(), $ids);
        if (!$res['changed']) {
            $cnf->unlock();
            return ['status' => 'unchanged', 'changed' => []];
        }
        $mdl = new Kashef();
        $old = $this->saved($mdl);
        foreach ($res['undo'] as $id => $u) {            // rules turned on in several rounds are undone together
            $old[$id] = $id === 'rules' ? array_values(array_unique(array_merge($old[$id] ?? [], $u))) : $u;
        }
        return $this->commit($cnf, $mdl, $old, $res);
    }

    public function undoAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        $this->throwReadOnly();
        $cnf = Config::getInstance();
        $cnf->lock();
        $mdl = new Kashef();
        $saved = $this->saved($mdl);
        if (!$saved) {
            $cnf->unlock();
            return ['status' => 'unchanged', 'changed' => []];
        }
        return $this->commit($cnf, $mdl, [], Visibility::undo($cnf->object(), $saved));
    }

    private function saved($mdl)
    {
        $u = json_decode((string)base64_decode((string)$mdl->visibility_undo), true);
        return is_array($u) ? array_intersect_key($u, Visibility::ITEMS) : [];
    }

    private function commit($cnf, $mdl, $undo, $res)
    {
        $mdl->visibility_undo = $undo ? base64_encode(json_encode($undo)) : '';
        $mdl->serializeToConfig();
        $cnf->save();                                    // a new revision: System > Configuration > History
        $failed = [];
        foreach ($res['run'] as $cmd) {
            $out = trim((string)(new Backend())->configdRun($cmd));
            if (stripos($out, 'error') !== false) {
                $failed[] = $cmd;
            }
        }
        return ['status' => $failed ? 'partial' : 'ok', 'changed' => $res['changed'], 'failed' => $failed];
    }
}
