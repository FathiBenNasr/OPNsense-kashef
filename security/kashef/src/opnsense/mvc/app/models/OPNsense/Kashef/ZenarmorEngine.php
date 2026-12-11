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

use OPNsense\Zenarmor\ConfigModel;
use OPNsense\Zenarmor\PolicyModel;

/**
 * The changes of ZenarmorFix, made the way Zenarmor's own pages make them (Zenarmor 2.7):
 *   Settings > Cloud Threat Intelligence  ConfigurationController::cloudThreadIntelligenceAction
 *   Policies > App Controls               PolicyController::appControlsAction
 * Any failure throws: the controller reports the item as failed, nothing is recorded for undo.
 */
class ZenarmorEngine
{
    public static function available()
    {
        return class_exists(ConfigModel::class) && class_exists(PolicyModel::class) &&
            method_exists(ConfigModel::class, 'saveEnrich') && method_exists(ConfigModel::class, 'saveCTI') &&
            method_exists(PolicyModel::class, 'updatePolicyApps') && method_exists(PolicyModel::class, 'updateCloud');
    }

    /** $on: the switch of the page; $flag: cti/enabled too; $keepEnrich: leave the switch as it is (undo) */
    public function cti($on, $flag, $keepEnrich = false)
    {
        $m = new ConfigModel();
        if (!$keepEnrich && $m->saveEnrich($on, null) === false) {
            throw new \RuntimeException('saveEnrich');
        }
        if ($flag && $m->saveCTI(['enabled' => $on]) === false) {
            throw new \RuntimeException('saveCTI');
        }
        if ($m->apply(ConfigModel::ApplySave) === false) {
            throw new \RuntimeException('apply');
        }
    }

    /** Blocks ($block) or allows again the application $app in the local policies $ids */
    public function quic($app, $ids, $block)
    {
        $m = new PolicyModel();
        foreach ($ids as $id) {
            $m->updatePolicyApps($id, [['id' => (int)$app, 'value' => (bool)$block, 'isCustom' => false]]);
        }
        if ((new ConfigModel())->apply(ConfigModel::ApplyPolicy) === false) {
            throw new \RuntimeException('apply');
        }
        foreach ($ids as $id) {                 // Zenconsole keeps a copy of each policy: same call as the page
            $m->updateCloud($m->getPolicy($id, true, PolicyModel::IncludeAll));
        }
    }
}
