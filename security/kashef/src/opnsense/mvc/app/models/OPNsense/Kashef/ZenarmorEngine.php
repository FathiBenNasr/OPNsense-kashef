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

use OPNsense\Core\Backend;
use OPNsense\Zenarmor\CLI\Configuration;
use OPNsense\Zenarmor\ConfigModel;
use OPNsense\Zenarmor\LicenseUtils;
use OPNsense\Zenarmor\PolicyModel;

/**
 * The changes of ZenarmorFix, made the way Zenarmor's own pages make them (Zenarmor 2.7):
 *   Settings > Cloud Threat Intelligence   ConfigurationController::cloudThreadIntelligenceAction
 *   Policies > App Controls                PolicyController::appControlsAction
 *   Policies > Essential/Advanced Security PolicyController::essentialSecurityAction
 *   Settings > Reporting & Data (syslog)   ConfigurationController::streamReportingAction, after its licence check
 * Any failure throws: the controller reports the item as failed, nothing is recorded for undo.
 */
class ZenarmorEngine
{
    public static function available()
    {
        return class_exists(ConfigModel::class) && class_exists(PolicyModel::class) &&
            class_exists(LicenseUtils::class) && class_exists(Configuration::class) &&
            method_exists(ConfigModel::class, 'saveEnrich') && method_exists(ConfigModel::class, 'saveCTI') &&
            method_exists(PolicyModel::class, 'updatePolicyApps') && method_exists(PolicyModel::class, 'updateCloud') &&
            method_exists(PolicyModel::class, 'updatePolicySecurity') &&
            method_exists(Configuration::class, 'streamReporting') && method_exists(LicenseUtils::class, 'checkLimits');
    }

    /** Zenarmor's own licence check: an empty answer means allowed */
    public function allowed($id, $ids = [])
    {
        $l = LicenseUtils::instance();
        if ($id === 'advanced') {
            $args = ['advancedSecurity' => array_map('intval', $ids)];
            return $l->checkLimits(LicenseUtils::CheckPolicyAdvancedSecurity, $args) === '';
        }
        if ($id === 'stream') {
            $args = ['streamReporting' => ['streamReporting' => ['enabled' => true]]];
            return $l->checkLimits(LicenseUtils::CheckStreamReporting, $args) === '';
        }
        return false;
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
            $m->updatePolicyApps((string)$id, [['id' => (int)$app, 'value' => (bool)$block, 'isCustom' => false]]);
        }
        $this->policies($m, $ids);
    }

    /** [policy id => [security category ids]] blocked ($block) or allowed again */
    public function security($map, $block)
    {
        $m = new PolicyModel();
        foreach ($map as $id => $cats) {
            $data = array_map(function ($c) use ($block) {
                return ['id' => (int)$c, 'value' => (bool)$block];     // Zenarmor puts these ids into its SQL
            }, $cats);
            if ($data && $m->updatePolicySecurity((string)$id, $data) === false) {
                throw new \RuntimeException('updatePolicySecurity');
            }
        }
        $this->policies($m, array_keys($map));
    }

    private function policies($m, $ids)
    {
        if ((new ConfigModel())->apply(ConfigModel::ApplyPolicy) === false) {
            throw new \RuntimeException('apply');
        }
        foreach ($ids as $id) {                 // Zenconsole keeps a copy of each policy: same call as the page
            $m->updateCloud($m->getPolicy((string)$id, true, PolicyModel::IncludeAll));
        }
    }

    /**
     * Stream Reporting Data set to $s; $relay: the syslog-ng snippet to write first (null: one is there already);
     * $removeRelay: delete ours afterwards (undo). syslog-ng is restarted when its snippets change.
     */
    public function stream($s, $relay = null, $removeRelay = false)
    {
        if ($s['enabled'] && !$this->allowed('stream')) {
            throw new \RuntimeException('licence');
        }
        $file = ZenarmorFix::RELAY_DIR . '/' . ZenarmorFix::RELAY_FILE;
        if ($relay !== null) {
            $ok = file_put_contents($file . '.new', $relay) !== false && chmod($file . '.new', 0644);
            if (!$ok || !rename($file . '.new', $file)) {
                throw new \RuntimeException('relay');
            }
            (new Backend())->configdRun('syslog restart');
        }
        $r = Configuration::streamReporting(['streamReporting' => ['enabled' => (bool)$s['enabled'],
            'syslogServerIpAddress' => (string)$s['server'], 'syslogServerPort' => (int)$s['port'],
            'syslogServerProtocol' => (string)$s['protocol'], 'indexes' => array_values($s['indexes'])]]);
        if (!is_array($r) || !empty($r['error'])) {
            throw new \RuntimeException('streamReporting');
        }
        if ($removeRelay && is_file($file)) {
            unlink($file);
            (new Backend())->configdRun('syslog restart');
        }
    }
}
