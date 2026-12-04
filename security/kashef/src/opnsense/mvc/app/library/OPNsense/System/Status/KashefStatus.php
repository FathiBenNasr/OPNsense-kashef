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

namespace OPNsense\System\Status;

use OPNsense\Kashef\Texts;
use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * Kashef watch-on-change: the score of the configuration went down after a change. Shown in the system status of
 * every page until the administrator keeps the change or goes back (Reporting > Kashef); it cannot be dismissed
 * from the status list, which would keep the change without a decision.
 */
class KashefStatus extends AbstractStatus
{
    public function __construct()
    {
        $this->internalPriority = 5;
        $this->internalPersistent = true;
        $this->internalTitle = 'Kashef';
        $this->internalLocation = '/ui/kashef';
    }

    public function collectStatus()
    {
        $file = '/var/db/kashef/watch.json';
        if (!is_file($file)) {
            return;
        }
        $w = json_decode((string)@file_get_contents($file), true);
        if (!is_array($w) || !isset($w['alert']['before'], $w['alert']['after'])) {
            return;
        }
        $lang = Texts::lang(\OPNsense\Core\Config::getInstance()->object()->system->language ?? 'en');
        $k = Texts::all($lang);
        $this->internalMessage = str_replace(
            ['{b}', '{a}'],
            [(int)$w['alert']['before'], (int)$w['alert']['after']],
            $k['status_drop']
        );
        $this->internalStatus = SystemStatusCode::WARNING;
        $this->internalTimestamp = (int)($w['alert']['time'] ?? 0);
    }
}
