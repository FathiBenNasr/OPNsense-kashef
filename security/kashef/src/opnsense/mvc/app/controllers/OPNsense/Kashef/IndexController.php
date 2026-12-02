<?php

/*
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

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $lang = Texts::lang(\OPNsense\Core\Config::getInstance()->object()->system->language ?? 'en');
        $k = Texts::all($lang);
        $form = $this->getForm("settings");
        foreach ($form as &$field) {                 // the form labels follow the GUI language too
            $id = 'f_' . substr($field['id'], strlen('kashef.'));
            if (isset($k[$id])) {
                $field['label'] = $k[$id];
            }
            if (isset($k[$id . '_help'])) {
                $field['help'] = $k[$id . '_help'];
            }
        }
        unset($field);
        $this->view->settings = $form;
        $this->view->k = $k;
        $this->view->kversion = Kashef::VERSION;
        $this->view->kjson = json_encode($k, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
        $this->view->pick('OPNsense/Kashef/index');
    }
}
