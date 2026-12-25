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

/**
 * prepare: sanitised copy of the configuration, shown to the administrator with its SHA-256
 * send:    sends that copy, only if the SHA-256 given is the one shown (nothing else can leave)
 * status:  follows the analysis on the Kashef server, fetches the HTML report
 * report:  downloads the report (attachment, sandboxed: it never runs inside the web GUI's origin)
 * delete:  deletes the analysis on the server and the local copies
 */
class ServiceController extends ApiControllerBase
{
    private function run($action, $params = [])
    {
        $out = (new Backend())->configdpRun('kashef ' . $action, $params);
        $data = json_decode(trim($out), true);
        return is_array($data) ? $data : ['error' => 'no answer from the backend'];
    }

    public function prepareAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        return $this->run('prepare');
    }

    public function sendAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        $sha = (string)$this->request->getPost('sha256');
        if (!preg_match('/^[0-9a-f]{64}$/', $sha) || $this->request->getPost('reviewed') !== '1') {
            return ['error' => 'review the prepared copy and confirm before sending'];
        }
        return $this->run('send', [$sha]);
    }

    public function statusAction()
    {
        return $this->run('status');
    }

    /**
     * Deletes analyses (server copy, PDF on the firewall, line on the page), named by their ids, comma-separated.
     */
    public function deleteAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        $id = (string)$this->request->getPost('id');
        if (!preg_match('/^an_[0-9a-f]{24}(,an_[0-9a-f]{24}){0,39}$/D', $id)) {
            return ['error' => 'invalid analysis id'];
        }
        return $this->run('delete', [$id]);
    }

    public function infoAction()
    {
        return $this->run('info');
    }

    /**
     * Asks the Kashef server for a community key. The values reach the backend base64url-encoded: configd passes
     * them as plain arguments, so only [A-Za-z0-9_-] ever crosses that boundary.
     */
    public function keyrequestAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        if ($this->request->getPost('consent') !== '1') {
            return ['error' => 'consent required'];
        }
        $enc = function ($v) {
            return rtrim(strtr(base64_encode(trim((string)$v)), '+/', '-_'), '=');
        };
        $email = (string)$this->request->getPost('email');
        $name = (string)$this->request->getPost('name');
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $name === '' || strlen($name) > 100) {
            return ['error' => 'e-mail address and name required'];
        }
        return $this->run('keyrequest', [$enc($email), $enc($name), $enc($this->request->getPost('org'))]);
    }

    /**
     * Follows the key request; once issued, the key is saved in the settings here and never sent to the browser.
     */
    public function keystatusAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        $res = $this->run('keystatus');
        if (($res['status'] ?? '') === 'issued' && isset($res['key'])) {
            $mdl = new \OPNsense\Kashef\Kashef();
            $mdl->apikey = $res['key'];
            if (count($mdl->performValidation()) === 0) {
                $mdl->serializeToConfig();
                \OPNsense\Core\Config::getInstance()->save();
                $this->run('keydone');
                return ['status' => 'issued'];
            }
            return ['error' => 'the received key could not be saved'];
        }
        unset($res['key']);
        return $res;
    }

    /**
     * Raqib enrolment (0.13.0): a key made on the firewall, a certificate request sent with the Kashef key; Raqib's
     * administrator approves it, Raqib signs it, enrolstatus installs it. Every step is a POST.
     */
    public function enrolAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        return $this->run('enrol');
    }

    public function enrolstatusAction()
    {
        if (!$this->request->isPost()) {
            return ['error' => 'POST required'];
        }
        return $this->run('enrolstatus');
    }

    public function enrolforgetAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        return $this->run('enrolforget');
    }

    /**
     * Watch-on-change: the alert (score lower than the kept configuration's) and what changed since.
     */
    public function watchstateAction()
    {
        return $this->run('watchstate');
    }

    /**
     * The administrator keeps the change: the current configuration becomes the reference.
     */
    public function keepAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        return $this->run('keep');
    }

    /**
     * The administrator goes back to the kept configuration: the whole configuration is restored from the
     * reference copy (never from anything the Kashef server sent), saved as a new revision, then every service
     * is reloaded a few seconds later, after this answer has left.
     */
    public function revertAction()
    {
        if (!$this->request->isPost() || $this->request->getPost('confirm') !== '1') {
            return ['error' => 'POST and confirmation required'];
        }
        $state = $this->run('watchstate');
        if (empty($state['alert'])) {
            return ['error' => 'no alert: nothing to go back from'];
        }
        $file = '/var/db/kashef/baseline.xml';
        if (!is_file($file)) {
            return ['error' => 'the kept configuration is missing'];
        }
        $cnf = \OPNsense\Core\Config::getInstance();
        if (!$cnf->restoreBackup($file)) {
            return ['error' => 'the kept configuration could not be restored'];
        }
        $cnf->save();
        $this->run('reverted');
        (new Backend())->configdRun('service reload delay');
        return ['status' => 'reverted'];
    }

    /**
     * The PDF report of one analysis, named by its id (?id=an_…).
     */
    public function reportAction()
    {
        $id = (string)$this->request->get('id');
        if (!preg_match('/^an_[0-9a-f]{24}$/', $id)) {
            return ['error' => 'invalid analysis id'];
        }
        $file = '/var/db/kashef/report-' . $id . '.pdf';
        if (!is_file($file)) {
            return ['error' => 'no report yet'];
        }
        $this->response->setRawHeader('Content-Type: application/pdf');
        $this->response->setRawHeader('Content-Disposition: attachment; filename="kashef-report-' . $id . '.pdf"');
        $this->response->setRawHeader('Content-Security-Policy: sandbox');
        $this->response->setRawHeader('X-Content-Type-Options: nosniff');
        $this->response->setContent(file_get_contents($file));
        // nothing returned: the API base class would JSON-encode a returned value ("Unexpected error")
    }
}
