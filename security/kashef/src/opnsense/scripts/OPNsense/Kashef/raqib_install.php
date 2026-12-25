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

/*
 * Raqib enrolment (os-kashef 0.13.0), run by kashef.py once Raqib signed the request and the certificate was checked
 * against the key made here: imports Raqib's CA and the firewall's certificate (only if not there already, compared by
 * fingerprint), points the TLS syslog destination to Raqib with that certificate (added, or the existing one updated),
 * then reloads the trust store and syslog. Prints one JSON line; never prints key material.
 *
 *     raqib_install.php <firewall>@<client>
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

$dir = '/var/db/kashef/raqib';
$host = 'raqib-collect.convergent.tn';

$fail = function ($msg) {
    echo json_encode(['error' => $msg]) . "\n";
    exit(1);
};

$cn = $argv[1] ?? '';
if (!preg_match('/^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9-]{0,62}$/', $cn)) {
    $fail('certificate name expected: firewall@client');
}
$chain = @file_get_contents($dir . '/raqib.pem');
$prv = @file_get_contents($dir . '/raqib.key');
if ($chain === false || $prv === false) {
    $fail('certificate or key missing');
}
preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $chain, $c);
if (count($c[0]) != 2 || openssl_pkey_get_private($prv) === false) {
    $fail('certificate and CA expected');
}
[$crt, $cacrt] = $c[0];
if (!openssl_x509_check_private_key($crt, $prv)) {
    $fail('the certificate does not match the key');
}
$b64 = fn($s) => base64_encode(trim($s) . "\n");
$fp = fn($s) => openssl_x509_fingerprint($s, 'sha256');
$out = ['ca' => 'present', 'cert' => 'present', 'destination' => 'updated'];

$cfgo = Config::getInstance();
$cfgo->lock();
$cfg = $cfgo->object();
$caref = null;
foreach ($cfg->ca as $ca) {
    if (!empty((string)$ca->crt) && $fp(base64_decode((string)$ca->crt)) === $fp($cacrt)) {
        $caref = (string)$ca->refid;
    }
}
if ($caref === null) {
    $caref = uniqid();
    $n = $cfg->addChild('ca');
    $n->addChild('refid', $caref);
    $n->addChild('descr', 'Raqib CA');
    $n->addChild('crt', $b64($cacrt));
    $n->addChild('serial', '0');
    $out['ca'] = 'imported';
}
$certref = null;
foreach ($cfg->cert as $ce) {
    if (!empty((string)$ce->crt) && $fp(base64_decode((string)$ce->crt)) === $fp($crt)) {
        $certref = (string)$ce->refid;
    }
}
if ($certref === null) {
    $certref = uniqid();
    $n = $cfg->addChild('cert');
    $n->addChild('refid', $certref);
    $n->addChild('descr', "Raqib client $cn");
    $n->addChild('caref', $caref);
    $n->addChild('crt', $b64($crt));
    $n->addChild('prv', $b64($prv));
    $out['cert'] = 'imported';
}
$cfgo->save(null, true);
$cfgo->unlock();

$sys = new \OPNsense\Syslog\Syslog();
$found = false;
foreach ($sys->destinations->destination->iterateItems() as $d) {
    if ((string)$d->hostname === $host) {
        $found = true;
        $d->certificate = $certref;
        $d->enabled = '1';
        $d->transport = 'tls4';
        $d->port = '6514';
        $d->rfc5424 = '1';
    }
}
if (!$found) {
    $d = $sys->destinations->destination->Add();
    $d->setNodes(['enabled' => '1', 'transport' => 'tls4', 'program' => '',
                  'level' => 'info,notice,warn,err,crit,alert,emerg', 'facility' => '',
                  'hostname' => $host, 'certificate' => $certref, 'port' => '6514',
                  'rfc5424' => '1', 'description' => 'Raqib']);
    $out['destination'] = 'added';
}
$errors = [];
foreach ($sys->performValidation() as $e) {
    $errors[] = $e->getField() . ': ' . $e->getMessage();
}
if ($errors) {
    $fail('syslog destination refused: ' . implode('; ', $errors));
}
$sys->serializeToConfig();
Config::getInstance()->save();

$backend = new Backend();
$backend->configdRun('system trust configure');
$backend->configdRun('template reload OPNsense/Syslog');
$backend->configdRun('syslog restart');
syslog(LOG_NOTICE, "kashef: Raqib enrolment installed for $cn (CA {$out['ca']}, certificate {$out['cert']}, " .
    "destination {$out['destination']})");
echo json_encode($out) . "\n";
