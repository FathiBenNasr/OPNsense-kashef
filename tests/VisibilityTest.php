<?php

/** Logging for Raqib (0.8.0): run with phpunit tests/VisibilityTest.php. The real class, synthetic configurations. */

use OPNsense\Kashef\Texts;
use OPNsense\Kashef\Visibility;
use PHPUnit\Framework\TestCase;

$models = __DIR__ . '/../security/kashef/src/opnsense/mvc/app/models/OPNsense/Kashef/';
require_once $models . 'Visibility.php';
require_once $models . 'Texts.php';

class VisibilityTest extends TestCase
{
    private const U1 = '11111111-1111-4111-8111-111111111111';
    private const U2 = '22222222-2222-4222-8222-222222222222';
    private const U3 = '33333333-3333-4333-8333-333333333333';
    private static $crt = [];

    private static function crt($cn, $o)
    {
        if (!isset(self::$crt[$cn . $o])) {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
            $csr = openssl_csr_new(['commonName' => $cn, 'organizationName' => $o], $key, ['digest_alg' => 'sha256']);
            openssl_x509_export(openssl_csr_sign($csr, null, $key, 30, ['digest_alg' => 'sha256']), $pem);
            self::$crt[$cn . $o] = base64_encode($pem);
        }
        return self::$crt[$cn . $o];
    }

    private function cfg($o = 'Raqib', $dest = '<enabled>1</enabled><transport>tls4</transport>', $more = '')
    {
        $c = self::crt('fw@acme', $o);
        $u = [self::U1, self::U2, self::U3];
        return new SimpleXMLElement("<opnsense><cert><refid>c1</refid><crt>$c</crt></cert>
          <syslog><nologdefaultblock>1</nologdefaultblock><keep>1</keep></syslog>
          <dnsmasq><enable>0</enable></dnsmasq>
          <filter><rule uuid=\"$u[2]\"><type>pass</type></rule><rule><type>pass</type></rule>
            <rule uuid=\"44444444-4444-4444-8444-444444444444\"><disabled>1</disabled></rule></filter>
          <OPNsense><Syslog><destinations><destination uuid=\"d1\">$dest<program>filterlog,audit</program>
            <level>warn,err</level><facility/><certificate>c1</certificate></destination></destinations></Syslog>
          <IDS><general><enabled>1</enabled><syslog_eve>0</syslog_eve></general><files><file><enabled>0</enabled></file>
            </files></IDS>
          <crowdsec><general><firewall_bouncer_enabled>1</firewall_bouncer_enabled><rules_enabled>1</rules_enabled>
            <rules_log>0</rules_log></general></crowdsec>
          <unboundplus><general><enabled>1</enabled></general><advanced><logqueries>1</logqueries></advanced>
          </unboundplus>
          <Firewall><Filter><rules><rule uuid=\"$u[0]\"><enabled>1</enabled><log>0</log></rule>
            <rule uuid=\"$u[1]\"><enabled>1</enabled><log>1</log></rule></rules></Filter></Firewall>$more</OPNsense>
          </opnsense>");
    }

    private function states($cfg)
    {
        return array_column(Visibility::inspect($cfg)['items'], 'state', 'id');
    }

    public function testInspectChangesNothing()
    {
        $cfg = $this->cfg();
        $before = $cfg->asXML();
        $this->assertSame(['target' => 'off', 'ids' => 'off', 'crowdsec' => 'off', 'defaultblock' => 'off',
            'rules' => 'off', 'unbound' => 'off'], $this->states($cfg));
        $this->assertSame($before, $cfg->asXML());
        $items = array_column(Visibility::inspect($cfg)['items'], null, 'id');
        $this->assertSame(0, $items['ids']['count']);
        $this->assertSame(2, $items['rules']['count']);
        $this->assertTrue($items['unbound']['personal']);
    }

    public function testOnlyForRaqibClients()
    {
        foreach (
            [$this->cfg('Other'), $this->cfg('Raqib', '<enabled>0</enabled><transport>tls4</transport>'),
            $this->cfg('Raqib', '<enabled>1</enabled><transport>udp4</transport>'), new SimpleXMLElement('<opnsense/>')] as $cfg
        ) {
            $before = $cfg->asXML();
            $this->assertFalse(Visibility::inspect($cfg)['raqib']);
            $this->assertSame([], Visibility::apply($cfg, array_keys(Visibility::ITEMS))['changed']);
            $this->assertSame($before, $cfg->asXML());
        }
    }

    public function testOnlyWhatWasTicked()
    {
        $cfg = $this->cfg();
        $res = Visibility::apply($cfg, ['ids', 'nonsense', 'dnsmasq']);
        $this->assertSame(['ids'], $res['changed']);
        $this->assertSame(['template reload OPNsense/IDS', 'ids restart'], $res['run']);
        $this->assertSame(['ids'], array_keys(array_filter($this->states($cfg), fn($s) => $s === 'on')));
    }

    public function testApplyThenUndoRestoresEverything()
    {
        $cfg = $this->cfg();
        $before = $this->states($cfg);
        $res = Visibility::apply($cfg, array_keys(Visibility::ITEMS));
        $this->assertSame(['on'], array_values(array_unique($this->states($cfg))));
        $this->assertSame(1, count(array_keys($res['run'], 'filter reload')));
        $this->assertSame('1', (string)$cfg->syslog->keep);
        $undo = json_decode(json_encode($res['undo']), true);
        $this->assertSame($res['changed'], Visibility::undo($cfg, $undo)['changed']);
        $this->assertSame($before, $this->states($cfg));
        $this->assertSame('filterlog,audit', (string)$cfg->OPNsense->Syslog->destinations->destination->program);
        $this->assertSame('1', (string)$cfg->OPNsense->unboundplus->advanced->logqueries);      // was on before
        $this->assertSame('1', (string)$cfg->OPNsense->Firewall->Filter->rules->rule[1]->log);
        $this->assertSame([], Visibility::undo($cfg, $undo)['changed']);                         // nothing left
    }

    public function testUndoTreatsItsListAsData()
    {
        $cfg = $this->cfg();
        Visibility::apply($cfg, ['target']);
        $bad = ['target' => ['uuid' => 'd1', 'program' => "x\n}; destination", 'level' => ['a'], 'facility' => '<b>'],
            'rules' => 'all', 'unbound' => ['enabled', 'general'], 'evil' => true];
        $this->assertSame(['target'], Visibility::undo($cfg, $bad)['changed']);
        $this->assertSame('', (string)$cfg->OPNsense->Syslog->destinations->destination->program);
        $this->assertSame('1', (string)$cfg->OPNsense->unboundplus->general->enabled);
        foreach ([null, 'x', [], 3] as $x) {
            $this->assertSame([], Visibility::undo($cfg, $x)['changed']);
        }
    }

    public function testEveryTextInEveryLanguage()
    {
        foreach (array_keys(Visibility::ITEMS) as $id) {
            $this->assertArrayHasKey('v_' . $id, Texts::T);
            $this->assertArrayHasKey('v_' . $id . '_help', Texts::T);
        }
        foreach (Texts::T as $k => $v) {
            $this->assertCount(count(Texts::LANGS), array_filter($v, fn($s) => trim($s) !== ''), $k);
            foreach ($v as $s) {
                $this->assertSame(substr_count($v[0], '{'), substr_count($s, '{'), $k);
            }
        }
        $page = file_get_contents(__DIR__ . '/../security/kashef/src/opnsense/mvc/app/views/OPNsense/Kashef/index.volt');
        preg_match_all("/K\.([a-z_]+)\b|k\['([a-z_]+)'\]/", $page, $m);
        foreach (array_filter(array_merge($m[1], $m[2])) as $k) {
            $this->assertArrayHasKey($k, Texts::T);
        }
    }
}
