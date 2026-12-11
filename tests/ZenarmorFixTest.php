<?php

/** Zenarmor settings from the plugin (0.10.0, 0.11.0): run with phpunit tests/ZenarmorFixTest.php. The real class, a
 * synthetic configuration and database with Zenarmor 2.7's table and column names, a recording engine. */

use OPNsense\Kashef\Texts;
use OPNsense\Kashef\ZenarmorFix;
use PHPUnit\Framework\TestCase;

$models = __DIR__ . '/../security/kashef/src/opnsense/mvc/app/models/OPNsense/Kashef/';
require_once $models . 'ZenarmorFix.php';
require_once $models . 'Texts.php';

/** Does what Zenarmor would do, on the synthetic configuration and database; $licence plays LicenseUtils */
class FakeZen
{
    public $calls = [];
    public $fail = false;
    public $licence = false;

    public function __construct(public $cfg, public $db)
    {
    }

    public function allowed($id, $ids = [])
    {
        return $this->licence;
    }

    public function cti($on, $flag, $keepEnrich = false)
    {
        if ($this->fail) {
            throw new RuntimeException('refused');
        }
        $this->calls[] = ['cti', $on, $flag, $keepEnrich];
        $z = $this->cfg->OPNsense->Zenarmor;
        if (!$keepEnrich) {
            $z->enrich->cloudWebcatEnrich = $on ? 'true' : 'false';
        }
        if ($flag) {
            $z->cti->enabled = $on ? 'true' : 'false';
        }
    }

    public function quic($app, $ids, $block)
    {
        $this->calls[] = ['quic', $app, $ids, $block];
        $c = new SQLite3($this->db);
        foreach ($ids as $id) {
            $c->exec("DELETE FROM policy_app_categories WHERE policy_id = '$id' AND application_id = $app");
            $c->exec("INSERT INTO policy_app_categories (policy_id, application_id, action) VALUES ('$id', $app, '" .
                ($block ? 'reject' : 'accept') . "')");
        }
        $c->close();
    }

    public function security($map, $block)
    {
        $this->calls[] = ['security', $map, $block];
        $c = new SQLite3($this->db);
        foreach ($map as $id => $cats) {
            $c->exec("UPDATE policy_web_categories SET action = '" . ($block ? 'reject' : 'accept') .
                "' WHERE policy_id = '$id' AND web_categories_id IN (" . implode(',', $cats) . ')');
        }
        $c->close();
    }

    public function stream($s, $relay = null, $removeRelay = false)
    {
        $this->calls[] = ['stream', $s, $relay !== null, $removeRelay];
        $r = $this->cfg->OPNsense->Zenarmor->streamReportConfig;
        $r->enabled = $s['enabled'] ? 'true' : 'false';
        $r->server = $s['server'];
        $r->port = (string)$s['port'];
        $r->protocol = $s['protocol'];
        $r->indexes = implode(',', $s['indexes']);
    }
}

class ZenarmorFixTest extends TestCase
{
    private function setup2($enrich = 'false', $cti = 'true', $quic = 'accept', $malware = 'accept')
    {
        $cfg = new SimpleXMLElement("<opnsense><OPNsense><Zenarmor><cti><enabled>$cti</enabled></cti>
            <enrich><cloudWebcatEnrich>$enrich</cloudWebcatEnrich></enrich>
            <streamReportConfig><enabled>false</enabled><server>10.0.0.9</server><port>514</port>
              <protocol>TCP</protocol><indexes/></streamReportConfig></Zenarmor></OPNsense></opnsense>");
        $db = tempnam(sys_get_temp_dir(), 'zen');
        $c = new SQLite3($db);
        $c->exec("CREATE TABLE policies (id INTEGER PRIMARY KEY, name TEXT, delete_status INTEGER, status INTEGER,
              sort_number INTEGER, is_centralized INTEGER);
            CREATE TABLE applications (id INTEGER PRIMARY KEY, name TEXT, application_category_id INTEGER);
            CREATE TABLE policy_app_categories (id INTEGER PRIMARY KEY, policy_id TEXT, application_id INTEGER,
              action TEXT);
            CREATE TABLE web_categories (id INTEGER PRIMARY KEY, name TEXT, is_security_category INTEGER,
              is_advanced INTEGER);
            CREATE TABLE policy_web_categories (id INTEGER PRIMARY KEY, policy_id TEXT, web_categories_id INTEGER,
              action TEXT);
            INSERT INTO applications VALUES (18323, 'Quic UDP Connection', 7);
            INSERT INTO policies VALUES (0, 'Default', 0, 1, 0, 0), (5, 'Guests', 0, 1, -1, 0),
              (6, 'Off', 0, 0, -2, 0), (7, 'Removed', 1, 1, -3, 0), (8, 'Central', 0, 1, -4, 1);
            INSERT INTO policy_app_categories (policy_id, application_id, action) VALUES
              ('0', 18323, '$quic'), ('8', 18323, 'accept');
            INSERT INTO web_categories VALUES (101, 'Malware/Virus', 1, 0), (102, 'Phishing', 1, 0),
              (105, 'Undecided Safe Sites', 1, 0), (117, 'Botnet C&C', 1, 1), (133, 'DNS over HTTPSS', 1, 0),
              (50, 'Phishing', 0, 0);
            INSERT INTO policy_web_categories (policy_id, web_categories_id, action) VALUES
              ('0', 101, '$malware'), ('0', 102, 'reject'), ('0', 105, 'accept'), ('0', 117, 'accept'),
              ('0', 133, 'reject'), ('5', 101, 'reject'), ('5', 102, 'accept'), ('5', 117, 'accept'),
              ('5', 133, 'reject'), ('6', 101, 'accept'), ('8', 101, 'accept');");
        $c->close();
        return [$cfg, $db];
    }

    private function state($cfg, $db, $engine = null, $raqib = false)
    {
        $out = [];
        foreach (ZenarmorFix::inspect($cfg, $db, $engine, $raqib)['items'] as $i) {
            $out[$i['id']] = [$i['state'], $i['count'], $i['managed'], $i['blocked']];
        }
        return $out;
    }

    public function testInspect()
    {
        [$cfg, $db] = $this->setup2();
        // Guests has no QUIC row: Zenarmor lets the application through; Off and Removed are not counted; Central is
        // Zenconsole's. Without an engine, nothing licensed can be offered.
        $this->assertSame(['cti' => ['off', null, 0, null], 'quic' => ['off', 2, 1, null],
            'security' => ['off', 2, 1, null], 'doh' => ['on', 0, 0, null], 'advanced' => ['off', 2, 0, 'licence'],
            'stream' => ['off', null, 0, 'licence']], $this->state($cfg, $db));
        $e = new FakeZen($cfg, $db);
        $e->licence = true;
        $this->assertSame([null, 'raqib'], [$this->state($cfg, $db, $e)['advanced'][3],
            $this->state($cfg, $db, $e)['stream'][3]]);
        $this->assertNull($this->state($cfg, $db, $e, true)['stream'][3]);
    }

    public function testNoZenarmor()
    {
        $cfg = new SimpleXMLElement('<opnsense><system/></opnsense>');
        $this->assertSame(['zenarmor' => false, 'items' => []], ZenarmorFix::inspect($cfg, '/nonexistent'));
        [$cfg, $db] = $this->setup2();
        $this->assertFalse(ZenarmorFix::inspect($cfg, '/nonexistent')['zenarmor']);
    }

    public function testCatalogueWithoutQuic()
    {
        [$cfg, $db] = $this->setup2();
        $c = new SQLite3($db);
        $c->exec('DELETE FROM applications');
        $c->close();
        $this->assertArrayNotHasKey('quic', $this->state($cfg, $db));
    }

    public function testApplyAndUndo()
    {
        [$cfg, $db] = $this->setup2('false', 'false');
        $e = new FakeZen($cfg, $db);
        $r = ZenarmorFix::apply($cfg, $db, ['cti', 'quic', 'security', 'bogus'], $e);
        $this->assertSame(['cti', 'quic', 'security'], $r['changed']);
        $this->assertSame(['enrich' => true, 'cti' => true], $r['undo']['cti']);
        $this->assertSame(['app' => 18323, 'policies' => ['5', '0']], $r['undo']['quic']);
        $this->assertSame(['5' => [102], '0' => [101]], $r['undo']['security']);
        $s = $this->state($cfg, $db);
        $this->assertSame([['on', null, 0, null], ['on', 0, 1, null], ['on', 0, 1, null]],
            [$s['cti'], $s['quic'], $s['security']]);
        $this->assertSame([], ZenarmorFix::apply($cfg, $db, ['cti', 'quic', 'security'], $e)['changed']);
        $u = ZenarmorFix::undo($cfg, $db, $r['undo'], $e);
        $this->assertSame(['cti', 'quic', 'security'], $u['changed']);
        $this->assertSame(['cti' => ['off', null, 0, null], 'quic' => ['off', 2, 1, null],
            'security' => ['off', 2, 1, null]], array_intersect_key($this->state($cfg, $db), $r['undo']));
    }

    public function testLicensedItemsNeedTheLicence()
    {
        [$cfg, $db] = $this->setup2();
        $e = new FakeZen($cfg, $db);
        $r = ZenarmorFix::apply($cfg, $db, ['advanced', 'stream'], $e, true);
        $this->assertSame([[], []], [$r['changed'], $e->calls]);                  // greyed: never applied
        $e->licence = true;
        $this->assertSame([], ZenarmorFix::apply($cfg, $db, ['stream'], $e, false)['changed']);   // not a Raqib client
        $r = ZenarmorFix::apply($cfg, $db, ['advanced', 'stream'], $e, true);
        $this->assertSame(['advanced', 'stream'], $r['changed']);
        $this->assertSame(['5' => [117], '0' => [117]], $r['undo']['advanced']);
        $this->assertSame(['enabled' => true, 'server' => '127.0.0.1', 'port' => 5140, 'protocol' => 'UDP',
            'indexes' => ['conn', 'http', 'dns', 'tls', 'alert']], end($e->calls)[1]);
        $this->assertSame('TCP', $r['undo']['stream']['was']['protocol']);
        // undo gives back the former syslog target, switched off as it was
        $u = ZenarmorFix::undo($cfg, $db, $r['undo'], $e);
        $this->assertSame(['advanced', 'stream'], $u['changed']);
        $this->assertSame(['enabled' => false, 'port' => 514, 'protocol' => 'TCP', 'server' => '10.0.0.9',
            'indexes' => []], end($e->calls)[1]);
    }

    public function testStreamUndoLeavesAnotherTarget()
    {
        [$cfg, $db] = $this->setup2();
        $e = new FakeZen($cfg, $db);
        $e->licence = true;
        $r = ZenarmorFix::apply($cfg, $db, ['stream'], $e, true);
        $cfg->OPNsense->Zenarmor->streamReportConfig->server = '10.9.9.9';      // pointed elsewhere by hand since
        $this->assertSame([], ZenarmorFix::undo($cfg, $db, $r['undo'], $e)['changed']);
    }

    public function testRelay()
    {
        $d = sys_get_temp_dir() . '/relay' . getmypid();
        @mkdir($d);
        $this->assertFalse(ZenarmorFix::relayPresent($d));
        file_put_contents("$d/zenarmor-relay.conf", 'source s { network(ip("127.0.0.1") port(5140)); };');
        $this->assertTrue(ZenarmorFix::relayPresent($d));                     // Acoustica's, written by hand
        $t = ZenarmorFix::relayText();
        $this->assertStringContainsString('ip("127.0.0.1") port(5140) transport("udp")', $t);
        $this->assertStringContainsString('template("<30>1 ${ISODATE} ${HOST} zenarmor - - - ${MSG}\n")', $t);
        array_map('unlink', glob("$d/*"));
        rmdir($d);
    }

    public function testUndoLeavesWhatChangedSince()
    {
        [$cfg, $db] = $this->setup2();
        $e = new FakeZen($cfg, $db);
        $r = ZenarmorFix::apply($cfg, $db, ['cti', 'quic'], $e);
        $cfg->OPNsense->Zenarmor->enrich->cloudWebcatEnrich = 'false';     // switched off by hand since
        $c = new SQLite3($db);
        $c->exec("UPDATE policy_app_categories SET action = 'accept' WHERE policy_id = '0'");   // allowed again
        $c->close();
        $u = ZenarmorFix::undo($cfg, $db, $r['undo'], $e);
        $this->assertSame(['quic'], $u['changed']);
        $this->assertSame(['quic', 18323, ['5'], false], end($e->calls));
    }

    public function testSavedUndoIsDataNotOrders()
    {
        [$cfg, $db] = $this->setup2('true', 'true', 'reject', 'reject');
        $e = new FakeZen($cfg, $db);
        // policy 8 is Zenconsole's, 6 is disabled, "0 OR 1" is not an id: only what is local and blocked is touched
        $u = ZenarmorFix::undo($cfg, $db, ['quic' => ['app' => 18323, 'policies' => ['8', '6', '0 OR 1', '0']],
            'security' => ['0' => ['101) OR (1', 101, 999], '8' => [101], '6' => [101]], 'other' => ['x']], $e);
        $this->assertSame(['quic', 'security'], $u['changed']);
        $this->assertSame([['quic', 18323, ['0'], false], ['security', ['0' => [101]], false]], $e->calls);
        $this->assertSame([], ZenarmorFix::undo($cfg, $db, ['quic' => ['app' => 1, 'policies' => ['0']]], $e)['changed']);
    }

    public function testFailureIsReportedAndNotRecorded()
    {
        [$cfg, $db] = $this->setup2();
        $e = new FakeZen($cfg, $db);
        $e->fail = true;
        $r = ZenarmorFix::apply($cfg, $db, ['cti'], $e);
        $this->assertSame(['changed' => [], 'undo' => [], 'failed' => ['cti']], $r);
    }

    public function testTextsComplete()
    {
        $keys = ['r_title', 'r_intro', 'v_lead', 'z_head', 'z_managed', 'z_partial', 'z_blocked_licence',
            'z_blocked_raqib', 'z_confirm_stream'];
        foreach (ZenarmorFix::ITEMS as $id) {
            $keys[] = "z_$id";
            $keys[] = "z_{$id}_help";
        }
        foreach ($keys as $k) {
            $this->assertCount(5, Texts::T[$k], $k);
        }
        foreach (array_keys(Texts::LANGS) as $l) {
            foreach (['z_quic_help', 'z_security_help', 'z_doh_help', 'z_advanced_help', 'z_managed'] as $k) {
                $this->assertStringContainsString('{n}', Texts::all($l)[$k], "$l $k");
            }
        }
    }
}
