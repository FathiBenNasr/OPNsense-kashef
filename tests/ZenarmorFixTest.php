<?php

/** Zenarmor settings from the plugin (0.10.0): run with phpunit tests/ZenarmorFixTest.php. The real class, a
 * synthetic configuration and database with Zenarmor 2.7's table and column names, a recording engine. */

use OPNsense\Kashef\Texts;
use OPNsense\Kashef\ZenarmorFix;
use PHPUnit\Framework\TestCase;

$models = __DIR__ . '/../security/kashef/src/opnsense/mvc/app/models/OPNsense/Kashef/';
require_once $models . 'ZenarmorFix.php';
require_once $models . 'Texts.php';

/** Does what Zenarmor would do, on the synthetic configuration and database */
class FakeZen
{
    public $calls = [];
    public $fail = false;

    public function __construct(public $cfg, public $db)
    {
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
}

class ZenarmorFixTest extends TestCase
{
    private function setup2($enrich = 'false', $cti = 'true', $quic = 'accept')
    {
        $cfg = new SimpleXMLElement("<opnsense><OPNsense><Zenarmor><cti><enabled>$cti</enabled></cti>
            <enrich><cloudWebcatEnrich>$enrich</cloudWebcatEnrich></enrich></Zenarmor></OPNsense></opnsense>");
        $db = tempnam(sys_get_temp_dir(), 'zen');
        $c = new SQLite3($db);
        $c->exec("CREATE TABLE policies (id INTEGER PRIMARY KEY, name TEXT, delete_status INTEGER, status INTEGER,
              sort_number INTEGER, is_centralized INTEGER);
            CREATE TABLE applications (id INTEGER PRIMARY KEY, name TEXT, application_category_id INTEGER);
            CREATE TABLE policy_app_categories (id INTEGER PRIMARY KEY, policy_id TEXT, application_id INTEGER,
              action TEXT);
            INSERT INTO applications VALUES (18323, 'Quic UDP Connection', 7);
            INSERT INTO policies VALUES (0, 'Default', 0, 1, 0, 0), (5, 'Guests', 0, 1, -1, 0),
              (6, 'Off', 0, 0, -2, 0), (7, 'Removed', 1, 1, -3, 0), (8, 'Central', 0, 1, -4, 1);
            INSERT INTO policy_app_categories (policy_id, application_id, action) VALUES
              ('0', 18323, '$quic'), ('8', 18323, 'accept');");
        $c->close();
        return [$cfg, $db];
    }

    private function state($cfg, $db)
    {
        $out = [];
        foreach (ZenarmorFix::inspect($cfg, $db)['items'] as $i) {
            $out[$i['id']] = [$i['state'], $i['count'], $i['managed']];
        }
        return $out;
    }

    public function testInspect()
    {
        [$cfg, $db] = $this->setup2();
        // Guests has no row: Zenarmor lets the application through; Off and Removed are not counted; Central is
        // Zenconsole's
        $this->assertSame(['cti' => ['off', null, 0], 'quic' => ['off', 2, 1]], $this->state($cfg, $db));
        [$cfg, $db] = $this->setup2('true', 'true', 'reject');
        $this->assertSame('on', $this->state($cfg, $db)['cti'][0]);
        $this->assertSame(['off', 1, 1], $this->state($cfg, $db)['quic']);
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
        $this->assertSame(['cti'], array_keys($this->state($cfg, $db)));
    }

    public function testApplyAndUndo()
    {
        [$cfg, $db] = $this->setup2('false', 'false');
        $e = new FakeZen($cfg, $db);
        $r = ZenarmorFix::apply($cfg, $db, ['cti', 'quic', 'bogus'], $e);
        $this->assertSame(['cti', 'quic'], $r['changed']);
        $this->assertSame(['enrich' => true, 'cti' => true], $r['undo']['cti']);
        $this->assertSame(['app' => 18323, 'policies' => ['5', '0']], $r['undo']['quic']);
        $this->assertSame(['cti' => ['on', null, 0], 'quic' => ['on', 0, 1]], $this->state($cfg, $db));
        // a second apply changes nothing
        $this->assertSame([], ZenarmorFix::apply($cfg, $db, ['cti', 'quic'], $e)['changed']);
        $u = ZenarmorFix::undo($cfg, $db, $r['undo'], $e);
        $this->assertSame(['cti', 'quic'], $u['changed']);
        $this->assertSame(['cti' => ['off', null, 0], 'quic' => ['off', 2, 1]], $this->state($cfg, $db));
        $this->assertSame([['cti', true, true, false], ['quic', 18323, ['5', '0'], true], ['cti', false, true, false],
            ['quic', 18323, ['5', '0'], false]], $e->calls);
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
        [$cfg, $db] = $this->setup2('true', 'true', 'reject');
        $e = new FakeZen($cfg, $db);
        // policy 8 is Zenconsole's, 6 is disabled, "0 OR 1" is not an id: only what is local and blocked is touched
        $u = ZenarmorFix::undo($cfg, $db, ['quic' => ['app' => 18323, 'policies' => ['8', '6', '0 OR 1', '0']],
            'other' => ['x']], $e);
        $this->assertSame(['quic'], $u['changed']);
        $this->assertSame([['quic', 18323, ['0'], false]], $e->calls);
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
        foreach (['r_title', 'r_intro', 'v_lead', 'z_head', 'z_cti', 'z_cti_help', 'z_quic', 'z_quic_help', 'z_managed', 'z_partial'] as $k) {
            $this->assertCount(5, Texts::T[$k], $k);
        }
        foreach (array_keys(Texts::LANGS) as $l) {
            $this->assertStringContainsString('{n}', Texts::all($l)['z_quic_help']);
            $this->assertStringContainsString('{n}', Texts::all($l)['z_managed']);
        }
    }
}
