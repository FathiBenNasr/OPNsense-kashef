<?php

/** Way back of the rule changes (0.12.0): run with phpunit tests/RuleRollbackTest.php. The real class, a temporary folder. */

use OPNsense\Kashef\RuleRollback;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../security/kashef/src/opnsense/mvc/app/models/OPNsense/Kashef/RuleRollback.php';

class RuleRollbackTest extends TestCase
{
    private $dir;
    private $cfg;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/kashef-rb-' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);
        $this->cfg = $this->dir . '/config.xml';
        file_put_contents($this->cfg, '<opnsense><system><hostname>fw</hostname></system></opnsense>');
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) as $f) {
            if (is_file($f)) {
                unlink($f);
            }
        }
        rmdir($this->dir);
    }

    public function testBackupIsPrivateAndPruned()
    {
        $first = RuleRollback::backup($this->dir, $this->cfg, 1000000000);
        $this->assertSame(file_get_contents($this->cfg), file_get_contents($first));
        $this->assertSame(0600, fileperms($first) & 0777);
        for ($i = 1; $i <= RuleRollback::KEEP; $i++) {
            RuleRollback::backup($this->dir, $this->cfg, 1000000000 + $i);
        }
        $this->assertFileDoesNotExist($first);                      // the oldest goes
        $this->assertCount(RuleRollback::KEEP, glob($this->dir . '/avant-*.xml'));
    }

    public function testNoBackupOfAnUnreadableConfiguration()
    {
        file_put_contents($this->cfg, 'not xml <');
        $this->expectException(RuntimeException::class);
        RuleRollback::backup($this->dir, $this->cfg);
    }

    public function testConfirmInTimeKeepsTheChanges()
    {
        $b = RuleRollback::backup($this->dir, $this->cfg);
        $t = RuleRollback::arm($this->dir, $b, 100, 120);
        $this->assertSame(220, RuleRollback::pending($this->dir)['deadline']);
        $this->assertTrue(RuleRollback::confirm($this->dir));
        $this->assertNull(RuleRollback::claim($this->dir, $t));     // the timer finds nothing to do
        $this->assertNull(RuleRollback::pending($this->dir));
    }

    public function testNotConfirmedRollsBackOnce()
    {
        $b = RuleRollback::backup($this->dir, $this->cfg);
        $t = RuleRollback::arm($this->dir, $b);
        $this->assertSame($b, RuleRollback::claim($this->dir, $t));
        $this->assertNull(RuleRollback::claim($this->dir, $t));     // a second timer does nothing
        $this->assertFalse(RuleRollback::confirm($this->dir));      // too late to confirm
    }

    public function testWrongTokenOrForgedBackupIsRefused()
    {
        $b = RuleRollback::backup($this->dir, $this->cfg);
        RuleRollback::arm($this->dir, $b);
        $this->assertNull(RuleRollback::claim($this->dir, str_repeat('0', 32)));
        $this->assertNotNull(RuleRollback::pending($this->dir));    // still armed for the right token
        RuleRollback::arm($this->dir, '/etc/master.passwd');        // not a copy of ours: never restored
        $this->assertNull(RuleRollback::pending($this->dir));
        RuleRollback::arm($this->dir, $this->dir . '/../avant-1000000000-00000000.xml');
        $this->assertNull(RuleRollback::pending($this->dir));
    }
}
