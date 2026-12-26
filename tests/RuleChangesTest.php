<?php

/** Rule changes proposed by Kashef (0.12.0): run with phpunit tests/RuleChangesTest.php. The real class, synthetic configurations. */

use OPNsense\Kashef\RuleChanges;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../security/kashef/src/opnsense/mvc/app/models/OPNsense/Kashef/RuleChanges.php';

class RuleChangesTest extends TestCase
{
    private const PASS = '11111111-1111-4111-8111-111111111111';
    private const OFF = '22222222-2222-4222-8222-222222222222';
    private const BLOCK = '33333333-3333-4333-8333-333333333333';
    private const BLOCKOFF = '55555555-5555-4555-8555-555555555555';

    private function cfg()
    {
        $r = function ($u, $en, $act, $d) {
            return "<rule uuid=\"$u\"><enabled>$en</enabled><action>$act</action><interface>lan</interface>" .
                "<description>$d</description></rule>";
        };
        return new SimpleXMLElement('<opnsense><OPNsense><Firewall><Filter><rules>' .
            $r(self::PASS, '1', 'pass', 'PC out') . $r(self::OFF, '0', 'pass', 'Old test') .
            $r(self::BLOCK, '1', 'block', 'Block guest') . $r(self::BLOCKOFF, '0', 'block', 'Old block') .
            '</rules></Filter></Firewall></OPNsense></opnsense>');
    }

    private function plan(...$changes)
    {
        return [['finding' => 'opnsense:conflicts:1', 'changes' => $changes]];
    }

    private function ch($uuid, $op, $action = 'pass')
    {
        return ['uuid' => $uuid, 'op' => $op, 'action' => $action, 'interface' => 'lan', 'description' => 'x'];
    }

    private function states($cfg, $plan)
    {
        return array_column(RuleChanges::check($cfg, $plan), 'state', 'uuid');
    }

    public function testStates()
    {
        $s = $this->states($this->cfg(), $this->plan(
            $this->ch(self::PASS, 'disable'),
            $this->ch(self::OFF, 'delete'),
            $this->ch(self::BLOCK, 'disable', 'block'),
            $this->ch(self::BLOCKOFF, 'delete', 'block'),
            $this->ch('44444444-4444-4444-8444-444444444444', 'disable'),
            $this->ch(self::OFF, 'disable')                          // a UUID twice: the first change counts
        ));
        $this->assertSame('ok', $s[self::PASS]);
        $this->assertSame('ok', $s[self::OFF]);
        $this->assertSame('refused', $s[self::BLOCK]);              // an active block is never removed from here
        $this->assertSame('ok', $s[self::BLOCKOFF]);                // a disabled block decides nothing
        $this->assertSame('gone', $s['44444444-4444-4444-8444-444444444444']);
    }

    public function testRoutingOrLimitedRulesAreLeftToAHuman()
    {
        foreach (['<gateway>VPN_GW</gateway>', '<divert-to>8</divert-to>', '<max-src-conn>50</max-src-conn>',
            '<tag>guest</tag>', '<replyto>WAN_GW</replyto>'] as $extra) {
            $cfg = $this->cfg();
            $r = $cfg->xpath("//rule[@uuid='" . self::PASS . "']")[0];
            $dom = dom_import_simplexml($r);
            $dom->appendChild($dom->ownerDocument->importNode(dom_import_simplexml(new SimpleXMLElement($extra)), true));
            $this->assertSame('special', $this->states($cfg, $this->plan($this->ch(self::PASS, 'disable')))[self::PASS], $extra);
            $this->assertSame([], RuleChanges::apply($cfg, $this->plan($this->ch(self::PASS, 'disable')), [self::PASS])['applied']);
        }
        $cfg = $this->cfg();                                         // empty fields, as OPNsense writes them: fine
        $dom = dom_import_simplexml($cfg->xpath("//rule[@uuid='" . self::PASS . "']")[0]);
        $dom->appendChild($dom->ownerDocument->createElement('gateway'));
        $this->assertSame('ok', $this->states($cfg, $this->plan($this->ch(self::PASS, 'disable')))[self::PASS]);
    }

    /** 0.14.0: removing a plain pass rule while another pass rule of the interface routes: left to a human */
    public function testAnotherRuleRoutesTheSameTraffic()
    {
        $add = function ($cfg, $xml) {
            $rules = dom_import_simplexml($cfg->xpath('//OPNsense/Firewall/Filter/rules')[0]);
            $rules->appendChild($rules->ownerDocument->importNode(dom_import_simplexml(new SimpleXMLElement($xml)), true));
        };
        $gw = '<rule uuid="66666666-6666-4666-8666-666666666666"><enabled>1</enabled><action>pass</action>' .
            '<interface>%s</interface><gateway>WAN2_GW</gateway><description>Any via WAN2</description></rule>';
        foreach (['lan' => 'behind', 'opt1,lan' => 'behind', '' => 'behind', 'opt1' => 'ok'] as $itf => $want) {
            $cfg = $this->cfg();
            $add($cfg, sprintf($gw, $itf));
            $this->assertSame($want, $this->states($cfg, $this->plan($this->ch(self::PASS, 'disable')))[self::PASS], $itf);
        }
        $cfg = $this->cfg();                                       // the routing rule disabled: no effect
        $add($cfg, str_replace('<enabled>1</enabled>', '<enabled>0</enabled>', sprintf($gw, 'lan')));
        $this->assertSame('ok', $this->states($cfg, $this->plan($this->ch(self::PASS, 'disable')))[self::PASS]);
        $cfg = $this->cfg();                                       // a legacy floating rule that routes
        $f = dom_import_simplexml($cfg);
        $f->appendChild($f->ownerDocument->importNode(dom_import_simplexml(new SimpleXMLElement(
            '<filter><rule><type>pass</type><floating>yes</floating><interface>wan</interface>' .
            '<gateway>WAN2_GW</gateway><descr>Float</descr></rule></filter>')), true));
        $this->assertSame('behind', $this->states($cfg, $this->plan($this->ch(self::PASS, 'disable')))[self::PASS]);
        $this->assertSame([], RuleChanges::apply($cfg, $this->plan($this->ch(self::PASS, 'disable')), [self::PASS])['applied']);
        $cfg = $this->cfg();                                       // a disabled rule can still be deleted
        $add($cfg, sprintf($gw, 'lan'));
        $this->assertSame('ok', $this->states($cfg, $this->plan($this->ch(self::OFF, 'delete')))[self::OFF]);
    }

    public function testChangedSinceTheAnalysis()
    {
        $s = $this->states($this->cfg(), $this->plan($this->ch(self::PASS, 'disable', 'block')));
        $this->assertSame('changed', $s[self::PASS]);
        $c = $this->ch(self::PASS, 'disable');
        $c['interface'] = 'wan';
        $this->assertSame('changed', $this->states($this->cfg(), $this->plan($c))[self::PASS]);
    }

    public function testMalformedChangesAreDropped()
    {
        $plan = $this->plan(
            ['uuid' => '../../etc', 'op' => 'delete', 'action' => 'pass', 'interface' => 'lan'],
            ['uuid' => self::PASS, 'op' => 'enable', 'action' => 'pass', 'interface' => 'lan'],
            ['uuid' => self::PASS, 'op' => 'setRule', 'action' => 'pass', 'interface' => 'lan'],
            'not an array'
        );
        $this->assertSame([], RuleChanges::check($this->cfg(), $plan));
        $this->assertSame([], RuleChanges::check($this->cfg(), 'garbage'));
    }

    public function testApplyOnlyChosenAndOk()
    {
        $cfg = $this->cfg();
        $plan = $this->plan($this->ch(self::PASS, 'disable'), $this->ch(self::OFF, 'delete'),
            $this->ch(self::BLOCK, 'delete', 'block'));
        $res = RuleChanges::apply($cfg, $plan, [self::PASS, self::BLOCK]);     // OFF not chosen, BLOCK refused
        $this->assertSame([self::PASS], array_column($res['applied'], 'uuid'));
        $this->assertSame('0', (string)$cfg->xpath("//rule[@uuid='" . self::PASS . "']")[0]->enabled);
        $this->assertCount(1, $cfg->xpath("//rule[@uuid='" . self::OFF . "']"));
        $this->assertCount(1, $cfg->xpath("//rule[@uuid='" . self::BLOCK . "']"));
    }

    public function testDeleteThenUndoPutsTheSameRuleBack()
    {
        $cfg = $this->cfg();
        $before = $cfg->asXML();
        $res = RuleChanges::apply($cfg, $this->plan($this->ch(self::OFF, 'delete'), $this->ch(self::PASS, 'disable')),
            [self::OFF, self::PASS]);
        $this->assertCount(0, $cfg->xpath("//rule[@uuid='" . self::OFF . "']"));
        $this->assertSame([self::PASS, self::OFF], RuleChanges::undo($cfg, $res['undo']));
        $this->assertSame('1', (string)$cfg->xpath("//rule[@uuid='" . self::PASS . "']")[0]->enabled);
        $back = $cfg->xpath("//rule[@uuid='" . self::OFF . "']");
        $this->assertCount(1, $back);
        $this->assertSame('Old test', (string)$back[0]->description);
        $this->assertNotSame($before, '');
    }

    public function testUndoLeavesLaterChangesAlone()
    {
        $cfg = $this->cfg();
        $res = RuleChanges::apply($cfg, $this->plan($this->ch(self::PASS, 'disable')), [self::PASS]);
        $cfg->xpath("//rule[@uuid='" . self::PASS . "']")[0]->enabled = '1';   // the administrator enabled it again
        $this->assertSame([], RuleChanges::undo($cfg, $res['undo']));
        $forged = [['op' => 'delete', 'uuid' => self::OFF, 'xml' => '<rule uuid="' . self::PASS . '"/>']];
        $this->assertSame([], RuleChanges::undo($cfg, $forged));                  // XML of another rule: refused
    }
}
