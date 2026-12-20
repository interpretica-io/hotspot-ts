#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'hotspot-ts')
GROUPS = ['host-baseline', 'deployment', 'relay', 'hostname', 'options',
          'state']

# F-7: a client's option 82 before option 53 (aob/snoop-client-option82).
OWN82 = 'relayed Discover: option 82 is not the snooper\'s'
# F-8: the IP total length in host byte order. The build of the repository
# defines __686__ and takes the swapped branch (decision D-17): no failure.
# F-1: upstream snoop_addRelayAgentOptions and the 64-byte host_str.
HOST = {
    '64': 'ASan stack-buffer-overflow WRITE in snoop_addRelayAgentOptions',
    '65': 'relayed Discover: no DHCP payload',
    '255': 'relayed Discover: no DHCP payload',
}
# F-2: upstream snoop_removeRelayAgentOptions on a client message of
# option 53 = Offer with option 82 and long options without END.
WALK = {
    # The walk reads past the stack buffer before memmove() writes: the
    # first report of ASan is the read (measured; D-13 for 4020).
    'asan': 'ASan stack-buffer-overflow READ in '
            'snoop_removeRelayAgentOptions',
    'plain': 'the snooper ended with status 139',
}
# The 4096-byte receive buffer of the snooper cuts a packet this long:
# the handler never runs (decision D-13).
CUT = ('trace.target-not-reached: the snooper did not walk the options of '
       'the message')
# F-10: recv() fails with ENOBUFS and the snooper calls exit().
BURST = 'the snooper ended with status 0'
# F-3 through a reply: upstream lets any message expire the timer.
REPLY = ('a message the client cannot prove it sent let the timer of a '
         'client state expire')
# F-4, F-5, F-3, F-6, F-9.
STALE = 'relayed B carries option 224 of the message before'
SHORT = ('the short packet passed longer, with bytes the client did not '
         'send')
SPOOF = ('the snooper asked OneWifi to disconnect the victim address the '
         'client wrote into chaddr')
FLOOD = ('the snooper keeps a client state for each address a client wrote '
         'into chaddr')
RENEW = 'the snooper asked OneWifi to disconnect a client that got its lease'


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED."""
    if group == 'host-baseline':
        return {
            'account_integrity': ['fs.owner: /usr/bin'],
            'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                        'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
        }.get(test, [])
    if test == 'lease_renew' and a['yiaddr'] != '172.20.20.20':
        return [RENEW]
    if test == 'remove_walk' and a['size'] == '4020':
        return [CUT]
    if a.get('build') != 'vuln':
        return []
    if test == 'client_option82' and a['place'] in ('before', 'padded'):
        return [OWN82]
    if test == 'burst':
        return [BURST]
    if test == 'reply_spoof':
        return [REPLY]
    if test == 'host_name':
        return [HOST[a['len']]] if a['len'] in HOST else []
    if test == 'remove_walk' and a['size'] in ('3990', '4000'):
        return [WALK[a['san']]]
    if test == 'remove_walk' and a['size'] == '2000' and a['san'] == 'asan':
        # Up to the end of the receive buffer: past the packet, inside
        # the stack buffer, then past it. The plain build survives it.
        return [WALK['asan']]
    if test == 'stale_walk' and a['end'] == 'FALSE':
        return [STALE]
    if test == 'short_packet' and int(a['ip_len']) <= 270:
        return [SHORT]
    if test == 'chaddr_spoof' and a['chaddr'] == 'victim':
        return [SPOOF]
    if test == 'chaddr_flood':
        return [FLOOD]
    return []


class Alt:
    """Results of an iteration whose outcome depends on a race."""

    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="hotspot-ts" type="package">\n'
         '    <objective>rdkcentral/hotspot: the DHCP snooper and the '
         'clients of a hotspot SSID</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check the agent topology, Docker and the lab '
         'network</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the containers a killed test '
         'left</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())
